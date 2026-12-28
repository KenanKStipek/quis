//! Escapes: characters written out as JSON, code, web addresses and terminals write them (`\n`, `\u003c`, `\x0a`,
//! `%20`, a color). What stands right behind one stands behind a letter or a digit that is none of its own, so it is
//! looked for as if the character itself stood there.
//!
//! - **The edge rule** ([`begins_word`], [`ends_word`]): where a word may begin and end. One rule for all that reads whole
//!   words: known values, own words and placeholders, in the engine, in what the plugins put back and in what reserves
//!   names (docs/aam-plugin.md §4.2; `conformance/aam/escapes.json` holds TypeScript and Python to it).
//! - **The second reading** ([`Reading`]): a text that holds escapes is searched twice, as it stands and with each escape
//!   as the character it stands for. What the second reading finds is a span of whole escapes in the text itself.
//!
//! Detection only: what goes out is the text as sent. An ASCII letter or digit written as an escape (`\u0069gnore`,
//! `%69gnore`) is none here: that is a text in disguise, which [`crate::detect`]'s check for encoded text looks for.

use crate::comments::Comments;
use crate::copies::{Copies, Seen};
use crate::detect::{self, Signal};
use crate::markup::Markup;
use crate::offsets::{map_input, OffsetMap};
use crate::passwords::Written;
use crate::scan::is_word_char;

/// How far before a place an escape that ends there may start, in characters: more than the longest one.
pub const REACH: usize = 64;
/// The most of a color's numbers, in characters.
const COLOR: usize = 40;
/// The most `_` of Markdown's emphasis.
pub const MARKS: usize = 3;

/// The escape that starts at `at` of `text`: where it ends, and the character it stands for. A color of a terminal (any
/// of its control sequences) stands for a space.
pub(crate) fn read(text: &[u8], at: usize) -> Option<(usize, char)> {
    let (end, c) = match *text.get(at)? {
        0x1B => (color(text, at + 1)?, ' '),
        b'%' => byte(text, at, |text, at| hex(text, at.checked_add(1).filter(|_| text.get(at) == Some(&b'%'))?, 2))?,
        b'\\' => {
            // `\\n` is JSON in JSON.
            let slashes = |mut at: usize| {
                while text.get(at) == Some(&b'\\') {
                    at += 1;
                }
                at
            };
            let kind = slashes(at);
            // The same kind of escape at a later place: its number.
            let next = |after: u8, from: usize| {
                let kind = slashes(from);
                (kind > from && text.get(kind) == Some(&after)).then_some(kind + 1)
            };
            match *text.get(kind)? {
                b'n' => (kind + 1, '\n'),
                b'r' => (kind + 1, '\r'),
                b't' => (kind + 1, '\t'),
                b'f' => (kind + 1, '\u{C}'),
                mark @ (b'"' | b'\'' | b'/') => (kind + 1, char::from(mark)),
                b'e' | b'E' => (color(text, kind + 1)?, ' '),
                b'x' => match byte(text, at, |text, at| hex(text, next(b'x', at)?, 2)) {
                    Some(found) => found,
                    // Latin-1, as JavaScript and Python's `repr` have it.
                    None => hex(text, kind + 1, 2).and_then(|(end, value)| Some((end, char::from_u32(value)?)))?,
                },
                b'0'..=b'3' => byte(text, at, |text, at| {
                    let from = slashes(at);
                    let digits = text.get(from..from + 3).filter(|digits| from > at && digits[0] < b'4' && digits.iter().all(|d| matches!(d, b'0'..=b'7')))?;
                    Some((from + 3, digits.iter().fold(0, |value, d| value * 8 + u32::from(d - b'0'))))
                })?,
                b'u' if text.get(kind + 1) == Some(&b'{') => {
                    let digits = text[kind + 2..].iter().take(7).take_while(|d| d.is_ascii_hexdigit()).count();
                    let (end, value) = hex(text, kind + 2, digits).filter(|&(end, _)| (1..=6).contains(&digits) && text.get(end) == Some(&b'}'))?;
                    colored(text, end + 1, char::from_u32(value)?)
                }
                b'u' => {
                    let (end, value) = hex(text, kind + 1, 4)?;
                    let low = || next(b'u', end).and_then(|at| hex(text, at, 4)).filter(|(_, low)| (0xDC00..0xE000).contains(low));
                    match (value, char::from_u32(value)) {
                        (_, Some(c)) => colored(text, end, c),
                        (0xD800..0xDC00, None) => low().map_or((end, char::REPLACEMENT_CHARACTER), |(end, low)| {
                            (end, char::from_u32(0x10000 + ((value - 0xD800) << 10) + (low - 0xDC00)).expect("a pair"))
                        }),
                        _ => (end, char::REPLACEMENT_CHARACTER),
                    }
                }
                _ => return None,
            }
        }
        _ => return None,
    };
    (!(c.is_ascii_alphanumeric() || c == '_')).then_some((end, c))
}

/// The number of `n` hex digits at `at`, and where it ends.
fn hex(text: &[u8], at: usize, n: usize) -> Option<(usize, u32)> {
    let digits = text.get(at..at + n)?;
    digits.iter().try_fold(0, |value, &d| Some(value * 16 + char::from(d).to_digit(16)?)).map(|value| (at + n, value))
}

/// The character whose bytes are written one by one from `at`, `unit` reading each: ASCII, or as UTF-8 has it.
fn byte(text: &[u8], at: usize, unit: impl Fn(&[u8], usize) -> Option<(usize, u32)>) -> Option<(usize, char)> {
    let (mut end, first) = unit(text, at)?;
    if first < 0x80 {
        return Some(colored(text, end, char::from(first as u8)));
    }
    let more = match first {
        0xC2..=0xDF => 1,
        0xE0..=0xEF => 2,
        0xF0..=0xF4 => 3,
        _ => return None,
    };
    let mut bytes = [first as u8, 0, 0, 0];
    for byte in &mut bytes[1..=more] {
        let (to, value) = unit(text, end)?;
        (end, *byte) = (to, value as u8);
    }
    Some((end, std::str::from_utf8(&bytes[..=more]).ok()?.chars().next()?))
}

/// `c`, or the color that starts with it: ESC written out.
fn colored(text: &[u8], end: usize, c: char) -> (usize, char) {
    match color(text, end) {
        Some(end) if c == '\u{1B}' => (end, ' '),
        _ => (end, c),
    }
}

/// Where the control sequence ends whose `[` stands at `at`, behind ESC.
fn color(text: &[u8], at: usize) -> Option<usize> {
    let rest = text.get(at..)?.strip_prefix(b"[")?;
    let numbers = rest.iter().take(COLOR + 1).take_while(|b| matches!(b, b'0'..=b'9' | b';' | b':' | b'<'..=b'?')).count();
    (numbers <= COLOR && rest.get(numbers)?.is_ascii_alphabetic()).then_some(at + 2 + numbers)
}

/// Whether a byte may start an escape.
fn starts_escape(b: u8) -> bool {
    matches!(b, b'\\' | b'%' | 0x1B)
}

/// Whether an escape ends at `at` that stands for no word character.
pub(crate) fn behind_escape(text: &str, at: usize) -> bool {
    let bytes = text.as_bytes();
    (at.saturating_sub(REACH)..at).any(|from| starts_escape(bytes[from]) && read(bytes, from).is_some_and(|(end, c)| end == at && !is_word_char(c)))
}

/// Whether a word may begin at `at`: no word character stands before it, but for the end of an escape that stands for
/// none (`\nEMAIL_1`), and for one to three `_`, Markdown's emphasis, that no word stands before (`_EMAIL_1_`).
pub fn begins_word(text: &str, at: usize) -> bool {
    let word_before = |at: usize| text[..at].chars().next_back().is_some_and(is_word_char);
    if !word_before(at) || behind_escape(text, at) {
        return true;
    }
    let marks = text.as_bytes()[..at].iter().rev().take(MARKS + 1).take_while(|&&b| b == b'_').count();
    (1..=MARKS).contains(&marks) && (!word_before(at - marks) || behind_escape(text, at - marks))
}

/// Whether a word may end at `at`: no word character stands behind it, but for one to three `_` that no word stands
/// behind.
pub fn ends_word(text: &str, at: usize) -> bool {
    ends_word_so_far(text, at).unwrap_or(true)
}

/// [`ends_word`] where more of the text may come: `None` where that decides it.
pub fn ends_word_so_far(text: &str, at: usize) -> Option<bool> {
    let marks = text.as_bytes()[at..].iter().take(MARKS + 1).take_while(|&&b| b == b'_').count();
    match text[at + marks..].chars().next() {
        _ if marks > MARKS => Some(false),
        Some(c) => Some(!is_word_char(c)),
        None => None,
    }
}

/// The run of word characters `text[start..end]`, and each way to read a word of it that an edge allows ([`begins_word`]):
/// as it stands, and from where an escape ends in it, both without the `_` around it. In the order in which the scan would
/// find them. A word that starts and ends with a letter or a digit, a placeholder, is in `text` for the scan exactly where
/// it is one of these.
pub fn words_of_run(text: &str, start: usize, end: usize, mut each: impl FnMut(usize, usize)) {
    let bytes = text.as_bytes();
    let trailing = bytes[start..end].iter().rev().take_while(|&&b| b == b'_').count();
    let to = if trailing <= MARKS { end - trailing } else { end };
    let mut word = |from: usize| {
        let leading = bytes[from..end].iter().take_while(|&&b| b == b'_').count();
        let from = if leading <= MARKS { from + leading } else { from };
        if from < to {
            each(from, to);
        }
    };
    word(start);
    if let Some(inside) = behind_escape_in(text, start, end) {
        word(inside);
    }
}

/// Where in the run of word characters `[start, end)` an escape ends that stands for no word character. It starts outside
/// of the run, so those that end in one run end at one place.
pub(crate) fn behind_escape_in(text: &str, start: usize, end: usize) -> Option<usize> {
    let bytes = text.as_bytes();
    let ends = (start.saturating_sub(REACH)..start).filter(|&from| starts_escape(bytes[from])).filter_map(|from| read(bytes, from));
    ends.filter(|&(inside, c)| start < inside && inside < end && !is_word_char(c)).map(|(inside, _)| inside).next()
}

/// Whether an escape runs over `at`: where two pieces of a text were put together there, they made it.
pub(crate) fn runs_over(text: &str, at: usize) -> bool {
    let bytes = text.as_bytes();
    (at.saturating_sub(REACH)..at).any(|from| starts_escape(bytes[from]) && read(bytes, from).is_some_and(|(end, _)| end > at))
}

/// The words of `text` that `is_one` knows, each with its start, in order and none over another: what the scan finds for a
/// set of placeholders, with a look at each run of word characters.
pub fn words_among(text: &str, is_one: impl Fn(&str) -> bool) -> Vec<(usize, &str)> {
    let mut found = Vec::new();
    each_word_among(text, is_one, |start, word| found.push((start, word)));
    found
}

/// [`words_among`], one by one, with nothing kept.
pub fn each_word_among<'t>(text: &'t str, is_one: impl Fn(&str) -> bool, mut each: impl FnMut(usize, &'t str)) {
    let mut end = 0;
    each_word(text, |start, word| {
        if end <= start && is_one(word) {
            end = start + word.len();
            each(start, word);
        }
    });
}

/// Each word of `text` as [`words_among`] asks about it, also those that overlap.
pub fn each_word<'t>(text: &'t str, each: impl FnMut(usize, &'t str)) {
    each_word_of(text, |i| text[i..].chars().next().map_or((false, 1), |c| (is_word_char(c), c.len_utf8())), each);
}

/// [`each_word`], where a word holds only ASCII (`éSECRET_1` has one): what reserves names, which may take more words than
/// the scan finds, never fewer.
pub fn each_ascii_word<'t>(text: &'t str, each: impl FnMut(usize, &'t str)) {
    each_word_of(text, |i| (false, text[i..].chars().next().map_or(1, char::len_utf8)), each);
}

fn each_word_of<'t>(text: &'t str, beyond_ascii: impl Fn(usize) -> (bool, usize), mut each: impl FnMut(usize, &'t str)) {
    let bytes = text.as_bytes();
    // Whether the character at `i` is a word character, and its length.
    let word_at = |i: usize| match bytes[i] {
        b if b.is_ascii() => (b.is_ascii_alphanumeric() || b == b'_', 1),
        _ => beyond_ascii(i),
    };
    let mut i = 0;
    while i < bytes.len() {
        let start = i;
        let mut len = 1;
        while i < bytes.len() {
            let word;
            (word, len) = word_at(i);
            if !word {
                break;
            }
            i += len;
        }
        if i > start {
            words_of_run(text, start, i, |from, to| each(from, &text[from..to]));
        }
        i += len;
    }
}

/// An escape of a text.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Escape {
    pub start: usize,
    pub end: usize,
}

/// The escapes of a text, in order. `\b` is one, which JSON and code have for a backspace and a regex for the edge of a
/// word: nothing is read behind it, but it isn't cut in two either.
#[derive(Debug, Clone, Default)]
pub(crate) struct Escapes(Vec<Escape>);

/// Whether an escape may as well be part of a Windows path, whose names stand behind backslashes too.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum InPath {
    No,
    /// Behind a drive, and no name of the path says more: `C:\temp\nana`, or a line that starts with `C:`.
    Maybe,
    /// A name of the path starts with no escape (`C:\Users\nana`), or it is on another machine (`\\server\nana`).
    Yes,
}

/// How far back the start of a path is looked for, in bytes.
const PATH: usize = 260;

impl Escape {
    /// Whether it is a color of a terminal, or another of its control sequences.
    pub(crate) fn is_color(&self, text: &str) -> bool {
        let text = &text.as_bytes()[self.start..self.end];
        text[text.len() - 1].is_ascii_alphabetic() && text.contains(&b'[')
    }

    pub(crate) fn in_path(&self, text: &str) -> InPath {
        let text = text.as_bytes();
        let slashes = |at: usize| text[at..].iter().take_while(|&&b| b == b'\\').count();
        let run = slashes(self.start);
        if run == 0 || !text[self.start + run].is_ascii_alphanumeric() {
            return InPath::No;
        }
        let parts = |b: &u8| b.is_ascii_whitespace() || b.is_ascii_control() || b"\"'`<>|*?,;()=".contains(b);
        let window = self.start.saturating_sub(PATH);
        let from = text[window..self.start].iter().rposition(parts).map_or(window, |k| window + k + 1);
        let path = &text[from..self.start];
        // Whether every name from `at` on stands behind as many backslashes as this one, and one starts with no escape.
        let names = |mut at: usize| {
            let (mut same, mut sure) = (true, false);
            while at < self.start {
                let n = slashes(at);
                if n > 0 {
                    same &= n == run;
                    sure |= text.get(at + n).is_some_and(u8::is_ascii_alphanumeric) && read(text, at).is_none();
                }
                at += n.max(1);
            }
            (same, sure)
        };
        // In JSON, a path has two backslashes.
        let in_json = run == 1 && text[window..self.start].contains(&b'"');
        // Behind the last drive: `see:C:\new`.
        let drive = path.windows(2).rposition(|w| w[0].is_ascii_alphabetic() && w[1] == b':').filter(|&k| k == 0 || !path[k - 1].is_ascii_alphanumeric());
        if let Some(k) = drive {
            // Who asks and who answers: `Q:\n…`.
            let speaker = matches!(path[k].to_ascii_uppercase(), b'A' | b'B' | b'Q');
            return match names(from + k + 2) {
                (true, true) => InPath::Yes,
                (true, false) if !speaker && !in_json => InPath::Maybe,
                _ => InPath::No,
            };
        }
        // `\\server\share`
        let host = path.iter().skip(2 * run).take_while(|b| b.is_ascii_alphanumeric() || matches!(b, b'.' | b'-' | b'_' | b'$')).count();
        let on_a_host = !in_json && host > 1 && slashes(from) == 2 * run && path.get(2 * run + host).is_none_or(|&b| b == b'\\') && names(from + 2 * run).0;
        if on_a_host { InPath::Yes } else { InPath::No }
    }
}

impl Escapes {
    /// Those of `text`; `each` is given the text before one, and it with its character, and at last the rest.
    fn read_into(text: &str, mut each: impl FnMut(&str, Option<(Escape, char)>)) -> Escapes {
        let bytes = text.as_bytes();
        let mut escapes = Vec::new();
        // How far `text` has been given on.
        let mut given = 0;
        let mut at = 0;
        while let Some(next) = bytes[at..].iter().position(|&b| starts_escape(b)) {
            at += next;
            let run = bytes[at..].iter().take_while(|&&b| b == b'\\').count();
            if let Some((end, c)) = read(bytes, at) {
                let escape = Escape { start: at, end };
                each(&text[given..at], Some((escape, c)));
                escapes.push(escape);
                (given, at) = (end, end);
            } else if run > 0 && bytes.get(at + run) == Some(&b'b') {
                escapes.push(Escape { start: at, end: at + run + 1 });
                at += run + 1;
            } else {
                at += run.max(1);
            }
        }
        each(&text[given..], None);
        Escapes(escapes)
    }

    /// The one that starts at `at` of `text`, which holds no other before it there, and the character it stands for.
    pub(crate) fn at(text: &str, at: usize) -> Option<(Escape, char)> {
        read(text.as_bytes(), at).map(|(end, c)| (Escape { start: at, end }, c))
    }

    pub(crate) fn of(text: &str) -> Escapes {
        Escapes::read_into(text, |_, _| {})
    }

    /// The one that `at` stands in, between its first byte and its last.
    pub(crate) fn around(&self, at: usize) -> Option<&Escape> {
        self.0.get(self.0.partition_point(|e| e.end <= at)).filter(|e| e.start < at)
    }

    /// The one that ends at `at`.
    pub(crate) fn ending(&self, at: usize) -> Option<&Escape> {
        self.0.get(self.0.partition_point(|e| e.end < at)).filter(|e| e.end == at)
    }

    /// The first that `[start, end)` holds, or holds a part of.
    pub(crate) fn first_in(&self, start: usize, end: usize) -> Option<&Escape> {
        self.0.get(self.0.partition_point(|e| e.end <= start)).filter(|e| e.start < end)
    }

    /// The span `[start, end)` of `text`, so that it cuts no escape in two: the one it begins in goes with it, unless that
    /// may be part of a path, and the one it ends in stays. Nor does it part two backslashes that are one, written out.
    pub(crate) fn whole(&self, text: &str, start: usize, end: usize) -> (usize, usize) {
        if start >= end {
            return (start, end);
        }
        let bytes = text.as_bytes();
        let parts_a_pair = |at: usize| bytes.get(at) == Some(&b'\\') && bytes[..at].iter().rev().take_while(|&&b| b == b'\\').count() % 2 == 1;
        let start = match self.around(start) {
            Some(e) if e.in_path(text) == InPath::No => e.start,
            _ if parts_a_pair(start) => start - 1,
            _ => start,
        };
        let shorter = match self.around(end) {
            Some(e) => (e.start, e.end),
            None if parts_a_pair(end) => (end - 1, end + 1),
            None => (end, end),
        };
        (start, if shorter.0 > start { shorter.0 } else { shorter.1 })
    }

    /// Those of `text` that end a line, but for the ones written with a letter (`\n`, `\r`).
    pub(crate) fn line_ends<'e>(&'e self, text: &'e str) -> impl Iterator<Item = &'e Escape> + 'e {
        let ends_line = move |e: &&Escape| {
            !matches!(text.as_bytes()[e.end - 1], b'n' | b'r') && matches!(read(text.as_bytes(), e.start), Some((_, '\n' | '\r')))
        };
        self.0.iter().filter(ends_line)
    }
}

/// Whether the run of `_` at `[start, end)` stands in what may be a key: 20 letters and digits or more with `-` and `_`, small
/// ones, capitals and a digit among them, and beside the run, before it (`before`) or behind it, neither an address nor the
/// digits of a number.
fn in_a_key(text: &[u8], start: usize, end: usize, before: bool) -> bool {
    /// Enough to tell, and a long word isn't read again for each `_` in it.
    const LOOKED_AT: usize = 64;
    let of_key = |b: &&u8| b.is_ascii_alphanumeric() || matches!(b, b'-' | b'_');
    let from = start - text[..start].iter().rev().take(LOOKED_AT).take_while(of_key).count();
    let to = end + text[end..].iter().take(LOOKED_AT).take_while(of_key).count();
    let has = |of: fn(&u8) -> bool| text[from..to].iter().any(of);
    if to - from < 20 || !(has(u8::is_ascii_lowercase) && has(u8::is_ascii_uppercase) && has(u8::is_ascii_digit)) {
        return false;
    }
    // A key is mixed on the inside of the mark too. A short piece says nothing, but a key's ends at a quote or the like.
    let (inside, edge) = if before { (from..start, text[..from].last()) } else { (end..to, text.get(to)) };
    let mixed = |of: fn(&u8) -> bool| text[inside.clone()].iter().any(of);
    let short = inside.len() < 8 && edge.is_some_and(|b| matches!(b, b'"' | b'\'' | b'`' | b'=' | b'\\'));
    if !(short || mixed(u8::is_ascii_lowercase) && mixed(u8::is_ascii_uppercase)) {
        return false;
    }
    let beside: Vec<u8> = if before { text[..start].iter().rev().take(LOOKED_AT).copied().collect() } else { text[end..].iter().take(LOOKED_AT).copied().collect() };
    let address = beside.iter().take_while(|b| !b.is_ascii_whitespace() && !matches!(b, b'"' | b'/')).any(|&b| b == b'@');
    let digits = beside.iter().take_while(|b| b.is_ascii_digit() || matches!(b, b' ' | b'-' | b'.' | b'+' | b'(' | b')')).filter(|b| b.is_ascii_digit()).count();
    !address && digits < 7
}

/// Where the emphasis of `text`'s Markdown stands that is written with `_` and holds more than a name in code
/// (`_jane@example.com_`, `__4111 1111 1111 1111__`, but not `__init__`): each run of `_`, opening and closing.
fn emphasis(text: &str) -> Vec<(usize, usize)> {
    /// How far the closing one stands from the opening one.
    const LONGEST: usize = 512;
    let bytes = text.as_bytes();
    let mut found = Vec::new();
    let mut open: Option<(usize, usize)> = None;
    let mut at = 0;
    while let Some(next) = bytes[at..].iter().position(|&b| b == b'_') {
        let start = at + next;
        let end = start + bytes[start..].iter().take_while(|&&b| b == b'_').count();
        at = end;
        if end - start > MARKS {
            continue;
        }
        let word = |c: Option<char>| c.is_some_and(|c| is_word_char(c) || c.is_alphanumeric());
        let (before, behind) = (text[..start].chars().next_back(), text[end..].chars().next());
        // `ab_-cd` and `ab-_cd` are parts of a key: base64 as web addresses have it. One cut in two isn't found. A word or a
        // number with a `-` beside its emphasis is none (`_ana@corp.org_-owned`, `Visa-_4111111111111111_`).
        let first = |mut rest: std::str::Chars| rest.next() == Some('-') && word(rest.next());
        let closes = word(before) && first(text[end..].chars());
        if (closes || word(behind) && text[..start].strip_suffix('-').is_some_and(|rest| word(rest.chars().next_back()))) && in_a_key(bytes, start, end, closes) {
            continue;
        }
        if before.is_some_and(|c| !c.is_whitespace()) && !word(behind) {
            if let Some((from, to)) = open.take().filter(|&(from, _)| start - from <= LONGEST) {
                let inside = &text[to..start];
                if !inside.contains("\n\n") && !inside.bytes().all(|b| b.is_ascii_alphabetic() || b == b'_') {
                    found.extend([(from, to), (start, end)]);
                }
                continue;
            }
        }
        if !word(before) && behind.is_some_and(|c| !c.is_whitespace()) {
            open = Some((start, end));
        }
    }
    found
}

/// The second reading of a text that holds escapes or emphasis: its characters as they are meant, with all that is read of
/// a text of its own (its comments, markup and copies).
pub(crate) struct Reading {
    /// The detection text of this reading.
    pub text: String,
    /// As [`crate::offsets::Mapped::boundaries`], for this reading.
    pub boundaries: Vec<usize>,
    /// The text's escapes.
    pub escapes: Escapes,
    /// The quotes and the line feeds that were escapes: a quote written in a string doesn't end it.
    pub written: Written,
    /// Each place where this reading isn't the text: where it starts and ends here (before it was normalized again), the same
    /// place for a color, and where in the text.
    changed: Vec<(usize, usize, usize, usize)>,
    /// From `text` to this reading before it was normalized again; `None` where that changed nothing.
    map: Option<OffsetMap>,
    /// That one, if there is another.
    plain: String,
    pub copies: Copies,
}

impl Reading {
    /// The second reading of the detection text `text`; `None` where it reads the same.
    pub(crate) fn of(text: &str) -> Option<Reading> {
        if !text.bytes().any(|b| starts_escape(b) || b == b'_') {
            return None;
        }
        let mut plain = String::with_capacity(text.len());
        let mut changed: Vec<(usize, usize, usize, usize)> = Vec::new();
        let mut ascii = true;
        let mut written = Written::default();
        // The colors before what comes next. They draw nothing, so a line starts and ends where it does without them; but
        // between two words they are a space, or what a terminal shows in two colors would be one.
        let mut colors: Vec<Escape> = Vec::new();
        let draw = |plain: &mut String, changed: &mut Vec<(usize, usize, usize, usize)>, colors: &mut Vec<Escape>, next: Option<char>| {
            for Escape { start, end } in colors.drain(..) {
                let at = plain.len();
                let is_edge = |c: Option<char>| c.is_none_or(char::is_whitespace);
                if !is_edge(plain.chars().next_back()) && !is_edge(next) {
                    plain.push(' ');
                }
                changed.push((at, plain.len(), start, end));
            }
        };
        let escapes = Escapes::read_into(text, |before, escape| {
            if !before.is_empty() {
                draw(&mut plain, &mut changed, &mut colors, before.chars().next());
                plain.push_str(before);
            }
            if let Some((escape, _)) = escape.filter(|(escape, _)| escape.is_color(text)) {
                colors.push(escape);
                return;
            }
            draw(&mut plain, &mut changed, &mut colors, escape.map(|(_, c)| c));
            if let Some((Escape { start, end }, c)) = escape {
                let at = plain.len();
                // No detector reads a NUL, which stands for what is masked.
                plain.push(if c == '\0' { ' ' } else { c });
                ascii &= c.is_ascii();
                written.note(at, c, text, start);
                changed.push((at, plain.len(), start, end));
            }
        });
        let marks = emphasis(&plain);
        if changed.is_empty() && marks.is_empty() {
            return None;
        }
        for (start, end) in marks {
            // As long as they were: every place stays where it is.
            plain.replace_range(start..end, &"   "[..end - start]);
        }
        // An escape may stand for a character that is written in another way, joins the one before it, or draws nothing.
        let (text, map, boundaries, plain) = if ascii {
            (plain, None, Vec::new(), String::new())
        } else {
            let mapped = map_input(&plain);
            written = written.moved(|at| mapped.map.to_normalized(at, at + 1).0);
            (mapped.text, Some(mapped.map), mapped.boundaries, plain)
        };
        let copies = {
            let input = if map.is_some() { &plain } else { &text };
            let same;
            let map = match &map {
                Some(map) => map,
                None => {
                    same = OffsetMap::same(text.len());
                    &same
                }
            };
            Copies::of(&text, &Comments::of(input, &text, map), &Markup::of(input, map))
        };
        Some(Reading { text, boundaries, escapes, written, changed, map, plain, copies })
    }

    /// What the rules find in this reading and its copies, as signals of the text.
    /// In text a person `typed`, with fewer wordings, as in the text itself.
    pub(crate) fn patterns(&self, typed: bool) -> Vec<Signal> {
        self.signals(detect::detect_patterns(&self.text, typed), self.copies.patterns(&self.text, typed).collect())
    }

    /// `plain`, found in this reading, and `per_copy`, found in its copies, each once, as signals of the text.
    pub(crate) fn signals(&self, plain: Vec<Signal>, per_copy: Vec<Vec<Signal>>) -> Vec<Signal> {
        let mut signals = plain;
        let mut seen = Seen::new(&signals);
        self.copies.report(per_copy, &mut seen, &mut signals);
        for s in &mut signals {
            s.span = s.span.map(|(a, b)| {
                // The white space a rule begins with may be another there.
                let a = b - self.text[a..b].trim_start().len();
                self.on_text(a.min(b - 1), b)
            });
        }
        signals
    }

    /// The span of this reading that `[start, end)` of the text is, the whole of each escape it touches.
    pub(crate) fn of_text(&self, start: usize, end: usize) -> (usize, usize) {
        let place = |at: usize, end: bool| {
            let k = self.changed.partition_point(|&(_, _, from, _)| from < at + usize::from(!end));
            match k.checked_sub(1).map(|k| self.changed[k]) {
                None => at,
                Some((from, to, _, until)) if at < until => if end { to } else { from },
                Some((_, to, _, until)) => to + (at - until),
            }
        };
        let (start, end) = (place(start, false), place(end, true));
        self.map.as_ref().map_or((start, end), |map| map.to_normalized(start, end))
    }

    /// The span of the text that the non-empty `[start, end)` of this reading was: with the whole of each escape in it.
    pub(crate) fn on_text(&self, start: usize, end: usize) -> (usize, usize) {
        let (start, end) = self.map.as_ref().map_or((start, end), |map| map.span_to_input(&self.plain, start, end));
        let place = |at: usize| {
            // The last change that starts at or before `at`.
            let k = self.changed.partition_point(|&(from, ..)| from <= at);
            match k.checked_sub(1).map(|k| self.changed[k]) {
                None => (at, at + 1),
                Some((_, to, from, until)) if at < to => (from, until),
                Some((_, to, _, until)) => (until + (at - to), until + (at - to) + 1),
            }
        };
        (place(start).0, place(end.max(start + 1) - 1).1)
    }
}

#[cfg(test)]
#[path = "escapes_tests.rs"]
mod tests;
