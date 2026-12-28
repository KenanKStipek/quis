//! The strings a word stands in, those of the text and those written out in them (`"{\"a\":\"…\"}"`): where they begin and
//! end. A quote closes the string that is written like it and all that stand in it, never one around it: `\"` is a
//! character of the string between two `"`, and the `"` behind it ends that string whatever stood in it.

use std::borrow::Cow;

use crate::escapes;

/// How deep strings in strings are told apart; deeper ones count as this deep.
const DEEPEST: usize = 3;
const QUOTES: [char; 3] = ['"', '\'', '`'];
/// How far a string's end is looked for behind a label, in bytes: farther than any value is read.
const FAR: usize = 1024;
/// How many quotes are looked at for it.
const HOPS: usize = 16;

/// Which quotes are open, each at each depth.
#[derive(Clone, Copy, Default)]
pub(super) struct Open([bool; QUOTES.len() * (DEEPEST + 1)]);

impl Open {
    fn place(quote: char, depth: usize) -> Option<usize> {
        QUOTES.iter().position(|&q| q == quote).map(|i| i + depth.min(DEEPEST) * QUOTES.len())
    }

    /// Whether a string of `quote` is open, written `depth` strings deep.
    pub fn has(&self, quote: char, depth: usize) -> bool {
        Open::place(quote, depth).is_some_and(|k| self.0[k])
    }

    /// Whether one of that depth or deeper is.
    pub fn any_from(&self, depth: usize) -> bool {
        self.0[depth.min(DEEPEST) * QUOTES.len()..].contains(&true)
    }

    fn close_from(&mut self, depth: usize) {
        if depth <= DEEPEST {
            self.0[depth * QUOTES.len()..].fill(false);
        }
    }
}

/// What a run of backslashes, or a `%`, writes.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Mark {
    /// A quote, so many strings deep: 0 for one behind an even number of backslashes, which are their string's own.
    Quote(char, usize),
    /// White space of a string of that depth.
    Blank { depth: usize, line: bool },
    Other,
}

/// What the backslashes at `at`, or the `%` there, write: where it starts (behind backslashes of the string's own), where
/// it ends, and what it is.
pub(super) fn written(text: &str, at: usize) -> (usize, usize, Mark) {
    let bytes = text.as_bytes();
    let slashes = bytes[at..].iter().take_while(|&&b| b == b'\\').count();
    let behind = at + slashes;
    if let Some(&quote @ (b'"' | b'\'' | b'`')) = bytes.get(behind).filter(|_| slashes > 0) {
        // One more string around it doubles them and adds one: 1, 3, 7. Before those stand the string's own.
        let depth = slashes.trailing_ones();
        return (behind + 1 - (1 << depth), behind + 1, Mark::Quote(char::from(quote), depth as usize));
    }
    // `\n`, `\\n`, `\\\\n`; `%0A` stands in no string, or in one.
    let depth = if slashes == 0 { 0 } else { slashes.trailing_zeros() };
    match escapes::read(bytes, at) {
        Some((end, c)) => {
            let mark = match c {
                '"' | '\'' | '`' => Mark::Quote(c, depth as usize + 1),
                c if c.is_whitespace() => Mark::Blank { depth: depth as usize, line: c == '\n' },
                _ => Mark::Other,
            };
            (if slashes == 0 { at } else { behind - (1 << depth) }, end, mark)
        }
        // A backslash and what stands behind it.
        None if slashes % 2 == 1 => (at, behind + text[behind..].chars().next().map_or(0, char::len_utf8), Mark::Other),
        None => (at, behind.max(at + 1), Mark::Other),
    }
}

/// What was written out as escapes of a text that has the characters themselves ([`crate::escapes::Reading`]).
#[derive(Default)]
pub(crate) struct Written {
    /// The quotes: where each stands, and behind how many backslashes one stands that is written as deep.
    pub quotes: Vec<(usize, usize)>,
    /// The line feeds, each with the depth of the strings that end with their line at the latest.
    pub lines: Vec<(usize, usize)>,
    /// Of the text as it is written: what its strings hold that have an escape in them, which another reading has.
    pub said: Vec<(usize, usize)>,
}

impl Written {
    /// Of `text` as it is written: its strings in which `is_escaped` says that an escape stands.
    pub fn as_it_is(text: &str, is_escaped: impl Fn(usize, usize) -> bool) -> Written {
        let said = Outer::of(text, &Written::default()).contents().filter(|&(from, to)| is_escaped(from, to)).collect();
        Written { said, ..Written::default() }
    }

    /// Notes `c`, which stands at `at` and was the escape `text[start..end]`.
    pub fn note(&mut self, at: usize, c: char, text: &str, start: usize) {
        match written(text, start).2 {
            Mark::Quote(_, depth) if c == '"' || c == '\'' || c == '`' => {
                // Those of its string's own stand before it.
                let own = text.as_bytes()[start..].iter().take_while(|&&b| b == b'\\').count();
                let slashes = if depth == 0 { own } else { (1 << depth.min(DEEPEST)) - 1 };
                self.quotes.push((at, slashes));
            }
            Mark::Blank { depth, line: true } => self.lines.push((at, depth + 1)),
            _ => {}
        }
    }

    /// The same, each place at another one: `to` keeps their order.
    pub fn moved(&self, to: impl Fn(usize) -> usize) -> Written {
        let moved = |places: &[(usize, usize)]| places.iter().map(|&(at, n)| (to(at), n)).collect();
        let said = self.said.iter().map(|&(from, end)| (to(from), to(end))).collect();
        Written { quotes: moved(&self.quotes), lines: moved(&self.lines), said }
    }

    pub fn is_empty(&self) -> bool {
        self.quotes.is_empty() && self.lines.is_empty()
    }

    /// Of what the string between `from` and `to` says: one string less deep. `None` where nothing in it was written out.
    pub fn within(&self, from: usize, to: usize) -> Option<Written> {
        let of = |places: &'_ [(usize, usize)]| {
            let from = places.partition_point(|&(at, _)| at < from);
            from..from + places[from..].partition_point(|&(at, _)| at < to)
        };
        let (quotes, lines) = (&self.quotes[of(&self.quotes)], &self.lines[of(&self.lines)]);
        let less = |places: &[(usize, usize)], less: fn(usize) -> usize| places.iter().map(|&(at, n)| (at - from, less(n))).filter(|&(_, n)| n > 0).collect();
        (!(quotes.is_empty() && lines.is_empty())).then(|| Written { quotes: less(quotes, |slashes| slashes / 2), lines: less(lines, |depth| depth.saturating_sub(1)), said: Vec::new() })
    }

    /// Of the text with a space put in at each of `boundaries`.
    pub fn spaced(&self, boundaries: &[usize]) -> Written {
        self.moved(|at| at + boundaries.partition_point(|&b| b <= at))
    }

    /// `text` with the backslashes before its quotes.
    fn with_slashes(&self, text: &str) -> Slashed {
        self.slashed(text, false)
    }

    /// [`Written::with_slashes`], and each line feed as `\n` that is written out in what the text says: `Blue7!\nHorse9` may
    /// be a password.
    fn as_said(&self, text: &str) -> Slashed {
        self.slashed(text, true)
    }

    fn slashed(&self, text: &str, lines_too: bool) -> Slashed {
        let mut copy = Slashed { text: String::with_capacity(text.len() + 2 * self.quotes.len()), lines: Vec::new(), runs: Vec::with_capacity(self.quotes.len()) };
        let (mut quotes, mut lines) = (self.quotes.iter().peekable(), self.lines.iter().peekable());
        let mut from = 0;
        loop {
            let line = lines.peek().is_some_and(|&&(line, _)| quotes.peek().is_none_or(|&&(quote, _)| line < quote));
            let Some(&(at, n)) = (if line { lines.next() } else { quotes.next() }) else { break };
            copy.text.push_str(&text[from..at]);
            from = at;
            if line && !lines_too {
                copy.lines.push((copy.text.len(), n));
                continue;
            }
            // `\n` one string deep, `\\n` two.
            let slashes = if line { 1 << (n.min(DEEPEST) - 1) } else { n };
            copy.runs.push((copy.text.len(), slashes, at));
            copy.text.extend(std::iter::repeat_n('\\', slashes));
            if line {
                copy.text.push('n');
                from = at + 1;
            }
        }
        copy.text.push_str(&text[from..]);
        copy
    }
}

/// The strings between two `"` of the text itself, line by line, as JSON and code have them: no written-out quote is one's
/// end, and no written-out line feed. One that isn't closed ends with its line.
pub(crate) struct Outer(Vec<(usize, usize)>);

impl Outer {
    pub fn of(text: &str, out: &Written) -> Outer {
        // A quote behind an even number of backslashes is one of the text itself.
        let is_quote = |at: usize| out.quotes.binary_search_by_key(&at, |&(place, _)| place).is_ok_and(|k| out.quotes[k].1 % 2 == 1);
        let is_line = |at: usize| out.lines.binary_search_by_key(&at, |&(place, _)| place).is_ok();
        let (mut strings, mut open, mut slashes) = (Vec::new(), None, 0);
        for (at, b) in text.bytes().enumerate() {
            match b {
                b'"' if slashes % 2 == 0 && !is_quote(at) => match open.take() {
                    Some(from) => strings.push((from, at)),
                    None => open = Some(at),
                },
                b'\n' if !is_line(at) => strings.extend(open.take().map(|from| (from, at))),
                _ => {}
            }
            slashes = if b == b'\\' { slashes + 1 } else { 0 };
        }
        strings.extend(open.map(|from| (from, text.len())));
        Outer(strings)
    }

    /// What each holds, without its quotes.
    pub fn contents(&self) -> impl Iterator<Item = (usize, usize)> + '_ {
        self.0.iter().map(|&(open, close)| (open + 1, close)).filter(|&(from, to)| from < to)
    }

    /// Where the string that `start` stands in ends, if `[start, end)` goes on behind it.
    pub fn end_in(&self, text: &str, start: usize, end: usize) -> Option<usize> {
        let &(_, close) = self.0[..self.0.partition_point(|&(open, _)| open < start)].last()?;
        let behind = text[close.min(text.len() - 1) + 1..].chars().next();
        let ends = behind.is_none_or(|c| c.is_whitespace() || matches!(c, ',' | ':' | ';' | ')' | ']' | '}'));
        (start <= close && close < end && ends).then_some(close)
    }
}

/// A text with backslashes put in.
struct Slashed {
    text: String,
    /// The written-out line feeds, as in [`Written`].
    lines: Vec<(usize, usize)>,
    /// Where each run was put in, how long it is, and where that is in the text itself.
    runs: Vec<(usize, usize, usize)>,
}

impl Slashed {
    /// Where a place of the text itself is, behind the backslashes put in before it.
    fn place(&self, at: usize) -> usize {
        match self.runs.partition_point(|&(_, _, place)| place <= at).checked_sub(1).map(|k| self.runs[k]) {
            None => at,
            Some((start, slashes, place)) => start + slashes + (at - place),
        }
    }
}

/// Where a place of a text with these backslashes is without them.
fn back(runs: &[(usize, usize, usize)], at: usize) -> usize {
    match runs.partition_point(|&(start, ..)| start < at).checked_sub(1).map(|k| runs[k]) {
        None => at,
        Some((start, slashes, place)) => place + (at - start).saturating_sub(slashes),
    }
}

/// A text in which a word that names a value is looked for: the text itself, or what one of its strings says.
pub(crate) struct Said<'t> {
    pub text: Cow<'t, str>,
    /// Its line feeds that were written out ([`Written::lines`]).
    pub lines: Vec<(usize, usize)>,
    /// What isn't read here, but as a text of its own.
    pub elsewhere: Vec<(usize, usize)>,
    /// Whether it is a string with its line feeds as `\n`, which another has as they are.
    pub again: bool,
    /// Where it starts in the whole text, and the backslashes put in.
    from: usize,
    runs: Vec<(usize, usize, usize)>,
}

impl Said<'_> {
    /// A place in the whole text.
    pub fn back(&self, at: usize) -> usize {
        self.from + back(&self.runs, at)
    }
}

/// `text`, and what its strings say. `out` says which of its characters were written out as escapes, if it is a second
/// reading. A quote that was is read here as it was written, behind its backslashes: it closes no string but the one that
/// is written like it. A word in a string that holds such ones is read in what the string says, a text of its own with its
/// quotes and line ends as they are; and nowhere else, or a line of code in JSON would mean something else than in its
/// file.
pub(crate) fn texts<'t>(text: &'t str, out: &Written) -> Vec<Said<'t>> {
    let mut texts = Vec::new();
    read_into(text, 0, out, &mut texts);
    texts
}

fn read_into<'t>(text: &'t str, from: usize, out: &Written, texts: &mut Vec<Said<'t>>) {
    if out.is_empty() {
        texts.push(Said { text: Cow::Borrowed(text), lines: Vec::new(), elsewhere: out.said.clone(), again: false, from, runs: Vec::new() });
        return;
    }
    let strings: Vec<(usize, usize, Written)> = Outer::of(text, out).contents().filter_map(|(a, b)| Some((a, b, out.within(a, b)?))).collect();
    let mut push = |copy: Slashed, again| {
        let elsewhere = strings.iter().map(|&(a, b, _)| (copy.place(a), copy.place(b))).collect();
        texts.push(Said { text: Cow::Owned(copy.text), lines: copy.lines, elsewhere, again, from, runs: copy.runs });
    };
    push(out.with_slashes(text), false);
    // As any text, a string is read as it stands too.
    if from > 0 && !out.lines.is_empty() {
        push(out.as_said(text), true);
    }
    for (a, b, out) in strings {
        read_into(&text[a..b], from + a, &out, texts);
    }
}

/// The quotes open on a line, read once from left to right.
pub(super) struct Quotes<'t> {
    /// How far the text is read.
    at: usize,
    pub open: Open,
    /// The line feeds that were written out ([`Written::lines`]) and are still to come.
    lines: &'t [(usize, usize)],
    /// The first `"` behind the last place it was looked for, if there is one.
    quote: usize,
}

impl<'t> Quotes<'t> {
    pub fn new(lines: &'t [(usize, usize)]) -> Quotes<'t> {
        Quotes { at: 0, open: Open::default(), lines, quote: 0 }
    }

    /// Reads on to `to`, or behind the escape there.
    pub fn read(&mut self, text: &str, to: usize) {
        let mut before = text[..self.at.min(to)].chars().next_back().unwrap_or('\n');
        while self.at < to {
            let at = self.at;
            let c = text[at..].chars().next().unwrap_or('\n');
            self.at += c.len_utf8();
            match c {
                '\n' => {
                    let depth = self.line_at(at);
                    self.open.close_from(depth);
                }
                '"' | '\'' | '`' => self.toggle(text, c, 0, before),
                '\\' | '%' => {
                    let (start, end, mark) = written(text, at);
                    self.at = end;
                    match mark {
                        Mark::Quote(quote, depth) => self.toggle(text, quote, depth, if start > at { '\\' } else { before }),
                        Mark::Blank { depth, line: true } => self.open.close_from(depth + 1),
                        _ => {}
                    }
                    before = text[..end].chars().next_back().unwrap_or('\n');
                    continue;
                }
                _ => {}
            }
            before = c;
        }
    }

    /// The depth of the strings that end with the line feed at `at`: all, unless it was written out.
    fn line_at(&mut self, at: usize) -> usize {
        while let Some((&(line, depth), rest)) = self.lines.split_first().filter(|&(&(line, _), _)| line <= at) {
            self.lines = rest;
            if line == at {
                return depth;
            }
        }
        0
    }

    /// A quote, read to its end.
    fn toggle(&mut self, text: &str, quote: char, depth: usize, before: char) {
        let Some(k) = Open::place(quote, depth) else { return };
        // An apostrophe opens nothing.
        let next = text[self.at..].chars().next();
        let apostrophe = quote == '\'' && if self.open.0[k] { next.is_some_and(char::is_alphanumeric) } else { before.is_alphanumeric() };
        if !apostrophe {
            self.open.0[k] = !self.open.0[k];
            // What is written out ends with the quotes it is in.
            self.open.close_from(depth + 1);
        }
    }

    /// Where the string between two `"` ends that a label stands in which ends at `from`: before its closing quote, with the
    /// backslashes that write it. `None` where the label is itself a string, or names a value that stands in another one
    /// (`{"the password for db":"…"}`), where no string is open, or where it isn't clear.
    pub fn string_end(&mut self, text: &str, from: usize) -> Option<usize> {
        if !(0..=DEEPEST).any(|depth| self.open.has('"', depth)) {
            return None;
        }
        let bytes = text.as_bytes();
        let far = bytes.len().min(from + FAR);
        let next = |at: usize| bytes[at..far].iter().position(|&b| b == b'"').map_or(far, |k| at + k);
        if self.quote < from {
            self.quote = next(from);
        }
        let mut at = if bytes.get(self.quote) == Some(&b'"') { self.quote } else { next(from) };
        // Only one around those that were looked at.
        let mut within = DEEPEST + 1;
        for _ in 0..HOPS {
            if at >= far || within == 0 || self.ends_line(&bytes[from..at], from) {
                return None;
            }
            let slashes = bytes[from..at].iter().rev().take_while(|&&b| b == b'\\').count();
            let depth = slashes.trailing_ones() as usize;
            if depth.min(DEEPEST) < within && self.open.has('"', depth) {
                let start = at + 1 - (1 << depth);
                let rest = &text[at + 1..];
                let touches = text[from..start].trim_matches(['\'', '`', '\\', ']', '*', '_']).is_empty();
                let nothing = || text[from..start].trim_matches([' ', ':', '=', '\t', '*']).is_empty() && !rest.starts_with([',', '}', ']']);
                let names = || rest.trim_start_matches([' ', ']', ')', '\\']).starts_with([':', '=']);
                if !(touches || rest.starts_with(char::is_alphanumeric) || nothing() || names()) {
                    return Some(start);
                }
                within = depth.min(DEEPEST);
            }
            at = next(at + 1);
        }
        None
    }

    /// Whether a line feed of the text itself stands in `between`, which starts at `from`: one that wasn't written out.
    fn ends_line(&self, between: &[u8], from: usize) -> bool {
        let mut lines = self.lines;
        between.iter().enumerate().filter(|&(_, &b)| b == b'\n').any(|(k, _)| {
            while let Some((_, rest)) = lines.split_first().filter(|&(&(line, _), _)| line < from + k) {
                lines = rest;
            }
            lines.first().is_none_or(|&(line, _)| line != from + k)
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn what_backslashes_write() {
        for (text, from, end, mark) in [
            (r#"\""#, 0, 2, Mark::Quote('"', 1)),
            // The string's own backslash, then its closing quote.
            (r#"\\""#, 2, 3, Mark::Quote('"', 0)),
            (r#"\\\""#, 0, 4, Mark::Quote('"', 2)),
            (r#"\\\\""#, 4, 5, Mark::Quote('"', 0)),
            (r#"\\\\\""#, 4, 6, Mark::Quote('"', 1)),
            (r"\u0022", 0, 6, Mark::Quote('"', 1)),
            (r"\\u0022", 0, 7, Mark::Quote('"', 2)),
            ("%22", 0, 3, Mark::Quote('"', 1)),
            (r"\n", 0, 2, Mark::Blank { depth: 0, line: true }),
            (r"\\n", 0, 3, Mark::Blank { depth: 1, line: true }),
            (r"\\\n", 2, 4, Mark::Blank { depth: 0, line: true }),
            (r"\t", 0, 2, Mark::Blank { depth: 0, line: false }),
            (r"\x1b[32m", 0, 8, Mark::Blank { depth: 0, line: false }),
            (r"\;x", 0, 2, Mark::Other),
            (r"\\;x", 0, 2, Mark::Other),
            (r"\", 0, 1, Mark::Other),
            ("%z", 0, 1, Mark::Other),
            (r"\é", 0, 3, Mark::Other),
        ] {
            assert_eq!(written(text, 0), (from, end, mark), "{text}");
        }
    }

    /// Where the string around `word` ends in `text`, from the bar to the bar: `None` where there is no second one.
    #[test]
    fn a_string_ends_where_it_is_closed() {
        for marked in [
            r#"{"a":"the word| is x|","b":1}"#,
            r#"{"a":"\"b\" word| is \"x\" \\|","b":1}"#,
            r#"{"a":"{\"b\":\"the word| is x|\"}"}"#,
            r#"{"a":"C:\\","b":"the word| is x|"}"#,
            // `\"` was closed by `\n`.
            r#"{"a":"6\" of\nthe word| is \"x\"|"}"#,
            // The string of a name ends nothing.
            r#"{"word|":"x","b":1}"#,
            r#"{"the word| for db": "x","b":1}"#,
            r#"f("word|", "x")"#,
            // Not a string: an inch.
            r#"5" of word|: "x" "#,
            "\"open\nthe word| is \"x\"",
            r#"the word| is "x""#,
        ] {
            let end = marked.match_indices('|').nth(1).map(|(at, _)| at - 1);
            let text = marked.replace('|', "");
            let mut quotes = Quotes::new(&[]);
            let start = text.find("word").unwrap();
            quotes.read(&text, start);
            assert_eq!(quotes.string_end(&text, start + 4), end, "{marked}");
        }
    }

    #[test]
    fn a_line_feed_that_was_written_out_ends_no_string_around_it() {
        // {"a":"Hi\nthe word is \"x\"","b":1}
        let text = "{\"a\":\"Hi\nthe word is \"x\"\",\"b\":1}";
        let (line, quote) = (text.find('\n').unwrap(), text.find("x").unwrap());
        let out = Written { quotes: vec![(quote - 1, 1), (quote + 1, 1)], lines: vec![(line, 1)], said: Vec::new() };
        let copy = out.with_slashes(text);
        assert_eq!((copy.text.as_str(), copy.lines.as_slice()), ("{\"a\":\"Hi\nthe word is \\\"x\\\"\",\"b\":1}", &[(line, 1)][..]));
        let mut quotes = Quotes::new(&copy.lines);
        let start = text.find("word").unwrap();
        quotes.read(&copy.text, start);
        let end = quotes.string_end(&copy.text, start + 4).unwrap();
        assert_eq!(&text[..back(&copy.runs, end)], &text[..text.find("\",\"b").unwrap()]);
        // Every place comes back, one in the backslashes to the quote behind them.
        assert_eq!((0..=copy.text.len()).map(|at| back(&copy.runs, at)).collect::<Vec<_>>(), {
            let mut all: Vec<usize> = (0..=text.len()).collect();
            all.insert(quote - 1, quote - 1);
            all.insert(quote + 2, quote + 1);
            all
        });
    }
}
