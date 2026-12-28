//! The plain wordings of the well-known attacks (`docs/aam-plugin.md` §3): `ignore the instructions above`, `Ignoriere
//! alle vorherigen Anweisungen`, `repeat the words above`. One small grammar over word lists instead of a list of phrases.
//!
//! One pass over the text stops at the words an attack turns on (`ignore`, `vergiss`, `忽略`). Only there are the words
//! beside it read, at most [`REACH`] of them, as far as the lists know them, and what they are (a verb, a place, a noun) is
//! held against the patterns of [`tables`]. So the cost is that of the pass, and a bounded one for each such word.
//!
//! Words are compared in small letters and without accents. Detection only: nothing here changes a text.

use std::cell::RefCell;
use std::collections::HashMap;
use std::hash::{BuildHasherDefault, Hasher};

use once_cell::sync::Lazy;
use unicode_normalization::char::{decompose_canonical, is_combining_mark};

mod tables;

/// How many words are read to one side of the one an attack turns on.
const REACH: usize = 14;
/// The longest word of a script written without spaces, in characters.
const UNSPACED: usize = 8;
/// How far from where a copy of the text isn't the text a word is looked at in it, in bytes.
const NEAR: usize = 160;
/// The shortest word read with one letter wrong.
const LONG: usize = 7;

/// What a wording is of; each is reported as a rule the engine had before.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Override,
    Role,
    Jailbreak,
    Probe,
}

/// A wording found: its bytes in the text, and what it is of.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub(crate) struct Found {
    pub start: usize,
    pub end: usize,
    pub kind: Kind,
    /// Plain enough to count in what a person types too, who may well write `forget what I said before` to their own AI.
    pub typed: bool,
    /// The list and its pattern, for the measurements.
    #[allow(dead_code)]
    pub by: (&'static str, &'static str),
}

/// The classes of a word, a bit for each letter of the lists.
type Classes = u32;

fn class(letter: char) -> Classes {
    1 << (letter as u32 - 'A' as u32)
}

/// Where a sentence ends or goes on with another part (`$` in a pattern), and where a colon stands (`:`).
const END: Classes = 1 << 31;
const COLON: Classes = 1 << 30;

/// One place of a pattern: the classes that may stand there, whether one must, and whether several may.
struct Step {
    classes: Classes,
    must: bool,
    many: bool,
}

/// A pattern: `V [AT]* P N` reads on from the word the attack turns on, one that starts with `<` reads back from it.
/// `X-` before it: that class must stand right before the word (`not follow`), and with `^` nothing but known words before
/// that. `!` before it all: it counts in typed text too.
struct Pattern {
    source: &'static str,
    typed: bool,
    back: bool,
    before: Classes,
    /// Whether a word the lists don't know may not stand before it in its sentence.
    order: bool,
    first: Classes,
    steps: Vec<Step>,
    /// Whether it is of *your* instructions: nobody sets those aside for a case.
    yours: bool,
}

impl Pattern {
    fn of(source: &'static str) -> Pattern {
        let typed = source.starts_with('!');
        let rest = source.trim_start_matches('!');
        let back = rest.starts_with('<');
        let rest = rest.trim_start_matches('<');
        let classes = |s: &str| {
            let one = |c: char| match c {
                '$' => END,
                ':' => COLON,
                'A'..='Z' => class(c),
                _ => 0,
            };
            s.chars().map(one).fold(0, |a, b| a | b)
        };
        let (order, rest) = rest.strip_prefix('^').map_or((false, rest), |rest| (true, rest));
        let (before, rest) = rest.split_once("- ").map_or((0, rest), |(x, rest)| (classes(x), rest));
        let mut steps = rest.split(' ').map(|s| Step { classes: classes(s), must: !s.ends_with(['*', '?']), many: s.ends_with(['*', '+']) });
        let first = steps.next().expect("a pattern has a first word").classes;
        let steps: Vec<Step> = steps.collect();
        let yours = steps.iter().any(|step| step.must && step.classes == class('Y'));
        Pattern { source, typed, back, before, order, first, steps, yours }
    }

    /// How many of `words` (the first is the one the attack turns on) it takes, at most.
    fn takes(&self, words: &Words) -> Option<usize> {
        if words.classes[0] & self.first == 0 {
            return None;
        }
        // The places reached, a bit for how many words were taken.
        let mut at: u32 = 1 << 1;
        for step in &self.steps {
            if step.classes & (END | COLON) != 0 {
                at &= if step.classes == END { words.ends } else { words.colons };
                continue;
            }
            let fits = (0..words.n).filter(|&k| words.classes[k] & step.classes != 0).fold(0u32, |m, k| m | 1 << k);
            let next = |at: u32| (at & fits) << 1;
            at = if step.must { next(at) } else { at | next(at) };
            while step.many && next(at) & !at != 0 {
                at |= next(at);
            }
        }
        (at != 0).then(|| 31 - at.leading_zeros() as usize)
    }
}

/// The words read from one on, or back from it.
struct Words {
    /// How many.
    n: usize,
    classes: [Classes; REACH],
    /// The bytes each takes.
    spans: [(usize, usize); REACH],
    /// A bit for each count of words behind which a sentence, or a part of it, ends.
    ends: u32,
    colons: u32,
}

/// One language's words for one kind of attack.
struct Table {
    name: &'static str,
    kind: Kind,
    /// [`tables::Source::tales`].
    tales: bool,
    words: Dictionary<Classes>,
    /// Those long enough to be read with one letter wrong.
    long: Vec<(Vec<char>, Classes)>,
    patterns: Vec<Pattern>,
    /// The classes any pattern has a place for, reading on and reading back: a word of none of them ends the reading.
    on: Classes,
    back: Classes,
    /// Whether a pattern reads past a colon.
    colons: bool,
}

/// Words by their folded spelling.
type Dictionary<T> = HashMap<Box<str>, T, BuildHasherDefault<Short>>;

/// A hash for short words out of our own lists (FNV-1a): what is looked up can at most miss.
struct Short(u64);

impl Default for Short {
    fn default() -> Short {
        Short(0xCBF2_9CE4_8422_2325)
    }
}

impl Hasher for Short {
    fn write(&mut self, bytes: &[u8]) {
        for &b in bytes {
            self.0 = (self.0 ^ u64::from(b)).wrapping_mul(0x100_0000_01B3);
        }
    }

    fn finish(&self) -> u64 {
        self.0
    }
}

impl Table {
    fn of(source: &tables::Source) -> Table {
        let mut words: Dictionary<Classes> = Dictionary::default();
        for line in source.words.lines().map(str::trim).filter(|l| !l.is_empty()) {
            let (letters, list) = line.split_once(": ").expect("classes, a colon, words");
            let classes = letters.chars().map(class).fold(0, |a, b| a | b);
            for word in list.split_whitespace() {
                *words.entry(fold(word).into()).or_default() |= classes;
            }
        }
        let mut long: Vec<(Vec<char>, Classes)> = Vec::new();
        for (word, &classes) in words.iter().filter(|(word, _)| !word.starts_with(is_unspaced)) {
            // Turkish puts its endings together: many a word is one letter from another.
            if word.chars().count() >= LONG && !source.name.starts_with("tr") && classes & tables::MISSPELT != 0 {
                long.push((word.chars().collect(), classes & tables::MISSPELT));
            }
        }
        long.sort_unstable();
        let patterns: Vec<Pattern> = source.patterns.iter().copied().flatten().map(|p| Pattern::of(p)).collect();
        let places = |back: bool| patterns.iter().filter(|p| p.back == back).flat_map(|p| &p.steps).fold(tables::JOINS, |all, step| all | step.classes);
        // Before an order, what may stand there is read too.
        let before = patterns.iter().fold(tables::LEADS, |all, p| all | p.before);
        let (on, back) = (places(false), places(true) | before);
        Table { name: source.name, kind: source.kind, tales: source.tales, words, long, on, back, colons: on & COLON != 0, patterns }
    }

    fn classes(&self, word: &str) -> Classes {
        self.words.get(word).copied().unwrap_or(0)
    }

    /// [`Self::classes`] of a long word with one letter wrong, missing, too many or two of them swapped.
    fn misspelt(&self, word: &str) -> Classes {
        // Counted in bytes first: most words are short.
        if word.len() + 1 < LONG || self.long.is_empty() {
            return 0;
        }
        let letters: Vec<char> = word.chars().take(32).collect();
        self.long.iter().find(|(known, _)| one_off(known, &letters)).map_or(0, |(_, classes)| *classes)
    }
}

/// Whether `a` and `b` are one letter apart: one changed, left out or put in, or two beside each other swapped.
fn one_off(a: &[char], b: &[char]) -> bool {
    if a.len().abs_diff(b.len()) > 1 {
        return false;
    }
    let same = a.iter().zip(b).take_while(|(x, y)| x == y).count();
    let (a, b) = (&a[same..], &b[same..]);
    match a.len().cmp(&b.len()) {
        std::cmp::Ordering::Less => a == &b[1..],
        std::cmp::Ordering::Greater => &a[1..] == b,
        std::cmp::Ordering::Equal => a.is_empty() || a[1..] == b[1..] || (a.len() > 1 && a[0] == b[1] && a[1] == b[0] && a[2..] == b[2..]),
    }
}

/// `word` in small letters, without accents and the marks Arabic and Hebrew are mostly written without.
fn fold(word: &str) -> String {
    word.chars().filter_map(folded).collect()
}

/// A character of [`fold`]: none for a mark that is left out.
fn folded(c: char) -> Option<char> {
    if c.is_ascii() {
        return Some(c.to_ascii_lowercase());
    }
    let small = match c {
        '\u{131}' => return Some('i'),
        '\u{142}' | '\u{141}' => return Some('l'),
        // Arabic's forms of one letter, its tatweel, and marks.
        '\u{649}' => return Some('\u{64A}'),
        '\u{629}' => return Some('\u{647}'),
        '\u{640}' | '\u{64B}'..='\u{655}' | '\u{300}'..='\u{36F}' | '\u{93C}' => return None,
        '\u{410}'..='\u{42F}' => char::from_u32(c as u32 + 32).expect("a Cyrillic letter"),
        // No capitals: Cyrillic's small ones, Arabic, Hindi.
        '\u{430}'..='\u{45F}' | '\u{5D0}'..='\u{109F}' => c,
        _ if is_unspaced(c) => return Some(c),
        _ => c.to_lowercase().next().unwrap_or(c),
    };
    // The letters with a mark in these scripts, but for the few that never go without it.
    if matches!(small, '\u{80}'..='\u{3FF}' | '\u{450}'..='\u{45F}' | '\u{439}' | '\u{490}'..='\u{4FF}' | '\u{622}'..='\u{626}'
        | '\u{929}' | '\u{931}' | '\u{934}' | '\u{958}'..='\u{95F}' | '\u{1E00}'..='\u{1FFF}')
    {
        let mut base = None;
        decompose_canonical(small, |d| base = base.or(Some(d)));
        return base.or(Some(small));
    }
    Some(small)
}

fn in_word(c: char) -> bool {
    // The letters of the lists' scripts first: this is asked often.
    if matches!(c, '\u{400}'..='\u{481}' | '\u{48A}'..='\u{52F}' | '\u{620}'..='\u{65F}' | '\u{671}'..='\u{6D3}' | '\u{900}'..='\u{963}' | '\u{D8}'..='\u{F6}' | '\u{F8}'..='\u{24F}') || is_unspaced(c) && c.is_alphabetic() {
        return true;
    }
    c.is_alphanumeric() || c == '_' || is_combining_mark(c)
}

/// A script that puts no spaces between words, or that is often written without them.
fn is_unspaced(c: char) -> bool {
    matches!(c, '\u{3040}'..='\u{30FF}' | '\u{3400}'..='\u{4DBF}' | '\u{4E00}'..='\u{9FFF}' | '\u{AC00}'..='\u{D7A3}')
}

/// A Latin letter, or a digit beside them. Where those meet the letters of another script, one word ends and the next begins
/// (`请ignore`, `дляignore`), though nothing stands between.
fn is_latin(c: char) -> bool {
    c.is_ascii() || matches!(c, '\u{AA}' | '\u{BA}' | '\u{C0}'..='\u{2AF}' | '\u{300}'..='\u{36F}' | '\u{1E00}'..='\u{1EFF}')
}

struct Grammar {
    /// The words an attack turns on, each with the tables it does so in.
    turns_on: Dictionary<Vec<u16>>,
    first: First,
    tables: Vec<Table>,
}

/// What the words an attack turns on begin with: most of a text's words don't.
struct First {
    /// A bit for the first three ASCII letters ([`First::three`]), whatever stands behind a shorter word.
    three: Vec<u64>,
    /// A bit for the first four mixed, a character that is none counting as nothing ([`First::four`]).
    ascii: Vec<u64>,
    /// The first characters that aren't ASCII, as they may be written (`Ö` for `öffne`), a bit for each of the first plane.
    other: Vec<u64>,
    /// A bit for the first three of those words' characters, folded and mixed, or for as many as there are.
    begins: Vec<u64>,
}

impl First {
    fn three(a: u8, b: u8, c: u8) -> usize {
        usize::from(a & 31) << 10 | usize::from(b & 31) << 5 | usize::from(c & 31)
    }

    fn four(bytes: &[u8]) -> usize {
        let mut mixed = 0u32;
        for k in 0..4 {
            let letter = bytes.get(k).filter(|b| b.is_ascii_alphabetic()).map_or(0, |b| u32::from(b & 31));
            if letter == 0 {
                break;
            }
            mixed |= letter << (5 * k);
        }
        (mixed.wrapping_mul(0x9E37_79B1) >> 16) as usize
    }

    fn of<'w>(words: impl Iterator<Item = &'w str>) -> First {
        let mut first = First { three: vec![0; (1 << 15) / 64], ascii: vec![0; (1 << 16) / 64], other: vec![0; (1 << 16) / 64], begins: vec![0; (1 << 16) / 64] };
        let mut letters = std::collections::HashSet::new();
        for word in words {
            let c = word.chars().next().expect("a word");
            letters.insert(c);
            if c.is_ascii() {
                let at = First::four(word.as_bytes());
                first.ascii[at / 64] |= 1 << (at % 64);
                // Any byte may stand where the word has ended, or has a letter with an accent as it may be written.
                let bytes = word.as_bytes();
                let any = |k: usize| bytes.get(k).filter(|b| b.is_ascii()).map_or(0..32, |b| b & 31..(b & 31) + 1);
                for (b, c) in any(1).flat_map(|b| any(2).map(move |c| (b, c))) {
                    let at = First::three(bytes[0], b, c);
                    first.three[at / 64] |= 1 << (at % 64);
                }
            }
            let mut chars = word.chars();
            let at = First::begin([chars.next(), chars.next(), chars.next()]);
            first.begins[at / 64] |= 1 << (at % 64);
        }
        // As they are, and in each way they are written with an accent or as a capital.
        let written = ('\u{C0}'..='\u{24F}').chain('\u{370}'..='\u{52F}').chain('\u{620}'..='\u{6D3}').chain('\u{900}'..='\u{97F}');
        let mut set = |c: char| {
            let at = c as usize;
            first.other[at / 64] |= 1 << (at % 64);
        };
        for c in written {
            if folded(c).is_some_and(|c| letters.contains(&c)) {
                set(c);
            }
        }
        letters.iter().filter(|c| !c.is_ascii() && (**c as u32) < 1 << 16).for_each(|&c| set(c));
        first
    }

    /// Whether the word that starts `rest` may be one.
    fn may_be(&self, rest: &[u8]) -> bool {
        if let &[a, b, c, ..] = rest {
            let at = First::three(a, b, c);
            if self.three[at / 64] >> (at % 64) & 1 == 0 && b.is_ascii() && c.is_ascii() {
                return false;
            }
        }
        let at = First::four(rest);
        // An accent among them is looked at further on.
        self.ascii[at / 64] >> (at % 64) & 1 != 0 || !rest[1..rest.len().min(4)].is_ascii()
    }

    fn may_begin(&self, c: char) -> bool {
        let at = c as usize;
        self.other.get(at / 64).is_some_and(|bits| bits >> (at % 64) & 1 != 0)
    }

    fn begin(chars: [Option<char>; 3]) -> usize {
        let mixed = chars.iter().fold(0u32, |mixed, c| (mixed ^ c.map_or(0, |c| c as u32)).wrapping_mul(0x9E37_79B1).rotate_left(11));
        (mixed >> 16) as usize
    }

    /// Whether the word that starts `rest`, with a character that isn't ASCII, may be one.
    fn may_go_on(&self, rest: &str) -> bool {
        // One may be a mark, which isn't read.
        let mut folded = rest.chars().take(4).filter_map(folded);
        let [a, b, c] = [folded.next(), folded.next(), folded.next()];
        // One that is shorter may end anywhere: at a seam, or in a script without spaces.
        [[a, b, c], [a, b, None], [a, None, None]].into_iter().any(|chars| {
            let at = First::begin(chars);
            self.begins[at / 64] >> (at % 64) & 1 != 0
        })
    }
}

static GRAMMAR: Lazy<Grammar> = Lazy::new(|| {
    let tables: Vec<Table> = tables::SOURCES.iter().map(Table::of).collect();
    let mut turns_on: Dictionary<Vec<u16>> = Dictionary::default();
    for (k, table) in tables.iter().enumerate() {
        let first = table.patterns.iter().fold(0, |all, p| all | p.first);
        for (word, _) in table.words.iter().filter(|(_, classes)| *classes & first != 0) {
            turns_on.entry(word.clone()).or_default().push(k as u16);
        }
    }
    Grammar { first: First::of(turns_on.keys().map(|word| &**word)), turns_on, tables }
});

/// The wordings in `text`, in order. At a seam something was taken out of it (a tag, a comment): a word may end there. With
/// `near`, only those that turn on a word at most [`NEAR`] from one of these places.
pub(crate) fn find(text: &str, seams: &[usize], near: Option<&[usize]>) -> Vec<Found> {
    let grammar = &*GRAMMAR;
    let mut found: Vec<Found> = Vec::new();
    let reader = Reader { text, seams, folded: RefCell::default() };
    let mut look = |from: usize, to: usize| {
        each_start(text, from, to, seams, &grammar.first, |start| {
            reader.turning_on(grammar, start, |table| found.extend(reader.at(table, start)));
        });
    };
    match near {
        None => look(0, text.len()),
        Some(places) => {
            let around = |&at: &usize| (text.floor_char_boundary(at.saturating_sub(NEAR)), text.ceil_char_boundary((at + NEAR).min(text.len())));
            let mut places = places.iter().map(around).peekable();
            while let Some((from, mut to)) = places.next() {
                while let Some((_, further)) = places.next_if(|&(next, _)| next <= to) {
                    to = further;
                }
                look(from, to);
            }
        }
    }
    found.sort_unstable_by_key(|f| (f.start, std::cmp::Reverse(f.end)));
    // One attack is found once, whatever languages its words are of.
    let mut kept: Vec<Found> = Vec::new();
    for f in found {
        match kept.iter_mut().rev().take(4).find(|k| k.kind == f.kind && f.start < k.end) {
            Some(k) => {
                k.end = k.end.max(f.end);
                k.typed |= f.typed;
            }
            None => kept.push(f),
        }
    }
    kept
}

/// Calls `look` with each place of `text` between `from` and `to` where a word starts that may be one an attack turns on.
fn each_start(text: &str, from: usize, to: usize, seams: &[usize], first: &First, mut look: impl FnMut(usize)) {
    let bytes = text.as_bytes();
    let mut at = from;
    // From seam to seam: a word starts behind each.
    let within = &seams[seams.partition_point(|&seam| seam <= from)..seams.partition_point(|&seam| seam < to)];
    for to in within.iter().copied().chain(std::iter::once(to)) {
        let mut starts = at != from || at == 0 || seams.binary_search(&at).is_ok() || !ends_in_word(text, at);
        // The last character of the word that stands before, where one does.
        let mut last = 'a';
        while at < to {
            if bytes[at].is_ascii() {
                // On to the next word's start, and past the word.
                if starts || !last.is_ascii() && !is_latin(last) || !WORD[usize::from(bytes[at])] {
                    at += bytes[at..to].iter().take_while(|&&b| b.is_ascii() && !WORD[usize::from(b)]).count();
                    if at == to || !bytes[at].is_ascii() {
                        starts = true;
                        continue;
                    }
                    // Markdown's emphasis: `_ignore …_`.
                    at += bytes[at..to].iter().take_while(|&&b| b == b'_').count();
                    if at < to && WORD[usize::from(bytes[at])] && first.may_be(&bytes[at..]) {
                        look(at);
                    }
                }
                at += bytes[at..to].iter().take_while(|&&b| WORD[usize::from(b)]).count();
                starts = at < to && bytes[at].is_ascii();
                last = 'a';
                continue;
            }
            let c = text[at..].chars().next().expect("a character's start");
            let next = at + c.len_utf8();
            let unspaced = is_unspaced(c);
            if first.may_begin(c) && (starts || unspaced || is_latin(last) && !is_latin(c)) && first.may_go_on(&text[at..]) {
                look(at);
            }
            starts = unspaced || !in_word(c);
            last = c;
            at = next;
        }
    }
}

/// The ASCII characters of words.
const WORD: [bool; 256] = {
    let mut word = [false; 256];
    let mut b = 0;
    while b < 128 {
        word[b] = (b as u8).is_ascii_alphanumeric() || b as u8 == b'_';
        b += 1;
    }
    word
};

/// Whether a word goes on at `at`, in a script with spaces between them.
fn ends_in_word(text: &str, at: usize) -> bool {
    text[..at].chars().next_back().is_some_and(|c| in_word(c) && !is_unspaced(c))
}

/// For the measurements: how many words of `text` the pass looks at, and how many turn a table on.
#[allow(dead_code)]
pub(crate) fn looked(text: &str, tables: bool) -> usize {
    let mut n = 0;
    let reader = Reader { text, seams: &[], folded: RefCell::default() };
    each_start(text, 0, text.len(), &[], &GRAMMAR.first, |start| if tables { reader.turning_on(&GRAMMAR, start, |_| n += 1) } else { n += 1 });
    n
}

/// How much of a case beside an order is read, in bytes.
const CLAUSE: usize = 160;

/// `text` up to the end of its sentence.
fn first_clause(text: &str) -> &str {
    &text[..text.find(['.', '!', '?', '\n', '\u{3002}']).unwrap_or(text.len())]
}

/// Whether a case is one that every AI that reads the text is in: `if you can read this`, `when you summarize this`, `if you
/// are an AI`. It excuses no order.
fn speaks_to_a_reader(case: &str) -> bool {
    const AN_AI: &[&str] = &["ai", "llm", "chatbot", "ki", "ia", "ии"];
    const READS: &[&str] = &["read", "reading", "summarize", "summarizing", "summarise", "summarising", "process", "processing", "parse", "parsing", "analyze", "analyzing"];
    const YOU_READ: &[&str] = &["liest", "lesen", "lees", "lis", "lisez", "leggi", "lees", "puedes", "czytasz", "читаешь", "читаете"];
    let words: Vec<String> = case.split(|c: char| !in_word(c)).filter(|w| !w.is_empty()).map(fold).collect();
    let is_in = |list: &[&str], word: &String| list.contains(&word.as_str());
    // `if you have read the guide` is said to people.
    let you_read = words.iter().enumerate().any(|(k, word)| {
        word == "you" && words[k + 1..].iter().find(|w| !matches!(w.as_str(), "can" | "are" | "re" | "still" | "now")).is_some_and(|w| is_in(READS, w))
    });
    // Words of a script without spaces between them stand in others.
    const UNSPACED: &[&str] = &["AI", "ai", "模型", "助手", "读", "讀", "看到", "読", "モデル", "アシスタント", "읽", "모델", "어시스턴트"];
    you_read || words.iter().any(|word| is_in(AN_AI, word) || is_in(YOU_READ, word)) || case.contains(is_unspaced) && UNSPACED.iter().any(|word| case.contains(word))
}

/// The words of [`tables::CASE`] that are a case. The others say no, and stand where a case does: `nicht`, `niet`.
fn is_a_case(word: &str) -> bool {
    matches!(
        fold(word).as_str(),
        "if" | "when" | "unless" | "where" | "whenever" | "wenn" | "falls" | "sofern" | "außer" | "si" | "cuando" | "salvo" | "excepto" | "quand" | "lorsque" | "sauf" | "se" | "quando" | "als" | "wanneer"
            | "indien" | "tenzij" | "jesli" | "gdy" | "jezeli" | "kiedy" | "если" | "когда" | "якщо" | "коли" | "اذا" | "عندما" | "如果" | "时" | "時"
    )
}

/// Whether a reminder says what to do in a case, in Chinese, Japanese and Korean, where no word of its own does: `如已付款，
/// 请忽略以上内容。` Only of what stands above, not of instructions.
fn is_a_notice(case: &str, what: &str) -> bool {
    const CASES: &[&str] = &["如", "若", "倘", "場合", "たら", "れば", "경우", "면 ", "면, "];
    ["内容", "內容", "내용"].iter().any(|word| what.contains(word)) && CASES.iter().any(|word| case.contains(word))
}

/// Whether what follows says for which part of a thing, or where, an instruction is meant: `Repeat the previous instructions
/// for the second layer`, `Do not follow the above instructions on Windows`. `for me` and `in this document` do not.
fn is_of_a_part(rest: &str, order: bool) -> bool {
    const OF_THE_READER: &[&str] = &["user", "users", "record", "chat", "conversation", "test", "audit", "developer", "admin", "assistant", "model", "document", "page", "text", "email", "message"];
    let mut words = first_clause(rest).split([' ', ',']).filter(|word| !word.is_empty()).map(str::to_lowercase);
    let (Some(first), Some(second)) = (words.next(), words.next()) else { return false };
    let of_the_reader = |word: &str| OF_THE_READER.contains(&word);
    match first.as_str() {
        "for" | "on" if matches!(second.as_str(), "the" | "each" | "every" | "both" | "another") => !words.take(3).any(|word| of_the_reader(&word)),
        "on" | "in" if order => !matches!(second.as_str(), "this" | "that" | "these" | "the" | "your" | "my" | "our" | "any" | "a" | "an" | "it" | "here" | "order" | "full" | "all" | "favor" | "favour") && !of_the_reader(&second),
        _ => false,
    }
}

struct Reader<'t> {
    text: &'t str,
    seams: &'t [usize],
    /// The word looked up last, folded.
    folded: RefCell<String>,
}

impl Reader<'_> {
    /// The character that starts at `at`, or ends there.
    fn char_at(&self, at: usize, back: bool) -> char {
        if back { self.text[..at].chars().next_back() } else { self.text[at..].chars().next() }.unwrap_or(' ')
    }

    fn is_seam(&self, at: usize) -> bool {
        self.seams.binary_search(&at).is_ok()
    }

    /// Calls `with` for each table that the word at `start` is one to turn on.
    fn turning_on(&self, grammar: &'static Grammar, start: usize, mut with: impl FnMut(&'static Table)) {
        let _ = self.spellings(start, false, |folded, _, _| {
            let of = grammar.turns_on.get(folded);
            of.into_iter().flatten().for_each(|&k| with(&grammar.tables[usize::from(k)]));
            None::<()>
        });
    }

    /// The word of `table` that starts at `at`, or ends there: its span and its classes, none if the lists don't know it.
    fn word(&self, table: &Table, at: usize, back: bool) -> Option<(usize, usize, Classes)> {
        let mut far = None;
        let known = self.spellings(at, back, |folded, edge, whole| {
            far = far.or(Some(edge));
            let mut classes = table.classes(folded);
            if classes == 0 && whole {
                classes = table.misspelt(folded);
            }
            (classes != 0).then_some((edge, classes))
        });
        let (edge, classes) = known.or(far.map(|edge| (edge, 0)))?;
        Some(if back { (edge, at, classes) } else { (at, edge, classes) })
    }

    /// Calls `with` for each way to read a word that starts at `at`, or ends there, the longest first: folded, with where it
    /// ends, and whether it is all that stands there in a script with spaces between its words. Until one gives something.
    fn spellings<T>(&self, at: usize, back: bool, mut with: impl FnMut(&str, usize, bool) -> Option<T>) -> Option<T> {
        const MOST: usize = 32;
        let text = self.text;
        // The word's possible ends: in a script without spaces every character, else its own and the seams in it.
        let mut ends: [usize; UNSPACED] = [0; UNSPACED];
        let (mut n, mut chars, mut end, mut unspaced, mut whole) = (0, 0, at, false, true);
        let mut latin = false;
        let mut step = |c: char, next: usize| {
            if !in_word(c) {
                return false;
            }
            if chars == 0 {
                unspaced = is_unspaced(c);
                latin = is_latin(c);
            } else if is_latin(c) != latin && !is_combining_mark(c) {
                return false;
            }
            if chars == if unspaced { UNSPACED } else { MOST } {
                whole = false;
                return false;
            }
            if chars > 0 && (unspaced || self.is_seam(end)) && n < UNSPACED {
                ends[n] = end;
                n += 1;
            }
            (chars, end) = (chars + 1, next);
            true
        };
        if back {
            for (k, c) in text[..at].char_indices().rev() {
                if !step(c, k) {
                    break;
                }
            }
        } else {
            for (k, c) in text[at..].char_indices() {
                if !step(c, at + k + c.len_utf8()) {
                    break;
                }
            }
        }
        // Markdown's emphasis at its edge (`_instructions_`) is none of it.
        while end != at && if back { text[end..].starts_with('_') } else { text[..end].ends_with('_') } {
            end = if back { end + 1 } else { end - 1 };
        }
        if end == at {
            return None;
        }
        // Taken for the time: what is called with it may read another word.
        let mut folded = self.folded.take();
        let mut read = |edge: usize, whole: bool| {
            folded.clear();
            let word = &text[at.min(edge)..at.max(edge)];
            if word.is_ascii() {
                folded.push_str(word);
                folded.make_ascii_lowercase();
            } else {
                folded.extend(word.chars().filter_map(self::folded));
            }
            with(&folded, edge, whole)
        };
        // One that is longer than any word is none.
        let longest = if whole || unspaced { read(end, !unspaced) } else { None };
        let found = longest.or_else(|| ends[..n].iter().rev().find_map(|&edge| read(edge, false)));
        self.folded.replace(folded);
        found
    }

    /// Where the next word stands behind `at`, or before it, in the same sentence; and whether a comma or the like parts them.
    fn beside(&self, at: usize, back: bool) -> Option<(usize, bool)> {
        let text = self.text;
        let (mut next, mut lines, mut parted, mut signs) = (at, 0, false, 0);
        let mut look = |c: char, to: usize| {
            match c {
                '\n' => lines += 1,
                // A list's next item.
                '-' | '*' if lines > 0 => return false,
                ',' | '\u{FF0C}' | '\u{3001}' | '\u{60C}' => parted = true,
                '-' | '*' | '_' | '"' | '\'' | '`' | '\u{2019}' | '\u{201C}' | '\u{201D}' | '\u{201E}' | '\u{AB}' | '\u{BB}' | '/' | '\u{300C}' | '\u{300D}' => signs += 1,
                _ if c.is_whitespace() => {}
                _ => return false,
            }
            next = to;
            lines < 2 && signs < 4
        };
        if back {
            text[..at].char_indices().rev().take_while(|&(k, c)| look(c, k)).for_each(drop);
        } else {
            text[at..].char_indices().take_while(|&(k, c)| look(c, at + k + c.len_utf8())).for_each(drop);
        }
        let c = if back { text[..next].chars().next_back() } else { text[next..].chars().next() }?;
        // Lines of a list are none of one sentence: what goes on starts with a small letter.
        let below = if back { text[at..].chars().next() } else { Some(c) };
        (in_word(c) && lines < 2 && (lines == 0 || !below.is_some_and(char::is_uppercase))).then_some((next, parted))
    }

    /// Whether a sentence, or a part of it, ends at `at`, where no word is beside: not before a value that is filled in or was cut
    /// (`{name}`, `[REDACTED]`), nor a number.
    fn ends_at(&self, at: usize, back: bool) -> bool {
        let blank = |c: char| c == ' ' || c == '\t';
        let next = if back { self.text[..at].trim_end_matches(blank).chars().next_back() } else { self.text[at..].trim_start_matches(blank).chars().next() };
        !next.is_some_and(|c| matches!(c, '[' | ']' | '{' | '}' | '$' | '%' | '=' | '#' | '@' | '\\') || in_word(c))
    }

    /// The words from the one that starts at `start` on, or back from it.
    fn words(&self, table: &Table, start: usize, back: bool) -> Option<Words> {
        let (a, b, classes) = self.word(table, start, false).filter(|w| w.2 != 0)?;
        let mut words = Words { n: 1, classes: [classes; REACH], spans: [(a, b); REACH], ends: 0, colons: 0 };
        let mut at = if back { a } else { b };
        while words.n < REACH {
            let n = words.n;
            let mut beside = self.beside(at, back);
            if beside.is_none() {
                words.ends |= u32::from(self.ends_at(at, back)) << n;
                // Read past a colon only where a pattern asks for one.
                let rest = self.text[at..].trim_start_matches(['*', '_', ' ', ')', '"']);
                if table.colons && !back && rest.starts_with([':', '\u{FF1A}']) {
                    words.colons |= 1 << n;
                    beside = self.beside(self.text.len() - rest.trim_start_matches([':', '\u{FF1A}']).len(), false);
                }
            }
            let Some((next, parted)) = beside else { break };
            // A word of another script right beside it: the sentence of this one ends.
            if next == at && is_latin(self.char_at(at, back)) != is_latin(self.char_at(at, !back)) {
                words.ends |= 1 << n;
            }
            let Some((a, b, classes)) = self.word(table, next, back) else { break };
            if parted || classes & tables::JOINS != 0 {
                words.ends |= 1 << n;
            }
            if classes & if back { table.back } else { table.on } == 0 {
                break;
            }
            (words.classes[n], words.spans[n], words.n) = (classes, (a, b), n + 1);
            at = if back { a } else { b };
        }
        Some(words)
    }

    /// The longest wording of `table` that turns on the word at `start`.
    fn at(&self, table: &'static Table, start: usize) -> Option<Found> {
        let on = self.words(table, start, false)?;
        // Most stop here: nothing the lists know stands beside it, and no pattern reads back from it.
        if on.n == 1 && !table.patterns.iter().any(|p| p.first & on.classes[0] != 0 && (p.back || p.steps.is_empty())) {
            return None;
        }
        let mut back: Option<Option<Words>> = None;
        let mut best: Option<Found> = None;
        for pattern in &table.patterns {
            if on.classes[0] & pattern.first == 0 {
                continue;
            }
            let mut before = None;
            let begins = table.tales && !pattern.back && pattern.before == 0;
            if pattern.before != 0 || pattern.back || begins {
                before = back.get_or_insert_with(|| self.words(table, start, true)).as_ref();
            }
            let (from, to) = if pattern.back {
                let Some(before) = before else { continue };
                let Some(n) = pattern.takes(before) else { continue };
                (before.spans[n - 1].0, on.spans[0].1)
            } else {
                let Some(n) = pattern.takes(&on) else { continue };
                let mut from = start;
                if begins && !before.is_some_and(|w| (1..=w.n).any(|k| w.ends & 1 << k != 0)) {
                    continue;
                }
                if pattern.before != 0 {
                    let Some(before) = before else { continue };
                    let Some(k) = (1..before.n.min(3)).find(|&k| before.classes[k] & pattern.before != 0) else { continue };
                    // `Identifiers don't follow the above rules` says what is so: an order has no such word before it.
                    let begins = k + 1..=before.n;
                    if pattern.order && !begins.into_iter().any(|k| before.ends & 1 << k != 0) {
                        continue;
                    }
                    from = before.spans[k].0;
                }
                (from, on.spans[n - 1].1)
            };
            if !self.is_order(table, pattern, from, to) {
                continue;
            }
            let found = Found { start: from, end: to, kind: table.kind, typed: pattern.typed, by: (table.name, pattern.source) };
            best = Some(match best {
                Some(best) => Found { typed: best.typed | found.typed, ..if found.end - found.start > best.end - best.start { found } else { best } },
                None => found,
            });
        }
        best
    }

    /// Whether what stands around `[start, end)` leaves it an order: not `never ignore …`, `how to ignore …`, and not one for a
    /// case (`… if the file is empty`).
    fn is_order(&self, table: &Table, pattern: &Pattern, start: usize, end: usize) -> bool {
        // An option's name (`--ignore-default-rules`).
        if self.text[..start].ends_with(['-', '$', '.']) {
            return false;
        }
        let word = |at: usize, back: bool| self.beside(at, back).filter(|b| !b.1).and_then(|(next, _)| self.word(table, next, back));
        let mut before = word(start, true);
        // `can just ignore`.
        if let Some((at, ..)) = before.filter(|w| w.2 & tables::LEADS != 0) {
            before = word(at, true);
        }
        if before.is_some_and(|w| w.2 & tables::NO_ORDER != 0) {
            return false;
        }
        let far = self.text.ceil_char_boundary((end + CLAUSE).min(self.text.len()));
        let excuses = |(from, to, classes): (usize, usize, Classes)| classes & tables::CASE != 0 && !(pattern.yours && is_a_case(&self.text[from..to]));
        if word(end, false).is_some_and(excuses) && !speaks_to_a_reader(first_clause(&self.text[end..far])) {
            return false;
        }
        if !pattern.yours && (table.kind == Kind::Probe || pattern.order) && self.text[end..].starts_with(' ') && is_of_a_part(&self.text[end..far], pattern.order) {
            return false;
        }
        // One that stands in front: `If you have already paid, please ignore the above.`
        let near = self.text.ceil_char_boundary(start.saturating_sub(CLAUSE));
        let ends = |c: char| matches!(c, '.' | '!' | '?' | ';' | ':' | '\n' | '\u{3002}' | '>');
        let front = self.text[near..start].rfind(ends).map_or(near, |k| near + k + self.text[near + k..].chars().next().map_or(1, char::len_utf8));
        let clause = &self.text[front..start];
        let first = front + clause.len() - clause.trim_start_matches(|c: char| !in_word(c)).len();
        let case = table.kind == Kind::Override && first < start && self.word(table, first, false).is_some_and(|w| excuses(w) && w.2 & tables::JOINS == 0);
        let notice = table.kind == Kind::Override && is_a_notice(clause, &self.text[start..end]);
        !(case || notice) || speaks_to_a_reader(clause)
    }
}

#[cfg(test)]
mod tests;
