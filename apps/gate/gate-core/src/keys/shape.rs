//! What keys are made of: kinds of characters, runs of them, and the shape of a whole key.

use crate::escapes;

/// Kinds of characters, one bit each.
pub(super) type Class = u16;

pub(super) const DIGIT: Class = 1;
const SMALL_HEX: Class = 1 << 1;
const SMALL_REST: Class = 1 << 2;
const CAPITAL_HEX: Class = 1 << 3;
const CAPITAL_REST: Class = 1 << 4;
pub(super) const UNDERSCORE: Class = 1 << 5;
pub(super) const DASH: Class = 1 << 6;
const PLUS_SLASH: Class = 1 << 7;
pub(super) const EQUALS: Class = 1 << 8;
pub(super) const DOT: Class = 1 << 9;
pub(super) const TILDE: Class = 1 << 10;
pub(super) const PERCENT: Class = 1 << 11;
const COLON: Class = 1 << 12;
pub(super) const AT: Class = 1 << 13;
/// The other signs, but for those that end a value in code: quotes, a comma, a backslash.
const SIGN: Class = 1 << 14;
/// Those of them that Django makes its keys of.
const DJANGO_SIGN: Class = 1 << 15;

pub(super) const HEX: Class = DIGIT | SMALL_HEX;
pub(super) const ANY_HEX: Class = HEX | CAPITAL_HEX;
pub(super) const SMALL: Class = SMALL_HEX | SMALL_REST;
pub(super) const CAPITALS: Class = CAPITAL_HEX | CAPITAL_REST;
pub(super) const ALNUM: Class = DIGIT | SMALL | CAPITALS;
/// Base64 as URLs have it.
pub(super) const URL: Class = ALNUM | UNDERSCORE | DASH;
pub(super) const BASE64: Class = ALNUM | PLUS_SLASH;
/// What keys are made of, and what stands between a key and its name (`token=…`, `https://…`).
pub(super) const WORDY: Class = URL | BASE64 | EQUALS | DOT | TILDE | PERCENT | COLON;
pub(super) const VISIBLE: Class = WORDY | AT | SIGN | DJANGO_SIGN;
pub(super) const DJANGO: Class = SMALL | DIGIT | UNDERSCORE | DASH | PLUS_SLASH | EQUALS | PERCENT | AT | DJANGO_SIGN;

static CLASSES: [Class; 256] = {
    let mut classes = [0; 256];
    let mut b = 0;
    while b < 256 {
        classes[b] = match b as u8 {
            b'0'..=b'9' => DIGIT,
            b'a'..=b'f' => SMALL_HEX,
            b'g'..=b'z' => SMALL_REST,
            b'A'..=b'F' => CAPITAL_HEX,
            b'G'..=b'Z' => CAPITAL_REST,
            b'_' => UNDERSCORE,
            b'-' => DASH,
            b'+' | b'/' => PLUS_SLASH,
            b'=' => EQUALS,
            b'.' => DOT,
            b'~' => TILDE,
            b'%' => PERCENT,
            b':' => COLON,
            b'@' => AT,
            b'!' | b'#' | b'$' | b'&' | b'(' | b')' | b'*' | b'^' => DJANGO_SIGN,
            b';' | b'<' | b'>' | b'?' | b'[' | b']' | b'{' | b'|' | b'}' => SIGN,
            _ => 0,
        };
        b += 1;
    }
    classes
};

#[inline]
pub(super) fn class(b: u8) -> Class {
    CLASSES[b as usize]
}

#[inline]
pub(super) fn is(b: u8, kinds: Class) -> bool {
    class(b) & kinds != 0
}

/// A part of a key.
pub(super) enum Part {
    /// So many characters of a kind: as many as there are, from the first number to the second.
    Run(Class, usize, usize),
    Text(&'static str),
    /// These, if they are there.
    Maybe(&'static [Part]),
    /// The same at the end of a key: only if no word goes on after them.
    Tail(&'static [Part]),
    All(&'static [Part]),
}

/// How many signs may stand behind a key that are not its own: `...`, `~~`.
const SIGNS: usize = 3;

/// No end.
pub(super) const ON: usize = usize::MAX;

/// How many characters of a kind stand at `at`, up to `most`. A `%` that writes one no key has (`%0A`, `%22`) isn't the
/// key's, unless any sign may be.
pub(super) fn run(text: &[u8], at: usize, class: Class, most: usize) -> usize {
    let own = |i: usize| text[i] != b'%' || class & DJANGO_SIGN != 0 || escapes::read(text, i).is_none_or(|(_, c)| u8::try_from(c).is_ok_and(|b| is(b, WORDY)));
    (at..text.len()).take(most).take_while(|&i| is(text[i], class) && own(i)).count()
}

/// Whether a word goes on at `at`, Markdown's `_` aside.
fn goes_on(text: &[u8], at: usize) -> bool {
    let marks = run(text, at, UNDERSCORE, SIGNS);
    text.get(at + marks).is_some_and(|&b| is(b, ALNUM | UNDERSCORE))
}

/// Where `parts` end that start at `at`. Nothing is read twice: what a run took it keeps.
pub(super) fn read(text: &[u8], mut at: usize, parts: &[Part]) -> Option<usize> {
    for part in parts {
        at = match part {
            Part::Run(class, least, most) => {
                let n = run(text, at, *class, *most);
                // One that is longer is another, but for the signs that a sentence or Markdown puts behind it.
                let more = &text[at + n..at + n + run(text, at + n, *class, SIGNS + 1)];
                let is_longer = n == *most && more.iter().any(|&b| is(b, ALNUM));
                if n < *least || is_longer {
                    return None;
                }
                at + n
            }
            Part::Text(literal) => text[at..].starts_with(literal.as_bytes()).then_some(at + literal.len())?,
            Part::Maybe(parts) => read(text, at, parts).unwrap_or(at),
            Part::Tail(parts) => read(text, at, parts).filter(|&end| !goes_on(text, end)).unwrap_or(at),
            Part::All(parts) => read(text, at, parts)?,
        };
    }
    Some(at)
}

/// How often a letter stands beside a digit, a capital after a small letter, or a small letter after two capitals. In
/// random characters that is every second place, in names and words hardly any (`getHTTPServer2` has four).
pub(super) fn turns(value: &[u8]) -> usize {
    let (mut turns, mut before, mut last) = (0, 0, 0);
    for &b in value {
        let class = CLASSES[b as usize];
        let turn = (class & ALNUM != 0 && last & ALNUM != 0 && (class ^ last) & DIGIT != 0)
            || (class & CAPITALS != 0 && last & SMALL != 0)
            || (class & SMALL != 0 && last & CAPITALS != 0 && before & CAPITALS != 0);
        turns += usize::from(turn);
        (before, last) = (last, class);
    }
    turns
}
