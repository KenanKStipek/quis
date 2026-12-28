//! What a personal number looks like: how each is written, which ones can exist, and their check digits.
//! Every reader takes the text and where the value starts, reads a few dozen bytes at most, and gives where it ends.

use crate::scan::is_word_char;

fn word(b: Option<&u8>) -> bool {
    b.is_some_and(|b| b.is_ascii_alphanumeric() || *b == b'_')
}

/// Whether nothing of a longer number, name or word goes on at `end`.
fn ends(text: &str, end: usize) -> bool {
    let mut after = text[end..].chars();
    let Some(c) = after.next() else { return true };
    let next = after.next();
    let digit = next.is_some_and(|c| c.is_ascii_digit());
    !is_word_char(c) && !(matches!(c, '-' | '.' | '/' | ':') && digit) && !(c == '-' && next.is_some_and(is_word_char))
}

/// The dash at `at`: a hyphen, the one that doesn't break, or a dash.
fn dash(text: &str, at: usize) -> Option<usize> {
    let b = text.as_bytes();
    match b.get(at)? {
        b'-' => Some(1),
        0xE2 if b.get(at + 1) == Some(&0x80) && matches!(b.get(at + 2), Some(0x90 | 0x91 | 0x93)) => Some(3),
        _ => None,
    }
}

/// Digits in groups, one kind of separator between them, up to where they end.
pub(super) struct Digits {
    pub digits: Vec<u8>,
    /// How many digits each group has.
    pub groups: Vec<usize>,
    pub sep: Option<char>,
    pub end: usize,
}

/// The digits at `at`, in groups if one of `seps` stands between them (`-` is any dash), 20 at most.
pub(super) fn digits(text: &str, at: usize, seps: &str) -> Option<Digits> {
    let b = text.as_bytes();
    let mut d = Digits { digits: Vec::with_capacity(20), groups: Vec::with_capacity(5), sep: None, end: at };
    loop {
        let len = b[d.end..].iter().take(21).take_while(|b| b.is_ascii_digit()).count();
        if len == 0 || d.digits.len() + len > 20 {
            return None;
        }
        // The group is of a longer word: it is not the number's.
        if word(b.get(d.end + len)) {
            return None;
        }
        d.digits.extend(b[d.end..d.end + len].iter().map(|b| b - b'0'));
        d.groups.push(len);
        d.end += len;
        let (sep, width) = match dash(text, d.end) {
            Some(width) => ('-', width),
            None => match b.get(d.end) {
                Some(&c @ (b' ' | b'.')) => (c as char, 1),
                _ => return Some(d),
            },
        };
        let goes_on = b.get(d.end + width).is_some_and(u8::is_ascii_digit) && seps.contains(sep) && d.sep.is_none_or(|s| s == sep);
        if !goes_on {
            return Some(d);
        }
        // What follows after a space may be something else: only where it is a whole group.
        if sep == ' ' {
            let next = d.end + 1;
            let len = b[next..].iter().take(21).take_while(|b| b.is_ascii_digit()).count();
            if word(b.get(next + len)) || matches!(b.get(next + len), Some(b'/' | b'.' | b':')) && b.get(next + len + 1).is_some_and(u8::is_ascii_digit) || d.digits.len() + len > 20 {
                return Some(d);
            }
        }
        d.sep = Some(sep);
        d.end += width;
    }
}

/// `text[at..]` cut where `d` has `groups` of its groups, for a number that others follow (`219 09 9999 1987`).
fn first_groups(text: &str, at: usize, d: &Digits, groups: &[usize]) -> Option<(usize, Vec<u8>)> {
    if !d.groups.starts_with(groups) {
        return None;
    }
    let total: usize = groups.iter().sum();
    let mut left = total;
    let end = at + text[at..d.end].char_indices().find_map(|(i, c)| {
        left -= usize::from(c.is_ascii_digit());
        (left == 0).then_some(i + 1)
    })?;
    Some((end, d.digits[..total].to_vec()))
}

/// The digits at `at` in exactly one of `shapes`, and nothing going on after them. After a space, more may follow.
fn in_groups(text: &str, at: usize, seps: &str, shapes: &[&[usize]]) -> Option<(usize, Vec<u8>)> {
    let d = digits(text, at, seps)?;
    shapes.iter().find_map(|shape| first_groups(text, at, &d, shape)).filter(|&(end, _)| ends(text, end))
}

fn value(digits: &[u8]) -> u32 {
    digits.iter().fold(0, |n, &d| n * 10 + u32::from(d))
}

/// Whether a Social Security number can be this one: the areas 000, 666 and from 900 on, the group 00 and the serial
/// 0000 are never given out.
fn ssn_exists(d: &[u8]) -> bool {
    let area = value(&d[..3]);
    area != 0 && area != 666 && area < 900 && value(&d[3..5]) != 0 && value(&d[5..]) != 0
}

/// An Individual Taxpayer Identification Number: a 9, and a group of those the IRS gives out.
fn itin_exists(d: &[u8]) -> bool {
    d[0] == 9 && matches!(value(&d[3..5]), 50..=65 | 70..=88 | 90..=92 | 94..=99)
}

/// Which of the two a number of nine digits with its dashes is, by itself.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Nine {
    Ssn,
    Itin,
}

/// `219-09-9999`: both dashes alike, and the number can exist.
pub(super) fn dashed_nine(text: &str, at: usize) -> Option<(usize, Nine)> {
    let (end, d) = in_groups(text, at, "-", &[&[3, 2, 4]])?;
    // Not `219-09-9999-01`.
    let which = if ssn_exists(&d) { Nine::Ssn } else { itin_exists(&d).then_some(Nine::Itin)? };
    let written = &text[at..end];
    let one_kind = written.matches('-').count() == 2 || !written.contains('-');
    one_kind.then_some((end, which))
}

/// A Social Security number beside its name: with dashes, spaces, dots or nothing between its groups. One from area 900
/// on is none, but people write such for a sample or an ITIN there.
pub(super) fn ssn(text: &str, at: usize) -> Option<usize> {
    let (end, d) = in_groups(text, at, "- .", &[&[3, 2, 4], &[9], &[3, 6], &[3, 3, 3]]).or_else(|| wide(text, at, &[3, 2, 4]))?;
    let whole = value(&d[3..5]) != 0 && value(&d[5..]) != 0 && !matches!(value(&d[..3]), 0 | 666);
    (whole && !one_digit(&d)).then_some(end)
}

/// Digits in groups of `lens` with a dash and spaces between them: `078 - 05 - 1120`.
fn wide(text: &str, at: usize, lens: &[usize]) -> Option<(usize, Vec<u8>)> {
    let b = text.as_bytes();
    let mut end = at;
    let mut d = Vec::with_capacity(9);
    for (i, &len) in lens.iter().enumerate() {
        if i > 0 {
            end += usize::from(b.get(end) == Some(&b' '));
            end += dash(text, end)?;
            end += usize::from(b.get(end) == Some(&b' '));
        }
        let group = b.get(end..end + len).filter(|g| g.iter().all(u8::is_ascii_digit))?;
        d.extend(group.iter().map(|b| b - b'0'));
        end += len;
    }
    ends(text, end).then_some((end, d))
}

pub(super) fn itin(text: &str, at: usize) -> Option<usize> {
    let (end, d) = in_groups(text, at, "- .", &[&[3, 2, 4], &[9]])?;
    itin_exists(&d).then_some(end)
}

fn one_digit(d: &[u8]) -> bool {
    d.iter().all(|&x| x == d[0])
}

/// How a number in capitals and digits is written: `X1234567`, `D123-4567-8901`, `AB 12 34 56 C`.
struct Token<'a> {
    text: &'a str,
    end: usize,
    digits: usize,
    letters: usize,
}

/// The letters and digits at `at`, with a dash between groups if `dashes`. Small letters only if all are: people type
/// `x1234567`, but `Abc1234` is a name.
fn token(text: &str, at: usize, dashes: bool) -> Option<Token<'_>> {
    let bytes = text.as_bytes();
    let mut end = at;
    let mut before = 0;
    for &b in &bytes[at..bytes.len().min(at + 32)] {
        if !(b.is_ascii_alphanumeric() || (dashes && b == b'-' && before != b'-' && end > at)) {
            break;
        }
        before = b;
        end += 1;
    }
    let written = &text[at..end];
    let count = |of: fn(&u8) -> bool| written.bytes().filter(of).count();
    let (digits, letters) = (count(u8::is_ascii_digit), count(u8::is_ascii_alphabetic));
    let mixed = count(u8::is_ascii_lowercase) > 0 && count(u8::is_ascii_uppercase) > 0;
    (!mixed && digits > 0 && !written.ends_with('-') && ends(text, end)).then_some(Token { text: written, end, digits, letters })
}

/// `20190412` or `2019-04-12`, which stand beside the same words: when it was issued, when it expires.
pub(super) fn is_date(written: &str) -> bool {
    date(written, 0).is_some_and(|(end, _)| end == written.len()) || {
        let d: Vec<u8> = written.bytes().filter(u8::is_ascii_digit).map(|b| b - b'0').collect();
        d.len() == 8 && written.len() == 8 && (compact_date(&d).is_some())
    }
}

/// The letters `written` starts with.
fn lead(written: &str) -> usize {
    written.bytes().take_while(u8::is_ascii_alphabetic).count()
}

/// Bank accounts: 6 to 17 digits, in groups or not.
pub(super) fn account(text: &str, at: usize) -> Option<usize> {
    let mut d = digits(text, at, "- ")?;
    // `100045 250 USD`: the last group is an amount.
    let last = d.groups[d.groups.len() - 1];
    if d.sep == Some(' ') && d.digits.len() - last >= 6 && is_measured(&text[d.end..]) {
        d.groups.pop();
        d.digits.truncate(d.digits.len() - last);
        d.end -= last + 1;
        d.sep = d.sep.filter(|_| d.groups.len() > 1);
    }
    // One whole number, then another after a space; but `123456 7890` is one that is written in two.
    let one = d.sep == Some(' ') && (d.groups[0] >= 8 || d.groups[0] >= 6 && !(d.groups[1..].iter().all(|&len| len >= 3) && d.digits.len() <= 17));
    let (end, n) = if one { (at + d.groups[0], d.groups[0]) } else { (d.end, d.digits.len()) };
    let written = &text[at..end];
    // `1234567 €`, but in `7731209844 $500` the sign is the next amount's.
    let unit = text[end..].trim_start_matches(' ').strip_prefix(['%', '$', '€', '£']).is_some_and(|rest| !rest.trim_start_matches(' ').starts_with(|c: char| c.is_ascii_digit()));
    let whole = (6..=17).contains(&n) && ends(text, end) && !unit;
    (whole && !one_digit(&d.digits) && !(d.sep.is_some() && is_date(written))).then_some(end)
}

/// A US routing number: its bank's district and the check digit of the American Bankers Association.
pub(super) fn routing(text: &str, at: usize) -> Option<usize> {
    let (end, d) = in_groups(text, at, "- ", &[&[9], &[4, 4, 1], &[3, 3, 3]])?;
    let district = matches!(value(&d[..2]), 0..=12 | 21..=32 | 61..=72 | 80);
    (district && !one_digit(&d) && weighted(&d, &[3, 7, 1, 3, 7, 1, 3, 7, 1]).is_multiple_of(10)).then_some(end)
}

/// `20-45-53`: a British or Irish bank and its branch.
pub(super) fn sort_code(text: &str, at: usize) -> Option<usize> {
    in_groups(text, at, "- ", &[&[2, 2, 2], &[6]]).map(|(end, _)| end)
}

/// As it is printed, with its dashes, and no date.
pub(super) fn printed_sort_code(text: &str, at: usize) -> Option<usize> {
    in_groups(text, at, "-", &[&[2, 2, 2]]).map(|(end, _)| end).filter(|&end| !is_date(&text[at..end]))
}

/// `20-45-53 41822907`: a sort code and an account as the British write them, one behind the other: where the first ends,
/// and the second.
pub(super) fn sort_code_and_account(text: &str, at: usize) -> Option<(usize, (usize, usize))> {
    let code = printed_sort_code(text, at)?;
    let rest = &text[code..];
    let start = code + rest.len() - rest.strip_prefix(',').unwrap_or(rest).strip_prefix(' ')?.len();
    let (end, _) = in_groups(text, start, "", &[&[8]])?;
    // `Score 20-45-53 41822907 pts`
    (!is_counted(&text[end..])).then_some((code, (start, end)))
}

/// Australia's `062-000`.
pub(super) fn bsb(text: &str, at: usize) -> Option<usize> {
    in_groups(text, at, "- ", &[&[3, 3], &[6]]).map(|(end, _)| end)
}

/// A German bank: `370 400 44`.
pub(super) fn bankleitzahl(text: &str, at: usize) -> Option<usize> {
    in_groups(text, at, " ", &[&[8], &[3, 3, 2]]).map(|(end, _)| end)
}

fn weighted(digits: &[u8], weights: &[u32]) -> u32 {
    digits.iter().zip(weights).map(|(&d, &w)| u32::from(d) * w).sum()
}

/// Passports: seven to nine digits, up to three letters before or among them; Germany's and others' mix the two.
pub(super) fn passport(text: &str, at: usize) -> Option<usize> {
    if let Some((end, _)) = in_groups(text, at, "-", &[&[3, 3, 3]]) {
        return Some(end);
    }
    let t = token(text, at, false)?;
    let len = t.text.len();
    let first = lead(t.text);
    let plain = (6..=9).contains(&t.digits) && t.letters <= 3 && (7..=11).contains(&len) && (first == t.letters || (first == 0 && t.letters <= 2 && len == 9));
    let mixed = len == 9 && first == 1 && t.digits >= 5 && t.letters <= 5 && !t.text.contains(|c: char| c.is_ascii_lowercase());
    ((plain || mixed) && !is_date(t.text)).then_some(t.end)
}

/// Driver's licenses: every state and country has its own; all are capitals and digits, seven or more.
pub(super) fn license(text: &str, at: usize) -> Option<usize> {
    // New York's: `123 456 789`; others have a group more.
    if let Some((end, _)) = in_groups(text, at, " ", &[&[3, 3, 3, 3], &[3, 3, 3]]) {
        return Some(end);
    }
    let t = token(text, at, true)?;
    let len = t.digits + t.letters;
    let spelled = (7..=18).contains(&len) && t.digits >= 5 && lead(t.text) <= 5 && !(t.letters == 0 && t.digits < 7);
    // `d1234567`, but a hash is small letters among digits.
    let one_letter = !t.text.contains(|c: char| c.is_ascii_lowercase()) || (t.letters == 1 && lead(t.text) == 1);
    (spelled && one_letter && !is_date(t.text)).then_some(t.end)
}

/// Beside `DL`, which is short for much: a letter, then digits.
pub(super) fn license_with_letter(text: &str, at: usize) -> Option<usize> {
    let end = license(text, at)?;
    (lead(&text[at..end]) == 1).then_some(end)
}

/// Medical records: five digits to twelve, a few letters before them.
pub(super) fn record(text: &str, at: usize) -> Option<usize> {
    let t = token(text, at, true)?;
    let first = lead(t.text);
    let dashes = t.text.matches('-').count();
    let (mut end, mut n) = (t.end, t.digits);
    // `12345 67890`, `W1234 56789`: a short one goes on in the next group, but not in `1200 mL`.
    if n < 7 && !is_date(t.text) {
        if let Some(d) = text[end..].strip_prefix(' ').and_then(|_| digits(text, end + 1, " ")).filter(|d| d.groups[0] >= 3 && n + d.groups[0] <= 12 && ends(text, end + 1 + d.groups[0]) && !is_measured(&text[end + 1 + d.groups[0]..])) {
            (end, n) = (end + 1 + d.groups[0], n + d.groups[0]);
        }
    }
    // Medicaid's and older Medicare numbers have a letter at their end.
    let last = t.letters == first + 1 && t.text.ends_with(|c: char| c.is_ascii_uppercase());
    ((first == t.letters || (first == 0 && last)) && first <= 4 && (5..=12).contains(&n) && dashes <= 2 && !is_date(t.text)).then_some(end)
}

/// Members of a health plan and the insured: seven digits to twelve, up to four letters before them.
pub(super) fn member(text: &str, at: usize) -> Option<usize> {
    record(text, at).filter(|&end| text[at..end].bytes().filter(u8::is_ascii_alphanumeric).count() >= 7)
}

/// Medicaid's: a member's, or `1234567 8901`, whose second group is no year.
pub(super) fn medicaid(text: &str, at: usize) -> Option<usize> {
    let two = in_groups(text, at, " ", &[&[7, 4]]).filter(|(end, d)| !matches!(d[7..9], [1, 9] | [2, 0]) && !is_measured(&text[*end..]));
    two.map(|(end, _)| end).or_else(|| member(text, at))
}

/// A US employer: `12-3456789`.
fn employer(text: &str, at: usize) -> Option<usize> {
    let (end, d) = in_groups(text, at, "-", &[&[2, 7], &[9]])?;
    // The prefixes no IRS campus gives out.
    let given = !matches!(value(&d[..2]), 0 | 7..=9 | 17..=19 | 28 | 29 | 49 | 69 | 70 | 78 | 79 | 89 | 96 | 97);
    ((given || end - at == 9) && !one_digit(&d)).then_some(end)
}

/// Beside "tax ID", whose number it is not said: an employer's, a person's, Germany's or a European company's.
pub(super) fn tax(text: &str, at: usize) -> Option<(usize, bool)> {
    if let Some((end, nine)) = dashed_nine(text, at) {
        return Some((end, nine == Nine::Ssn));
    }
    let company = || token(text, at, false).filter(|t| lead(t.text) == 2 && t.letters == 2 && (8..=12).contains(&t.digits)).map(|t| t.end);
    employer(text, at).or_else(|| itin(text, at)).or_else(|| steuer_id(text, at)).or_else(company).map(|end| (end, false))
}

/// With its dash.
pub(super) fn printed_employer(text: &str, at: usize) -> Option<usize> {
    employer(text, at).filter(|&end| end - at == 10)
}

pub(super) fn employer_only(text: &str, at: usize) -> Option<usize> {
    employer(text, at)
}

/// The date at `at` as people and programs write them, and its year: `04/12/1987`, `12.04.87`, `1987-04-12`,
/// `19870412`, `April 12th, 1987`, `12 de abril de 1987`.
fn date(text: &str, at: usize) -> Option<(usize, u32)> {
    let bytes = text.as_bytes();
    if !bytes.get(at)?.is_ascii_digit() {
        return month_first(text, at);
    }
    let first = bytes[at..].iter().take(9).take_while(|b| b.is_ascii_digit()).count();
    let sep = bytes.get(at + first).copied();
    if first == 8 {
        let d: Vec<u8> = bytes[at..at + 8].iter().map(|b| b - b'0').collect();
        return compact_date(&d).map(|year| (at + 8, year));
    }
    if !matches!(sep, Some(b'/' | b'.' | b'-')) || !bytes.get(at + first + 1)?.is_ascii_digit() {
        return if first == 4 { year_first(text, at) } else { day_first(text, at, first) };
    }
    let mut parts = [0u32; 3];
    let mut lens = [0usize; 3];
    let mut end = at;
    for i in 0..3 {
        let len = bytes[end..].iter().take(5).take_while(|b| b.is_ascii_digit()).count();
        if len == 0 || len > 4 {
            return None;
        }
        (lens[i], parts[i]) = (len, text[end..end + len].parse().ok()?);
        end += len;
        if i < 2 {
            if bytes.get(end).copied() != sep {
                return None;
            }
            end += 1;
        }
    }
    let [a, b, c] = parts;
    let day_month = |x: u32, y: u32| (1..=31).contains(&x) && (1..=12).contains(&y);
    match lens {
        [4, 1..=2, 1..=2] if day_month(c, b) => Some((end, a)),
        [1..=2, 1..=2, 4] if day_month(a, b) || day_month(b, a) => Some((end, c)),
        [1..=2, 1..=2, 2] if day_month(a, b) || day_month(b, a) => Some((end, if c > 30 { 1900 + c } else { 2000 + c })),
        _ => None,
    }
}

/// `19870412`, or `04121987`.
fn compact_date(d: &[u8]) -> Option<u32> {
    let fits = |year: u32, month: u32, day: u32| ((1900..2040).contains(&year) && (1..=12).contains(&month) && (1..=31).contains(&day)).then_some(year);
    fits(value(&d[..4]), value(&d[4..6]), value(&d[6..]))
}

/// The months in the languages of the labels, as far as tells them apart.
const MONTHS: &[&str] = &[
    "jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec", "mär", "mai", "okt", "dez", "fév", "fev", "avr", "juin", "juil", "aoû", "déc", "ene", "abr", "ago", "dic",
    "gen", "mag", "giu", "lug", "set", "ott", "out", "maa", "mei",
];

/// The month at `at`, and where it ends.
fn month(text: &str, at: usize) -> Option<usize> {
    let word = super::words::word(&text[at..]);
    // `Apr`, `April`; `Marketing` is no month.
    let lower = word.to_lowercase();
    let len = lower.chars().count();
    let known = (3..=10).contains(&len) && MONTHS.iter().any(|m| lower.starts_with(m)) && (len <= 5 || ["r", "y", "t", "e", "o", "ier", "il", "z"].iter().any(|end| lower.ends_with(end)));
    let end = at + word.len();
    known.then(|| end + usize::from(text[end..].starts_with('.')))
}

fn blank(text: &str, at: usize) -> usize {
    at + usize::from(text[at..].starts_with([' ', '-']))
}

fn year(text: &str, at: usize) -> Option<(usize, u32)> {
    let len = text.as_bytes()[at..].iter().take(5).take_while(|b| b.is_ascii_digit()).count();
    (len == 4).then(|| (at + 4, text[at..at + 4].parse().unwrap_or(0)))
}

/// `April 12, 1987`, `April 12th 1987`
fn month_first(text: &str, at: usize) -> Option<(usize, u32)> {
    let mut end = blank(text, month(text, at)?);
    let len = text.as_bytes()[end..].iter().take(3).take_while(|b| b.is_ascii_digit()).count();
    if !(1..=2).contains(&len) || !(1..=31).contains(&text[end..end + len].parse().unwrap_or(0)) {
        return None;
    }
    end += len;
    end += ["st", "nd", "rd", "th"].iter().find(|s| text[end..].starts_with(**s)).map_or(0, |s| s.len());
    end += usize::from(text[end..].starts_with(','));
    year(text, blank(text, end))
}

/// `1987 April 12`
fn year_first(text: &str, at: usize) -> Option<(usize, u32)> {
    let (end, year) = year(text, at)?;
    let end = blank(text, month(text, blank(text, end))?);
    let len = text.as_bytes()[end..].iter().take(3).take_while(|b| b.is_ascii_digit()).count();
    ((1..=2).contains(&len) && (1..=31).contains(&text[end..end + len].parse().unwrap_or(0))).then_some((end + len, year))
}

/// `12 April 1987`, `12. April 1987`, `12th of April 1987`, `12 de abril de 1987`; the day has `len` digits.
fn day_first(text: &str, at: usize, len: usize) -> Option<(usize, u32)> {
    if !(1..=2).contains(&len) || !(1..=31).contains(&text[at..at + len].parse().unwrap_or(0)) {
        return None;
    }
    let mut end = at + len;
    end += ["st", "nd", "rd", "th", ".", "er"].iter().find(|s| text[end..].starts_with(**s)).map_or(0, |s| s.len());
    end = blank(text, end);
    end += ["of ", "de "].iter().find(|s| text[end..].starts_with(**s)).map_or(0, |s| s.len());
    end = month(text, end)?;
    end += usize::from(text[end..].starts_with(','));
    end = blank(text, end);
    end += ["de ", "del "].iter().find(|s| text[end..].starts_with(**s)).map_or(0, |s| s.len());
    year(text, end)
}

/// `04121987` and `12041987`, as nothing but a field for a date has them.
fn compact_day_first(text: &str, at: usize) -> Option<(usize, u32)> {
    let (end, d) = in_groups(text, at, "", &[&[8]])?;
    compact_date(&[&d[4..], &d[..4]].concat()).or_else(|| compact_date(&[&d[4..], &d[2..4], &d[..2]].concat())).map(|year| (end, year))
}

/// `11 02 1978`, as the boxes of a form give it.
fn in_boxes(text: &str, at: usize) -> Option<(usize, u32)> {
    let (end, d) = in_groups(text, at, " ", &[&[2, 2, 4]])?;
    (is_day(value(&d[..2]), value(&d[2..4])) || is_day(value(&d[2..4]), value(&d[..2]))).then(|| (end, value(&d[4..])))
}

/// A date of birth of someone who may live, with the time a program writes after it.
pub(super) fn birth_date(text: &str, at: usize) -> Option<usize> {
    let (mut end, year) = date(text, at).or_else(|| compact_day_first(text, at)).or_else(|| in_boxes(text, at))?;
    if !(1900..2040).contains(&year) {
        return None;
    }
    // `1987-04-12T00:00:00.000Z`
    let time = text[end..].bytes().take(32).take_while(|b| b.is_ascii_digit() || matches!(b, b'T' | b':' | b'.' | b'Z' | b'+' | b'-')).count();
    if text[end..].starts_with('T') {
        end += text[end..end + time].trim_end_matches(['.', ':', '-', '+']).len();
    }
    ends(text, end).then_some(end)
}

/// Whether the date at `at` is written in digits alone, as forms and records have it.
pub(super) fn in_digits(text: &str, at: usize, end: usize) -> bool {
    !text[at..end].contains(|c: char| c.is_alphabetic())
}

/// Whether the figure before `after` has its unit or its currency there, so that it is a dose or an amount: `1200 mL`,
/// `250 USD`. In `7731209844 $500` the sign is the next figure's.
fn is_measured(after: &str) -> bool {
    let after = after.trim_start_matches([' ', '\u{A0}']);
    if let Some(rest) = after.strip_prefix(['%', '$', '€', '£']) {
        return !rest.trim_start_matches(' ').starts_with(|c: char| c.is_ascii_digit());
    }
    let word: String = after.chars().take(9).take_while(|c| c.is_alphabetic()).collect();
    matches!(word.as_str(), "g" | "l" | "L" | "h")
        || matches!(
            word.to_lowercase().as_str(),
            "mg" | "mcg" | "µg" | "μg" | "ug" | "kg" | "ml" | "dl" | "cc" | "oz" | "lb" | "lbs" | "cm" | "mm" | "mmhg" | "iu" | "unit" | "units" | "mmol" | "meq" | "kcal" | "bpm" | "dose" | "doses" | "tabs" | "tablets"
                | "capsules" | "drops" | "puffs" | "hrs" | "hours" | "usd" | "eur" | "gbp" | "cad" | "aud" | "chf" | "inr" | "jpy" | "mxn" | "brl" | "dollar" | "dollars" | "euro" | "euros" | "pounds" | "cents" | "rupees"
        )
}

/// What stands after a figure, not after a phone number.
pub(super) fn is_counted(after: &str) -> bool {
    let next = after.trim_start_matches([' ', '\u{A0}']);
    let word = super::words::word(next);
    // `555-01{:02}`
    after.starts_with(['%', '{'])
        || ["in the queue", "in queue", "in line"].iter().any(|place| next.starts_with(place))
        || after.trim_start().starts_with('<')
        || matches!(
            word.to_lowercase().as_str(),
            "times" | "people" | "users" | "bytes" | "characters" | "chars" | "letters" | "words" | "lines" | "rows" | "records" | "items" | "requests" | "points" | "pts" | "tokens" | "parameters" | "subscribers"
                | "customers" | "messages" | "calls" | "steps" | "iterations" | "cells" | "units" | "ms" | "seconds" | "years" | "dollars" | "euros" | "x" | "mal" | "fois" | "veces" | "volte" | "personen" | "personnes" | "personas"
        )
}

/// A phone number beside its name: 7 to 13 digits, in groups with the usual signs between them or not, and no date or
/// figure. With a `+` before it, [`crate::sensitive`] has found it already.
pub(super) fn phone(text: &str, at: usize) -> Option<usize> {
    phone_groups(text, at, false)
}

/// As [`phone`], beside a word that also calls functions or names cells of a table: only one that is written as the numbers
/// of some country are.
pub(super) fn called(text: &str, at: usize) -> Option<usize> {
    phone_groups(text, at, true)
}

fn phone_groups(text: &str, at: usize, strict: bool) -> Option<usize> {
    let b = text.as_bytes();
    let bracket = b.get(at) == Some(&b'(');
    let mut pos = at + usize::from(bracket);
    // Where each group ends, how many digits it has, and what stands before it.
    let mut groups: Vec<(usize, usize, &str)> = Vec::with_capacity(6);
    let mut before = "";
    let mut all = 0;
    while groups.len() < 7 {
        let len = b[pos.min(b.len())..].iter().take(16).take_while(|b| b.is_ascii_digit()).count();
        all += len;
        if len == 0 || all > 15 || word(b.get(pos + len)) {
            break;
        }
        pos += len;
        // `(030) 231250`
        let closes = usize::from(bracket && groups.is_empty() && b.get(pos) == Some(&b')'));
        if bracket && groups.is_empty() && closes == 0 {
            return None;
        }
        groups.push((pos, len, before));
        let sep = pos + closes;
        let width = usize::from(matches!(b.get(sep), Some(b' ' | b'-' | b'.' | b'/')));
        if closes + width == 0 {
            break;
        }
        before = &text[pos..sep + width];
        pos = sep + width;
    }
    // The longest that reads as one: another number may follow.
    (1..=groups.len()).rev().find_map(|n| {
        let end = groups[n - 1].0;
        let written = &text[at..end];
        let lens: Vec<usize> = groups[..n].iter().map(|g| g.1).collect();
        let seps: Vec<&str> = groups[1..n].iter().map(|g| g.2).collect();
        let digits: Vec<u8> = written.bytes().filter(u8::is_ascii_digit).map(|b| b - b'0').collect();
        let fits = is_phone(&digits, &lens, &seps, bracket) && (!strict || is_a_countrys(&digits, &lens, bracket));
        let date = is_date(written) || crate::sensitive::starts_with_date(written.as_bytes());
        (fits && !date && ends(text, end) && !is_counted(&text[end..])).then_some(end)
    })
}

/// Whether digits in groups of `lens`, `seps` between them, can be a phone number.
fn is_phone(d: &[u8], lens: &[usize], seps: &[&str], bracket: bool) -> bool {
    let trunk = d[0] == 0 || bracket;
    // `06.39.98.12.34`, `212.555.0150`, `0171.3920012`; a version or an address has other groups.
    let dots = seps.iter().filter(|s| s.contains('.')).count();
    let dotted = dots == 0 || (dots == seps.len() && (matches!(lens, [2, 2, 2, 2, 2] | [3, 3, 4]) || (trunk && lens.len() == 2)));
    // `030/231250`, `312/555-0199`
    let slashes = seps.iter().filter(|s| s.contains('/')).count();
    let slashed = slashes == 0 || (slashes == 1 && (trunk || lens == [3, 3, 4]) && seps[0].contains('/'));
    // `2004-2007`
    let years = lens == [4, 4] && d.chunks(4).all(|year| matches!(year, [1, 9, ..] | [2, 0, ..]));
    (7..=13).contains(&d.len()) && !years && dotted && slashed && !one_digit(d) && !(lens.len() > 1 && lens[lens.len() - 1] < 2)
}

/// Whether a number is written as those of some country are: the area code with its 0 or in brackets, or in the groups, and
/// with the first digits, that some have where no 0 goes first.
fn is_a_countrys(d: &[u8], lens: &[usize], bracket: bool) -> bool {
    let first = d[0];
    // `0123456789`
    if lens.len() == 1 && d.windows(2).all(|pair| pair[1] == (pair[0] + 1) % 10) {
        return false;
    }
    if first == 0 || bracket {
        // "Cell 3: 0 100 200 300"
        let alone = !bracket && lens.len() > 1 && lens[0] == 1;
        return (8..=12).contains(&d.len()) && !(first == 0 && d[1] == 0) && !alone;
    }
    let north_american = |d: &[u8]| d.len() == 10 && d[0] >= 2 && d[3] >= 2;
    // The largest numbers of 32 bits read like one.
    let largest = [&[2, 1, 4, 7, 4, 8, 3, 6, 4, 7][..], &[4, 2, 9, 4, 9, 6, 7, 2, 9, 5]].contains(&d);
    match lens {
        [10] => !largest && (north_american(d) || first >= 6),
        [11] => first == 1 && (north_american(&d[1..]) || d[1] >= 3),
        [9] => matches!(first, 6 | 7),
        // Italy's mobile numbers start with a 3.
        [3, 3, 4] => north_american(d) || first == 3,
        [1, 3, 3, 4] => first == 1 && north_american(&d[1..]),
        [3, 3, 3] | [5, 5] | [4, 4] | [3, 2, 2, 2] => first >= 6,
        [3, 4] => first >= 2,
        [2, 4, 4] | [2, 5, 4] | [2, 3, 2, 2] | [2, 9] | [2, 8] => first >= 1,
        [3, 4, 4] => first == 1,
        _ => false,
    }
}

/// A payment card in a column of cards.
pub(super) fn card(text: &str, at: usize) -> Option<usize> {
    let d = digits(text, at, "- ")?;
    (crate::sensitive::card_ok(&text[at..d.end]) && ends(text, d.end)).then_some(d.end)
}

// National numbers. Each is told by its check digits, by its shape, or by both.

/// The UK's National Insurance number: `AB 12 34 56 C`.
pub(super) fn nino(text: &str, at: usize) -> Option<usize> {
    let b = text.as_bytes();
    let (p, q) = (b.get(at)?.to_ascii_uppercase(), b.get(at + 1)?.to_ascii_uppercase());
    let prefix = [p, q].iter().all(|c| c.is_ascii_uppercase() && !b"DFIQUV".contains(c)) && q != b'O' && ![b"BG", b"GB", b"KN", b"NK", b"NT", b"TN", b"ZZ"].contains(&&[p, q]);
    let mut end = at + 2;
    let spaced = b.get(end) == Some(&b' ');
    for _ in 0..3 {
        end += usize::from(spaced);
        if (spaced && b.get(end - 1) != Some(&b' ')) || !b.get(end..end + 2)?.iter().all(u8::is_ascii_digit) {
            return None;
        }
        end += 2;
    }
    end += usize::from(b.get(end) == Some(&b' '));
    (prefix && matches!(b.get(end), Some(b'A'..=b'D' | b'a'..=b'd')) && ends(text, end + 1)).then_some(end + 1)
}

/// The UK's NHS number: ten digits, the last one a check digit.
pub(super) fn nhs(text: &str, at: usize) -> Option<usize> {
    let (end, d) = in_groups(text, at, "- ", &[&[3, 3, 4], &[10]])?;
    let check = (11 - weighted(&d[..9], &[10, 9, 8, 7, 6, 5, 4, 3, 2]) % 11) % 11;
    (check == u32::from(d[9]) && !one_digit(&d)).then_some(end)
}

fn luhn(d: &[u8]) -> bool {
    let double = |x: u32| if x > 4 { 2 * x - 9 } else { 2 * x };
    let sum: u32 = d.iter().rev().enumerate().map(|(i, &x)| if i % 2 == 1 { double(x.into()) } else { x.into() }).sum();
    sum.is_multiple_of(10)
}

/// Canada's Social Insurance Number.
pub(super) fn sin(text: &str, at: usize) -> Option<usize> {
    let (end, d) = in_groups(text, at, "- ", &[&[3, 3, 3], &[9]])?;
    (d[0] != 0 && luhn(&d) && !one_digit(&d)).then_some(end)
}

/// Australia's Tax File Number.
pub(super) fn tfn(text: &str, at: usize) -> Option<usize> {
    let (end, d) = in_groups(text, at, "- ", &[&[3, 3, 3], &[9]])?;
    (weighted(&d, &[1, 4, 3, 7, 5, 8, 6, 9, 10]).is_multiple_of(11) && !one_digit(&d)).then_some(end)
}

/// Medicare: Australia's card (`2123 45670 1`), and the USA's beneficiary (`1EG4-TE5-MK73`).
pub(super) fn medicare(text: &str, at: usize) -> Option<usize> {
    let australia = || {
        let (end, d) = in_groups(text, at, "- ", &[&[4, 5, 1], &[10]])?;
        (matches!(d[0], 2..=6) && weighted(&d[..8], &[1, 3, 7, 9, 1, 3, 7, 9]) % 10 == u32::from(d[8])).then_some(end)
    };
    // `1EG4 TE5 MK73`
    let spaced = || {
        let b = text.as_bytes().get(at..at + 13).filter(|b| b[4] == b' ' && b[8] == b' ' && b.iter().all(|b| b.is_ascii_alphanumeric() || *b == b' '))?;
        let dashed: String = b.iter().map(|&b| if b == b' ' { '-' } else { b as char }).collect();
        (beneficiary(&dashed, 0).is_some() && ends(text, at + 13)).then_some(at + 13)
    };
    beneficiary(text, at).or_else(australia).or_else(spaced)
}

/// As it is printed on the card, with its dashes.
pub(super) fn printed_beneficiary(text: &str, at: usize) -> Option<usize> {
    beneficiary(text, at).filter(|&end| end - at == 13 && text.as_bytes()[at + 4] == b'-' && text.as_bytes()[at + 8] == b'-' && !text[at..end].contains(|c: char| c.is_ascii_lowercase()))
}

pub(super) fn beneficiary(text: &str, at: usize) -> Option<usize> {
    let t = token(text, at, true)?;
    let plain: Vec<u8> = t.text.bytes().filter(|b| *b != b'-').map(|b| b.to_ascii_uppercase()).collect();
    let letter = |b: u8| b.is_ascii_uppercase() && !b"SLOIBZ".contains(&b);
    // N: a digit, A: a letter, X: either.
    let fits = plain.len() == 11 && plain[0] != b'0' && plain.iter().zip(b"NAXNAXNAANN").all(|(&b, kind)| match kind {
        b'N' => b.is_ascii_digit(),
        b'A' => letter(b),
        _ => b.is_ascii_digit() || letter(b),
    });
    fits.then_some(t.end)
}

/// Ontario's health card: `1234 567 890 AB`, the letters its version.
pub(super) fn health_card(text: &str, at: usize) -> Option<usize> {
    let d = digits(text, at, "- ")?;
    let version = text[d.end..].strip_prefix([' ', '-']).map_or(0, |rest| rest.bytes().take_while(u8::is_ascii_uppercase).count());
    let end = d.end + if version == 2 && ends(text, d.end + 3) { 3 } else { 0 };
    (matches!(d.groups[..], [4, 3, 3] | [10]) && ends(text, end)).then_some(end)
}

/// Germany's tax number of an office: `12/345/67890`, or its 10 to 13 digits.
pub(super) fn steuernummer(text: &str, at: usize) -> Option<usize> {
    let b = text.as_bytes();
    let len = b[at..].iter().take(20).take_while(|b| b.is_ascii_digit() || **b == b'/').count();
    let written = &text[at..at + len];
    let digits = len - written.matches('/').count();
    ((10..=13).contains(&digits) && matches!(len - digits, 0 | 2 | 3) && !written.ends_with('/') && ends(text, at + len)).then_some(at + len)
}

/// Germany's tax number for life: eleven digits, ISO 7064's check digit, and one of the first ten there twice or thrice.
pub(super) fn steuer_id(text: &str, at: usize) -> Option<usize> {
    let (end, d) = in_groups(text, at, " ", &[&[11], &[2, 3, 3, 3]])?;
    let mut p = 10;
    for &x in &d[..10] {
        p = match (u32::from(x) + p) % 10 {
            0 => 20,
            sum => 2 * sum,
        } % 11;
    }
    let mut times = [0; 10];
    d[..10].iter().for_each(|&x| times[usize::from(x)] += 1);
    let most = times.iter().max().copied().unwrap_or(0);
    (d[0] != 0 && (11 - p) % 10 == u32::from(d[10]) && matches!(most, 2 | 3)).then_some(end)
}

/// Whether day, month and two digits of a year are a date.
fn is_day(day: u32, month: u32) -> bool {
    (1..=31).contains(&day) && (1..=12).contains(&month)
}

/// Germany's pension insurance: an office, the date of birth, the name's first letter: `15 070649 C 103`.
pub(super) fn pension(text: &str, at: usize) -> Option<usize> {
    let b = text.as_bytes();
    let mut end = at;
    let mut d: Vec<u8> = Vec::with_capacity(13);
    for (i, len) in [2, 6, 1, 3].into_iter().enumerate() {
        end += usize::from(i > 0 && b.get(end) == Some(&b' '));
        let group = b.get(end..end + len)?;
        if i == 2 {
            let letter = group[0].checked_sub(b'A').filter(|n| *n < 26)? + 1;
            d.extend([letter / 10, letter % 10]);
        } else if group.iter().all(u8::is_ascii_digit) {
            d.extend(group.iter().map(|b| b - b'0'));
        } else {
            return None;
        }
        end += len;
    }
    let sum: u32 = d[..12].iter().zip([2, 1, 2, 5, 7, 1, 2, 1, 2, 1, 2, 1]).map(|(&x, w)| u32::from(x) * w).map(|n| n / 10 + n % 10).sum();
    // The day may have 50 added to it.
    (is_day(value(&d[2..4]) % 50, value(&d[4..6])) && sum % 10 == u32::from(d[12]) && ends(text, end)).then_some(end)
}

/// Austria's social insurance: `1237 010180`.
pub(super) fn austria(text: &str, at: usize) -> Option<usize> {
    let (end, d) = in_groups(text, at, " ", &[&[4, 6], &[10]])?;
    let sum = weighted(&d, &[3, 7, 9, 0, 5, 8, 4, 2, 1, 6]);
    (d[0] != 0 && sum % 11 == u32::from(d[3]) && is_day(value(&d[4..6]), value(&d[6..8]).min(12))).then_some(end)
}

/// Germany's health insurance: a letter and nine digits.
pub(super) fn health_insured(text: &str, at: usize) -> Option<usize> {
    let t = token(text, at, false)?;
    let b = t.text.as_bytes();
    if t.text.len() != 10 || t.letters != 1 || !b[0].is_ascii_uppercase() {
        return None;
    }
    let letter = u32::from(b[0] - b'A' + 1);
    let digits = [letter / 10, letter % 10].into_iter().chain(b[1..9].iter().map(|b| u32::from(b - b'0')));
    let sum: u32 = digits.enumerate().map(|(i, x)| x * (1 + i as u32 % 2)).map(|n| n / 10 + n % 10).sum();
    (sum % 10 == u32::from(b[9] - b'0')).then_some(t.end)
}

/// France's social security number: sex, year, month, place, order and a key.
pub(super) fn nir(text: &str, at: usize) -> Option<usize> {
    let b = text.as_bytes();
    let mut end = at;
    let mut number: u64 = 0;
    let mut month = 0;
    let spaced = b.get(at + 1) == Some(&b' ');
    for (i, len) in [1, 2, 2, 2, 3, 3, 2].into_iter().enumerate() {
        if i > 0 && spaced && b.get(end) == Some(&b' ') {
            end += 1;
        }
        let group = b.get(end..end + len)?;
        // Corsica's two departments.
        let place = match group {
            b"2A" if i == 3 => Some(19),
            b"2B" if i == 3 => Some(18),
            _ => group.iter().all(u8::is_ascii_digit).then(|| group.iter().fold(0, |n, b| 10 * n + u64::from(b - b'0'))),
        }?;
        if i == 6 {
            let fits = matches!(b[at], b'1' | b'2') && (matches!(month, 1..=12 | 20..=42 | 50..=99)) && 97 - number % 97 == place;
            return (fits && ends(text, end + len)).then_some(end + len);
        }
        if i == 2 {
            month = place;
        }
        number = number * 10u64.pow(len as u32) + place;
        end += len;
    }
    None
}

/// Spain's social security: a province, a number, and what is left over from a division by 97.
pub(super) fn nuss(text: &str, at: usize) -> Option<usize> {
    let (end, d) = in_groups(text, at, " -", &[&[12], &[2, 8, 2], &[2, 10]])?;
    (d[..10].iter().fold(0u64, |n, &x| 10 * n + u64::from(x)) % 97 == u64::from(value(&d[10..]))).then_some(end)
}

/// Spain's DNI (`12345678Z`) and NIE (`X1234567L`), whose letter follows from the digits.
pub(super) fn dni(text: &str, at: usize) -> Option<usize> {
    let b = text.as_bytes();
    let mut end = at;
    let mut number: u32 = 0;
    let mut n = 0;
    if let Some(first) = b"XYZ".iter().position(|c| c == &b[at].to_ascii_uppercase()) {
        number = first as u32;
        n = 1;
        end += 1 + usize::from(b.get(at + 1) == Some(&b'-'));
    }
    while let Some(&c) = b.get(end) {
        match c {
            b'0'..=b'9' if n < 8 => {
                number = 10 * number + u32::from(c - b'0');
                n += 1;
            }
            // `22.875.149`
            b'.' if n == 2 || n == 5 => {}
            _ => break,
        }
        end += 1;
    }
    end += usize::from(matches!(b.get(end), Some(b'-' | b' ')));
    let letter = b.get(end)?.to_ascii_uppercase();
    (n == 8 && letter == b"TRWAGMYFPDXBNJZSQVHLCKE"[number as usize % 23] && ends(text, end + 1)).then_some(end + 1)
}

/// Italy's codice fiscale: letters of the names, the date and place of birth, and a check letter.
pub(super) fn codice_fiscale(text: &str, at: usize) -> Option<usize> {
    let b = text.as_bytes().get(at..at + 16)?;
    // Digits may be letters, where two people would have the same.
    let digit = |b: u8| b.is_ascii_digit() || b"LMNPQRSTUV".contains(&b);
    let fits = b.iter().zip(b"AAAAAAN0MNNANNNA").all(|(&b, kind)| match kind {
        b'A' => b.is_ascii_uppercase(),
        b'M' => b"ABCDEHLMPRST".contains(&b),
        _ => digit(b),
    });
    const ODD: [u32; 26] = [1, 0, 5, 7, 9, 13, 15, 17, 19, 21, 2, 4, 18, 20, 11, 3, 6, 8, 12, 14, 16, 10, 22, 25, 24, 23];
    let place = |b: u8| usize::from(if b.is_ascii_digit() { b - b'0' } else { b - b'A' });
    let sum = || b[..15].iter().enumerate().map(|(i, &b)| if i % 2 == 0 { ODD[place(b)] } else { place(b) as u32 }).sum::<u32>();
    (fits && sum() % 26 == place(b[15]) as u32 && ends(text, at + 16)).then_some(at + 16)
}

/// Brazil's CPF: `111.444.777-35`.
pub(super) fn cpf(text: &str, at: usize) -> Option<usize> {
    let b = text.as_bytes();
    let printed = b.get(at + 3) == Some(&b'.');
    let (end, d) = if printed {
        let (dots, d) = in_part(text, at, '.', &[3, 3, 3])?;
        let last = b.get(dots..dots + 3).filter(|l| l[0] == b'-' && l[1..].iter().all(u8::is_ascii_digit))?;
        (dots + 3, [d, vec![last[1] - b'0', last[2] - b'0']].concat())
    } else {
        in_groups(text, at, "", &[&[11]])?
    };
    let check = |n: usize| {
        let sum: u32 = d[..n].iter().enumerate().map(|(i, &x)| u32::from(x) * (n + 1 - i) as u32).sum();
        sum * 10 % 11 % 10 == u32::from(d[n])
    };
    (check(9) && check(10) && !one_digit(&d) && ends(text, end)).then_some(end)
}

/// Groups of `lens` digits with `sep` between them, whatever follows.
fn in_part(text: &str, at: usize, sep: char, lens: &[usize]) -> Option<(usize, Vec<u8>)> {
    let b = text.as_bytes();
    let mut end = at;
    let mut d = Vec::with_capacity(16);
    for (i, &len) in lens.iter().enumerate() {
        if i > 0 {
            if b.get(end) != Some(&(sep as u8)) {
                return None;
            }
            end += 1;
        }
        let group = b.get(end..end + len).filter(|g| g.iter().all(u8::is_ascii_digit))?;
        d.extend(group.iter().map(|b| b - b'0'));
        end += len;
    }
    (!b.get(end).is_some_and(u8::is_ascii_digit)).then_some((end, d))
}

/// India's Aadhaar: twelve digits, the last by Verhoeff's method.
pub(super) fn aadhaar(text: &str, at: usize) -> Option<usize> {
    const D: [[u8; 10]; 10] = [
        [0, 1, 2, 3, 4, 5, 6, 7, 8, 9],
        [1, 2, 3, 4, 0, 6, 7, 8, 9, 5],
        [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
        [3, 4, 0, 1, 2, 8, 9, 5, 6, 7],
        [4, 0, 1, 2, 3, 9, 5, 6, 7, 8],
        [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
        [6, 5, 9, 8, 7, 1, 0, 4, 3, 2],
        [7, 6, 5, 9, 8, 2, 1, 0, 4, 3],
        [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
        [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
    ];
    const P: [u8; 10] = [1, 5, 7, 6, 2, 8, 3, 0, 9, 4];
    let (end, d) = in_groups(text, at, "- ", &[&[4, 4, 4], &[12]])?;
    let check = d.iter().rev().enumerate().fold(0, |c, (i, &x)| {
        let x = (0..i % 8).fold(x, |x, _| P[usize::from(x)]);
        D[usize::from(c)][usize::from(x)]
    });
    (d[0] >= 2 && check == 0).then_some(end)
}

/// India's PAN: five letters, the fourth the kind of holder, four digits and a letter.
pub(super) fn pan(text: &str, at: usize) -> Option<usize> {
    let b = text.as_bytes().get(at..at + 10)?;
    let fits = b.iter().zip(b"AAAAANNNNA").all(|(b, kind)| if *kind == b'A' { b.is_ascii_uppercase() } else { b.is_ascii_digit() });
    (fits && b"PCHFATBLJG".contains(&b[3]) && ends(text, at + 10)).then_some(at + 10)
}

/// The Netherlands' BSN, by its test of eleven.
pub(super) fn bsn(text: &str, at: usize) -> Option<usize> {
    let (end, d) = in_groups(text, at, " .", &[&[9], &[4, 2, 3], &[3, 3, 3]])?;
    let sum = weighted(&d[..8], &[9, 8, 7, 6, 5, 4, 3, 2]);
    (sum > 0 && sum % 11 == u32::from(d[8]) && !one_digit(&d)).then_some(end)
}

/// Belgium's national number: `85.07.30-033.28`.
pub(super) fn belgium(text: &str, at: usize) -> Option<usize> {
    let (dash, birth) = in_part(text, at, '.', &[2, 2, 2])?;
    if text.as_bytes().get(dash) != Some(&b'-') {
        return None;
    }
    let (end, rest) = in_part(text, dash + 1, '.', &[3, 2])?;
    let number = value(&birth) * 1000 + value(&rest[..3]);
    let key = value(&rest[3..]);
    // Born from 2000 on: with a 2 before it.
    let fits = 97 - number % 97 == key || 97 - (u64::from(number) + 2_000_000_000) % 97 == u64::from(key);
    (fits && is_day(value(&birth[4..]).max(1), value(&birth[2..4]) % 20) && ends(text, end)).then_some(end)
}

/// Switzerland's AHV number: `756.9217.0769.85`, the check digit that of a barcode.
pub(super) fn ahv(text: &str, at: usize) -> Option<usize> {
    let (end, d) = in_part(text, at, '.', &[3, 4, 4, 2])?;
    let sum: u32 = d.iter().enumerate().map(|(i, &x)| u32::from(x) * (1 + 2 * (i as u32 % 2))).sum();
    (d[..3] == [7, 5, 6] && sum.is_multiple_of(10) && ends(text, end)).then_some(end)
}

/// Poland's PESEL.
pub(super) fn pesel(text: &str, at: usize) -> Option<usize> {
    let (end, d) = in_groups(text, at, "", &[&[11]])?;
    let sum = weighted(&d, &[1, 3, 7, 9, 1, 3, 7, 9, 1, 3, 1]);
    (sum.is_multiple_of(10) && is_day(value(&d[4..6]), value(&d[2..4]) % 20)).then_some(end)
}

/// Ireland's PPS number: seven digits, a check letter, and maybe another.
pub(super) fn pps(text: &str, at: usize) -> Option<usize> {
    let t = token(text, at, false)?;
    let b = t.text.as_bytes();
    if !matches!(b.len(), 8 | 9) || !b[..7].iter().all(u8::is_ascii_digit) || !b[7..].iter().all(u8::is_ascii_uppercase) {
        return None;
    }
    let second = b.get(8).filter(|c| **c != b'W').map_or(0, |c| 9 * u32::from(c - b'A' + 1));
    let sum = b[..7].iter().zip([8, 7, 6, 5, 4, 3, 2]).map(|(b, w)| u32::from(b - b'0') * w).sum::<u32>() + second;
    (b[7] == b"WABCDEFGHIJKLMNOPQRSTUV"[sum as usize % 23]).then_some(t.end)
}

/// Portugal's NIF.
pub(super) fn nif(text: &str, at: usize) -> Option<usize> {
    let (end, d) = in_groups(text, at, " ", &[&[9], &[3, 3, 3]])?;
    let rest = weighted(&d[..8], &[9, 8, 7, 6, 5, 4, 3, 2]) % 11;
    ((if rest < 2 { 0 } else { 11 - rest }) == u32::from(d[8]) && d[0] != 0).then_some(end)
}

/// Sweden's personnummer (`811228-9874`), Norway's fødselsnummer (eleven digits).
pub(super) fn nordic(text: &str, at: usize) -> Option<usize> {
    let sweden = || {
        let (end, d) = in_groups(text, at, "-", &[&[6, 4], &[8, 4], &[12], &[10]])?;
        let d = &d[d.len() - 10..];
        // The day may have 60 added to it.
        (luhn(d) && is_day(value(&d[4..6]) % 60, value(&d[2..4]))).then_some(end)
    };
    let norway = || {
        let (end, d) = in_groups(text, at, " ", &[&[11], &[6, 5]])?;
        let first = weighted(&d, &[3, 7, 6, 1, 8, 9, 4, 5, 2, 1]);
        let second = weighted(&d, &[5, 4, 3, 2, 7, 6, 5, 4, 3, 2, 1]);
        (first.is_multiple_of(11) && second.is_multiple_of(11) && is_day(value(&d[..2]) % 40, value(&d[2..4]) % 40)).then_some(end)
    };
    sweden().or_else(norway)
}

/// Denmark's CPR number: the date of birth and four digits.
pub(super) fn cpr(text: &str, at: usize) -> Option<usize> {
    let (end, d) = in_groups(text, at, "- ", &[&[6, 4], &[10]])?;
    is_day(value(&d[..2]), value(&d[2..4])).then_some(end)
}

/// Finland's personal identity code: `131052-308T`.
pub(super) fn hetu(text: &str, at: usize) -> Option<usize> {
    let b = text.as_bytes().get(at..at + 11)?;
    let digits: Vec<u8> = b[..6].iter().chain(&b[7..10]).map(|b| b.wrapping_sub(b'0')).collect();
    let fits = digits.iter().all(|d| *d < 10) && matches!(b[6], b'-' | b'+' | b'A'..=b'F' | b'U'..=b'Y') && is_day(value(&digits[..2]), value(&digits[2..4]));
    (fits && b[10] == b"0123456789ABCDEFHJKLMNPRSTUVWXY"[value(&digits) as usize % 31] && ends(text, at + 11)).then_some(at + 11)
}

/// Mexico's CURP: letters of the names, the date of birth, the sex and the state, and a check digit.
pub(super) fn curp(text: &str, at: usize) -> Option<usize> {
    let b = text.as_bytes().get(at..at + 18)?;
    let fits = b.iter().zip(b"AAAANNNNNNSAAAAAXN").all(|(&b, kind)| match kind {
        b'A' => b.is_ascii_uppercase(),
        b'S' => matches!(b, b'H' | b'M' | b'X'),
        b'X' => b.is_ascii_uppercase() || b.is_ascii_digit(),
        _ => b.is_ascii_digit(),
    });
    // The digits, then the Spanish alphabet: the Ñ stands before the O.
    let place = |b: u8| match b {
        b'0'..=b'9' => u32::from(b - b'0'),
        b'A'..=b'N' => u32::from(b - b'A') + 10,
        _ => u32::from(b - b'A') + 11,
    };
    if !fits {
        return None;
    }
    let sum: u32 = b[..17].iter().enumerate().map(|(i, &b)| place(b) * (18 - i as u32)).sum();
    ((10 - sum % 10) % 10 == place(b[17]) && ends(text, at + 18)).then_some(at + 18)
}

/// China's resident identity number: a place, the date of birth, an order, and a check digit or X.
pub(super) fn china(text: &str, at: usize) -> Option<usize> {
    let b = text.as_bytes().get(at..at + 18)?;
    if !b[..17].iter().all(u8::is_ascii_digit) || b[0] == b'0' {
        return None;
    }
    let d: Vec<u8> = b[..17].iter().map(|b| b - b'0').collect();
    let sum = weighted(&d, &[7, 9, 10, 5, 8, 4, 2, 1, 6, 3, 7, 9, 10, 5, 8, 4, 2]);
    (b[17].to_ascii_uppercase() == b"10X98765432"[sum as usize % 11] && compact_date(&d[6..14]).is_some() && ends(text, at + 18)).then_some(at + 18)
}

/// South Korea's resident registration number: the date of birth, the sex and century, and five digits more.
pub(super) fn korea(text: &str, at: usize) -> Option<usize> {
    let (end, d) = in_groups(text, at, "-", &[&[6, 7], &[13]])?;
    (is_day(value(&d[4..6]), value(&d[2..4])) && matches!(d[6], 1..=8)).then_some(end)
}

/// Singapore's NRIC and FIN: a letter, seven digits, a check letter.
pub(super) fn nric(text: &str, at: usize) -> Option<usize> {
    let b = text.as_bytes().get(at..at + 9)?;
    let d: Vec<u8> = b[1..8].iter().map(|b| b.wrapping_sub(b'0')).collect();
    if !d.iter().all(|d| *d < 10) {
        return None;
    }
    let sum = weighted(&d, &[2, 7, 6, 5, 4, 3, 2]) as usize;
    let letter = match b[0] {
        b'S' => b"JZIHGFEDCBA"[sum % 11],
        b'T' => b"JZIHGFEDCBA"[(sum + 4) % 11],
        b'F' => b"XWUTRQPNMLK"[sum % 11],
        b'G' => b"XWUTRQPNMLK"[(sum + 4) % 11],
        _ => return None,
    };
    (b[8] == letter && ends(text, at + 9)).then_some(at + 9)
}

/// South Africa's identity number: the date of birth, seven digits more, and a card's check digit.
pub(super) fn south_africa(text: &str, at: usize) -> Option<usize> {
    let (end, d) = in_groups(text, at, " ", &[&[13], &[6, 4, 3], &[6, 4, 2, 1]])?;
    (luhn(&d) && is_day(value(&d[4..6]), value(&d[2..4]))).then_some(end)
}

/// Chile's RUT: `12.345.678-5`.
pub(super) fn rut(text: &str, at: usize) -> Option<usize> {
    let b = text.as_bytes();
    let first = b[at..].iter().take(9).take_while(|b| b.is_ascii_digit()).count();
    let (dash, d) = if (1..=2).contains(&first) { in_part(text, at, '.', &[first, 3, 3])? } else { in_part(text, at, '.', &[first])? };
    if !(7..=8).contains(&d.len()) || b.get(dash) != Some(&b'-') {
        return None;
    }
    let sum: u32 = d.iter().rev().enumerate().map(|(i, &x)| u32::from(x) * (2 + i as u32 % 6)).sum();
    let check = b"0K987654321"[sum as usize % 11];
    (b.get(dash + 1)?.to_ascii_uppercase() == check && ends(text, dash + 2)).then_some(dash + 2)
}

/// Turkey's identity number, by its last two digits.
pub(super) fn turkey(text: &str, at: usize) -> Option<usize> {
    let (end, d) = in_groups(text, at, " ", &[&[11], &[3, 3, 3, 2]])?;
    let every = |from: usize, to: usize| (from..to).step_by(2).map(|i| i32::from(d[i])).sum::<i32>();
    let tenth = (7 * every(0, 9) - every(1, 8)).rem_euclid(10);
    let last = d[..10].iter().map(|&x| i32::from(x)).sum::<i32>() % 10;
    (d[0] != 0 && tenth == i32::from(d[9]) && last == i32::from(d[10])).then_some(end)
}

/// An identity card, or "national ID" of a country not said: digits, letters before or among them.
pub(super) fn identity(text: &str, at: usize) -> Option<usize> {
    let t = token(text, at, false)?;
    let small = t.text.contains(|c: char| c.is_ascii_lowercase());
    ((7..=14).contains(&t.text.len()) && t.digits >= 5 && t.letters <= 5 && !small && !is_date(t.text)).then_some(t.end)
}
