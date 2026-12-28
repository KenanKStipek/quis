//! Personal numbers: US Social Security numbers and ITINs by their shape, and those and others beside a word that names
//! them.
//!
//! Two ways to one. A number whose shape is its own (`219-09-9999`) is one wherever it stands ([`alone`]). Any other
//! needs its name: a label is looked for first ([`words::LABELS`]: "Social Security number", `employeeSsn`, "routing"),
//! then what may stand between a label and its value is walked over ([`after_label`]: `:`, `=`, quotes, "is", "number",
//! "for Jane Roe is", tags, a line break), and what stands there must have the shape of what the label names
//! ([`shapes`]). The method is that of [`crate::passwords`], and easier: a number has a shape.
//!
//! Every look ahead or back is bounded, so the cost stays linear in the text.

mod shapes;
pub(crate) mod table;
mod words;

use crate::passwords::{floor, skip_blanks, words as sentence};
use crate::policy::SignalsOff;
use crate::scan::is_word_char;
use aho_corasick::{Input, PatternID};
use words::{Label, Number, STEMS};

/// How far a value stands from its label.
const REACH: usize = 96;

/// What a number is.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) enum Kind {
    /// A US Social Security number.
    Ssn,
    /// A bank account.
    Account,
    /// The bank of an account: a routing number, a sort code.
    Routing,
    Passport,
    License,
    TaxId,
    /// A date of birth.
    Birth,
    /// A patient's or an insured person's.
    Record,
    NationalId,
    /// One that [`crate::sensitive`]'s own patterns don't read: beside a word that calls, or in a column.
    Phone,
    Card,
}

impl Kind {
    /// Those that only this module finds.
    pub const ALL: [Kind; 9] = [Kind::Ssn, Kind::Account, Kind::Routing, Kind::Passport, Kind::License, Kind::TaxId, Kind::Birth, Kind::Record, Kind::NationalId];

    pub fn signal(self) -> &'static str {
        match self {
            Kind::Ssn => "sensitive.ssn",
            Kind::Account => "sensitive.bank_account",
            Kind::Routing => "sensitive.routing_number",
            Kind::Passport => "sensitive.passport",
            Kind::License => "sensitive.driver_license",
            Kind::TaxId => "sensitive.tax_id",
            Kind::Birth => "sensitive.date_of_birth",
            Kind::Record => "sensitive.medical_record",
            Kind::NationalId => "sensitive.national_id",
            Kind::Phone => "sensitive.phone",
            Kind::Card => "sensitive.card",
        }
    }

    pub fn category(self) -> &'static str {
        match self {
            Kind::Ssn => crate::sensitive::SSN,
            Kind::Account => crate::sensitive::ACCOUNT,
            Kind::Routing => crate::sensitive::ROUTING,
            Kind::Passport => crate::sensitive::PASSPORT,
            Kind::License => crate::sensitive::LICENSE,
            Kind::TaxId => crate::sensitive::TAXID,
            Kind::Birth => crate::sensitive::DOB,
            Kind::Record => crate::sensitive::RECORD,
            Kind::NationalId => crate::sensitive::NATIONALID,
            Kind::Phone => crate::sensitive::PHONE,
            Kind::Card => crate::sensitive::CARD,
        }
    }
}

/// A personal number of the text.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(crate) struct Found {
    pub start: usize,
    pub end: usize,
    pub kind: Kind,
    /// Where the label stands that names it; nowhere (`(0, 0)`) for one that is a number by its shape.
    label: (usize, usize),
}

impl Found {
    fn new(start: usize, end: usize, kind: Kind) -> Found {
        Found { start, end, kind, label: (0, 0) }
    }

    /// The same, found by the label that stands at `label`.
    fn named(self, label: (usize, usize)) -> Found {
        Found { label, ..self }
    }
}

/// The personal numbers of `text`, in order, none over another.
pub(crate) fn detect(text: &str) -> Vec<Found> {
    let mut by_shape = Vec::new();
    let near = digits(text, &mut by_shape);
    let mut found = labelled(text, &near);
    if !by_shape.is_empty() {
        // The label knows better what it names.
        let free = |f: &Found| found.get(found.partition_point(|n| n.end <= f.start)).is_none_or(|n| f.end <= n.start);
        let more: Vec<Found> = by_shape.into_iter().filter(free).collect();
        found.extend(more);
        found.sort_unstable_by_key(|f| f.start);
    }
    found
}

/// How many labels of what is off are taken away one after the other: `SSN/EIN/TIN/MRN: 219099999`.
const LABELS_OFF: usize = 6;

/// The numbers that a label for something `off` hides: the first label that fits takes a number (`Tax ID (SSN): 219099999`),
/// one that isn't known stops the label before it (`SSN/EIN: 219099999`), and one that is a number by its shape goes by its
/// label's name (`phone 219-09-9999`). So the labels that found something off are taken out of the text, and what is on and
/// was hidden by them is what the others find there.
pub(crate) fn hidden_by(text: &str, off: &SignalsOff) -> Vec<Found> {
    let is_off = |f: &Found| off.contains(f.kind.signal());
    let mut hidden = Vec::new();
    let near = digits(text, &mut hidden);
    let mut left: Vec<(usize, usize)> = Vec::new();
    let mut copy = std::borrow::Cow::Borrowed(text);
    for _ in 0..=LABELS_OFF {
        let (gone, on): (Vec<Found>, Vec<Found>) = labelled(&copy, &near).into_iter().partition(is_off);
        hidden.extend(on);
        if gone.is_empty() {
            break;
        }
        left.extend(gone.iter().map(|f| (f.start, f.end)));
        let mut bytes = copy.as_bytes().to_vec();
        for f in &gone {
            let (from, to) = with_joints(&copy, f.label);
            bytes[from..to].fill(b' ');
            // What stands in brackets behind it is now the name: a column `Tax ID (SSN)`.
            let behind = skip_blanks(&copy, to);
            let inside = copy[behind..floor(&copy, behind + REACH)].strip_prefix('(').and_then(|inside| inside.find([')', '\n']));
            if let Some(close) = inside.filter(|&len| copy[behind + 1 + len..].starts_with(')')) {
                (bytes[behind], bytes[behind + 1 + close]) = (b' ', b' ');
            }
        }
        copy = String::from_utf8(bytes).expect("a label is whole characters").into();
    }
    left.sort_unstable();
    // How far those reach that start no later, as one may lie in another.
    let mut end = 0;
    left.iter_mut().for_each(|l| (end, l.1) = (end.max(l.1), end.max(l.1)));
    let is_left = |f: &Found| left.partition_point(|l| l.0 < f.end).checked_sub(1).is_some_and(|i| f.start < left[i].1);
    hidden.retain(|f| !is_off(f) && is_left(f));
    hidden.sort_unstable_by_key(|f| (f.start, f.end, f.kind.signal()));
    hidden.dedup_by_key(|f| (f.start, f.end, f.kind));
    hidden
}

/// A label with what joins it to another: `SSN/EIN`, `ssn_or_tin`, "Tax ID number (SSN)". What is left is the other's name.
fn with_joints(text: &str, (mut from, mut to): (usize, usize)) -> (usize, usize) {
    const BEHIND: [&str; 11] = ["numbers", "number", "no.", "nr.", "num", "id", "#", "/", "&", "or", "and"];
    const BEFORE: [&str; 5] = ["/", "&", "or", "and", "_"];
    let word = |c: Option<char>| c.is_some_and(char::is_alphanumeric);
    let blank = |c: char| matches!(c, ' ' | '_');
    loop {
        let rest = &text[to..floor(text, to + 24)];
        let at = rest.trim_start_matches(blank);
        let joint = BEHIND.iter().find(|j| at.get(..j.len()).is_some_and(|a| a.eq_ignore_ascii_case(j)) && !(word(j.chars().next_back()) && word(at[j.len()..].chars().next())));
        let Some(joint) = joint else { break };
        to += rest.len() - at.len() + joint.len();
    }
    loop {
        let rest = &text[floor(text, from.saturating_sub(24))..from];
        let at = rest.trim_end_matches(blank);
        let joint = BEFORE.iter().find(|j| at.len().checked_sub(j.len()).and_then(|i| at.get(i..)).is_some_and(|a| a.eq_ignore_ascii_case(j)) && !(word(j.chars().next()) && word(at[..at.len() - j.len()].chars().next_back())));
        let Some(joint) = joint else { break };
        from -= rest.len() - at.len() + joint.len();
    }
    (from, to)
}

/// The fields of the columns that are called a password or a key.
pub(crate) fn columns_of_secrets(text: &str) -> Vec<(usize, usize)> {
    table::secrets(text)
}

/// How far the digits of one value may be apart (`12 de septiembre de 1987`), and how many the least of them has: more
/// than a year, but for India's PAN (`ABCPK1234F`).
const APART: usize = 20;
const FEWEST: usize = 5;
/// How far before its value a label starts, the longest one there is and what may stand between included; and how far
/// after it one stands that comes after.
const BEFORE: usize = REACH + 48;
const AFTER: usize = 56;
/// How many lines above a table's row its head is looked for: rows without a number, the line under the head.
const ABOVE: usize = 9;

/// Every run of digits of `text`: the numbers whose shape is telling by itself go into `found`, and where enough digits
/// stand together for a value, the text around them, in which a label is looked for, is given back.
fn digits(text: &str, found: &mut Vec<Found>) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let mut near: Vec<(usize, usize)> = Vec::new();
    // The digits that stand together so far: from, to, how many.
    let mut group = (0, 0, 0);
    let mut close = |(from, to, n): (usize, usize, usize)| {
        let pan = || n == 4 && from >= 5 && bytes[from - 5..from].iter().all(u8::is_ascii_uppercase);
        if n < FEWEST && !pan() {
            return;
        }
        let covered = near.last().map_or(0, |r: &(usize, usize)| r.1);
        let to = floor(text, to + AFTER);
        let mut start = floor(text, from.saturating_sub(BEFORE));
        if from > covered {
            // The lines above, no further than was read already.
            let least = floor(text, covered.max(from.saturating_sub(table::HEAD)));
            let mut line = from;
            for _ in 0..=ABOVE {
                match text[least..line].rfind('\n') {
                    Some(i) => line = least + i,
                    None => {
                        line = least;
                        break;
                    }
                }
            }
            start = start.min(floor(text, line));
        }
        match near.last_mut() {
            Some(last) if start <= last.1 => last.1 = to.max(last.1),
            _ => near.push((start, to)),
        }
    };
    let mut at = 0;
    // Up to where a number was found.
    let mut taken = 0;
    while let Some(start) = next_digit(bytes, at) {
        at = start + 1;
        while bytes.get(at).is_some_and(u8::is_ascii_digit) {
            at += 1;
        }
        if start - group.1 <= APART && group.2 > 0 {
            group = (group.0, at, group.2 + at - start);
        } else {
            close(group);
            group = (start, at, at - start);
        }
        if start < taken {
            continue;
        }
        if at - start == 2 && bytes.get(at) == Some(&b'-') && begins(text, start) {
            if let Some((end, account)) = shapes::sort_code_and_account(text, start) {
                found.extend([Found::new(start, end, Kind::Routing), Found::new(account.0, account.1, Kind::Account)]);
                taken = account.1;
                continue;
            }
        }
        if let Some(number) = by_shape(text, start, at) {
            taken = number.end;
            found.push(number);
        }
    }
    close(group);
    near
}

fn next_digit(bytes: &[u8], mut at: usize) -> Option<usize> {
    // Sixteen at a time: most of a text has none.
    while let Some(chunk) = bytes.get(at..at + 16) {
        if chunk.iter().fold(false, |any, b| any | b.is_ascii_digit()) {
            break;
        }
        at += 16;
    }
    bytes[at.min(bytes.len())..].iter().position(u8::is_ascii_digit).map(|i| at + i)
}

/// The number that is one by its shape, most with check digits, and whose first digits are `text[start..end]`.
fn by_shape(text: &str, start: usize, end: usize) -> Option<Found> {
    let bytes = text.as_bytes();
    let after = bytes.get(end).copied();
    let capitals = |n: usize| start.checked_sub(n).filter(|&from| bytes[from..from + n].iter().all(u8::is_ascii_uppercase));
    let national = |from: usize, end: Option<usize>| end.map(|end| (from, end, Kind::NationalId));
    let (from, end, kind) = match (end - start, after) {
        (3, Some(b'.')) => national(start, shapes::cpf(text, start).or_else(|| shapes::ahv(text, start))),
        (3, Some(b'-' | 0xE2)) => shapes::dashed_nine(text, start).map(|(end, nine)| (start, end, if nine == shapes::Nine::Ssn { Kind::Ssn } else { Kind::TaxId })),
        (2, Some(b'.')) => national(start, shapes::belgium(text, start)),
        (2, Some(b' ')) if start > 2 && bytes[start - 1] == b' ' && bytes[start - 3..start - 1].iter().all(u8::is_ascii_uppercase) => national(start - 3, shapes::nino(text, start - 3).filter(|&end| bytes[end - 1].is_ascii_uppercase())),
        (2, Some(b' ')) => national(start, shapes::pension(text, start)),
        (2, Some(_)) => capitals(6).and_then(|from| national(from, shapes::codice_fiscale(text, from))),
        (6, Some(_)) => capitals(4).and_then(|from| national(from, shapes::curp(text, from))),
        (1, Some(b' ')) => national(start, shapes::nir(text, start)),
        // A member's number as US insurers print it, `YZR552091773`, where a card is spoken of.
        (9, _) => capitals(3).filter(|&from| begins(text, from) && words::is_of_insurance(&text[floor(text, from.saturating_sub(80))..from])).and_then(|from| Some((from, shapes::member(text, from)?, Kind::Record))),
        (1, Some(b'A'..=b'Z')) => shapes::printed_beneficiary(text, start).map(|end| (start, end, Kind::Record)),
        (17 | 18, _) => national(start, shapes::china(text, start)),
        _ => None,
    }?;
    begins(text, from).then_some(Found::new(from, end, kind))
}

/// Whether a number by itself can begin at `at`: not in a word or in a longer number (`12-219-09-9999`, `1.219-09-9999`).
fn begins(text: &str, at: usize) -> bool {
    let mut before = text[..at].chars().rev();
    match before.next() {
        None => true,
        Some(c) if is_word_char(c) || matches!(c, '+' | '$') => false,
        Some('-' | '‐' | '‑' | '–') => !before.next().is_some_and(char::is_alphanumeric),
        Some('.' | '/' | ',') => !before.next().is_some_and(|c| c.is_ascii_digit()),
        Some(_) => true,
    }
}

/// The numbers beside a word that names them, in the parts of `text` that hold digits.
fn labelled(text: &str, near: &[(usize, usize)]) -> Vec<Found> {
    let mut found: Vec<Found> = Vec::new();
    let mut tables: Vec<Found> = Vec::new();
    let mut at = 0;
    // Up to where the lines have been looked at for a table's head.
    let mut looked = 0;
    // Where the last head ends: what stands below it is a column's, not the next value of the head's last word.
    let mut head = 0;
    let hits = near.iter().flat_map(|&(from, to)| STEMS.find_iter(Input::new(text).range(from..to)));
    for hit in hits {
        // Inside of the label before, or of the number it names.
        if hit.start() < at {
            continue;
        }
        if words::is_rows(hit.pattern()) {
            at = hit.end();
            // One inside of the rows of another is a row's own.
            if hit.start() < looked {
                continue;
            }
            if let Some(table) = table::insert(text, at) {
                (looked, head) = (table.end, table.head);
                tables.extend(table.found);
            }
            continue;
        }
        if hit.start() >= looked && label_at(text, hit.pattern(), hit.start(), true).is_some() {
            let table = table::read(text, hit.start());
            (looked, head) = (table.end, table.head);
            tables.extend(table.found);
        }
        let Some((label, end)) = label_at(text, hit.pattern(), hit.start(), false) else { continue };
        let name = (hit.start(), end);
        at = end;
        if let Some(two) = pair(text, end, label) {
            at = two[1].end;
            found.extend(two.map(|f| f.named(name)));
            continue;
        }
        let first = if matches!(label.number, Number::Call | Number::CallTo) { after_call(text, end, label) } else { after_label(text, end, label) };
        let first = first.or_else(|| after_insurance(text, end, label)).filter(|first| !is_merged(text, label, end, first));
        let Some(first) = first.filter(|first| hit.start() >= head || first.start < head) else {
            let before = match () {
                _ if words::is_ssn(label) => before_label(text, hit.start()),
                _ if words::is_japanese(label) => before_call(text, hit.start(), label),
                _ => None,
            };
            found.extend(before.filter(|b| found.last().is_none_or(|last| last.end <= b.start)).map(|f| f.named(name)));
            continue;
        };
        at = first.end;
        found.push(first.named(name));
        let list = List::of(text, label, end, &first);
        while let Some(next) = next_of_list(text, at, label, list) {
            at = next.end;
            found.push(next.named(name));
        }
    }
    if !tables.is_empty() {
        found.extend(tables);
        // One that both found is one; where they differ, the first.
        found.sort_by_key(|f| (f.start, std::cmp::Reverse(f.end)));
        let mut end = 0;
        found.retain(|f| f.start >= end && {
            end = f.end;
            true
        });
    }
    found
}

/// The label whose stem stands at `at`, and where it ends; `field`: as the field of a table's head.
fn label_at(text: &str, stem: PatternID, at: usize, field: bool) -> Option<(&'static Label, usize)> {
    words::labels(stem).iter().find_map(|label| Some((label, words::matches(text, at, label, field)?)))
}

/// Whether another number may follow the first under a label.
#[derive(Clone, Copy)]
struct List {
    /// On the same line: after a label for several, in square brackets, or where the shape tells what it is.
    here: bool,
    /// On the lines below: after a label for several, or one that stands alone on its line and asks for no answer.
    below: bool,
}

impl List {
    fn of(text: &str, label: &Label, end: usize, first: &Found) -> List {
        let between = &text[end..first.start];
        let several = words::is_plural(text, label, end) || between.contains('[');
        List { here: several || matches!(first.kind, Kind::Ssn | Kind::Phone), below: several || between.contains('\n') && !between.contains(['?', '>']) }
    }
}

/// The next of a list, after `, `, "and" or a line break: `SSNs: 219-09-9999, 078-05-1120`.
fn next_of_list(text: &str, at: usize, label: &Label, list: List) -> Option<Found> {
    let rest = &text[at..floor(text, at + 24)];
    let sep = rest.trim_start_matches(['"', '\'', '`']);
    let line = || sep.strip_prefix('\n').or_else(|| sep.strip_prefix("\r\n")).filter(|_| list.below);
    let here = || {
        let word = sep.trim_start_matches([',', ' ']);
        sep.strip_prefix([',', ';']).or_else(|| ["and ", "or ", "/ ", "& "].iter().find_map(|and| word.strip_prefix(and))).filter(|_| list.here)
    };
    let sep = line().or_else(here)?;
    let value = sep.trim_start_matches([' ', '\t', '"', '\'', '`', '-', '*']);
    let value = if list.below { value.trim_start_matches(['\n', ' ', '\t', '"', '\'', '`', '-', '*']) } else { value };
    let next = read(text, at + rest.len() - value.len(), label)?;
    // `phone: 3125550188, 20450000`
    (next.kind != Kind::Phone || shapes::called(text, next.start) == Some(next.end)).then_some(next)
}

/// Two numbers under one label, the bank's and the account's: "Routing and account: 121000248 7731209844", whose first
/// word ends at `from`.
fn pair(text: &str, from: usize, label: &Label) -> Option<[Found; 2]> {
    let deposit = words::is_direct_deposit(label);
    if !deposit && !words::begins_pair(label) {
        return None;
    }
    let limit = floor(text, from + 64);
    let mut at = from;
    let (mut joined, mut second) = (deposit, deposit);
    let number = |at: usize| {
        let read = |shape: fn(&str, usize) -> Option<usize>, kind| shape(text, at).map(|end| Found::new(at, end, kind));
        begins(text, at).then(|| read(shapes::routing, Kind::Routing).or_else(|| read(shapes::sort_code, Kind::Routing)).or_else(|| read(shapes::account, Kind::Account))).flatten()
    };
    let first = loop {
        let rest = text.get(at..limit)?;
        let c = rest.chars().next()?;
        if c.is_ascii_digit() {
            break number(at)?;
        }
        if c.is_alphabetic() {
            let word = words::word(rest);
            let lower = word.to_ascii_lowercase();
            joined |= lower == "and";
            second |= joined && words::is_part_of_pair(&lower);
            if !(lower == "and" || lower == "code" || words::is_part_of_pair(&lower) || words::is_number_word(&lower)) {
                return None;
            }
            at += word.len();
            continue;
        }
        joined |= matches!(c, '/' | '&');
        if !matches!(c, ' ' | '/' | '&' | '#' | ':' | '.' | '_' | '=') {
            return None;
        }
        at += 1;
    };
    let rest = &text[first.end..floor(text, first.end + 16)];
    // "routing 121000248 7731209844"
    let bare = !second && first.kind == Kind::Routing && matches!(label.stem(), "routing" | "aba" | "rtn");
    let next = rest.trim_start_matches([' ', ',', '/', '&', '|', ';']);
    let next = next.strip_prefix("and ").unwrap_or(next);
    let second_at = first.end + rest.len() - next.len();
    if !(second || bare && text[first.end..second_at].trim().is_empty()) || second_at == first.end || !next.starts_with(|c: char| c.is_ascii_digit()) {
        return None;
    }
    let other = number(second_at)?;
    let written = &text[other.start..other.end];
    let alone = || written.len() >= 8 && !shapes::is_date(written) && !shapes::is_counted(&text[other.end..]);
    (first.kind != other.kind && (second || alone())).then_some([first, other])
}

/// "Policy: HAP-22019384", "Member 880213447 not eligible": without "number", where an insurance is spoken of.
fn after_insurance(text: &str, from: usize, label: &Label) -> Option<Found> {
    if !words::is_insureds(label) {
        return None;
    }
    let colon = text[from..].starts_with(": ");
    let at = from + 1 + usize::from(colon);
    let found = text[from..].starts_with([' ', ':']).then(|| read(text, at, label)).flatten()?;
    let value = &text[at..found.end];
    // A policy may be any rule: "policy 12345678".
    let fits = label.stem() != "policy" || colon && value.starts_with(|c: char| c.is_ascii_uppercase());
    let long = value.bytes().filter(u8::is_ascii_digit).count() >= 8;
    let near = [&text[floor(text, from.saturating_sub(120))..from], &text[found.end..floor(text, found.end + 64)]];
    (fits && long && near.into_iter().any(words::is_of_claims)).then_some(found)
}

/// Whether `found` behind `label`, which ends at `from`, is a merge request: "MR #182345", but "MR #: 182345" is none.
fn is_merged(text: &str, label: &Label, from: usize, found: &Found) -> bool {
    let near = || &text[floor(text, from.saturating_sub(120))..floor(text, found.end + 80)];
    words::is_merge_request(label) && !text[from..found.start].contains(':') && !words::is_of_medicine(near())
}

/// The Social Security number a sentence names after it: "219 09 9999 is her SSN", "is 219099999 a valid SSN?".
fn before_label(text: &str, label: usize) -> Option<Found> {
    let window = &text[floor(text, label.saturating_sub(48))..label];
    let last = window.rfind(|c: char| c.is_ascii_digit())?;
    let between = &window[last + 1..];
    let said = between.trim_start().strip_prefix(['(', '=', '-']).is_some_and(|rest| rest.trim().is_empty()) || {
        let mut words = between.split_whitespace();
        let of_whom = |w: &str| matches!(w, "a" | "an" | "the" | "my" | "her" | "his" | "their" | "your" | "valid" | "real" | "correct" | "right");
        words.next().is_some_and(|w| w == "is" || w == "was" || of_whom(w)) && words.all(of_whom)
    };
    if !said {
        return None;
    }
    let end = label - between.len();
    // Nine digits, and two signs between them at most.
    (9..=11).find_map(|len| {
        let start = end.checked_sub(len).filter(|&start| text.is_char_boundary(start) && begins(text, start))?;
        (text.as_bytes()[start].is_ascii_digit() && shapes::ssn(text, start) == Some(end)).then_some(Found::new(start, end, Kind::Ssn))
    })
}

/// The value at `at`, if it has the shape of what `label` names.
fn read(text: &str, at: usize, label: &Label) -> Option<Found> {
    if !(text.as_bytes().get(at)?.is_ascii_alphanumeric() || text.as_bytes()[at] == b'(') || text[..at].ends_with(is_word_char) {
        return None;
    }
    (label.read)(text, at).map(|(end, kind)| Found::new(at, end, kind))
}

/// The phone number that one is to call: "call 212 555 0150", "reach me at …", "rufen Sie uns unter … an".
fn after_call(text: &str, from: usize, label: &Label) -> Option<Found> {
    // "calls", "contacts"
    if words::is_plural(text, label, from) {
        return None;
    }
    let limit = floor(text, from + 56);
    let mut at = from;
    let mut words = 0;
    // Whether the word before leads to a number.
    let mut leads = label.number == Number::Call;
    while at < limit {
        let rest = &text[at..limit];
        let c = rest.chars().next()?;
        if c.is_ascii_digit() || c == '(' {
            return leads.then(|| read(text, at, label)).flatten();
        }
        if c.is_alphabetic() {
            let word = words::word(rest);
            words += 1;
            leads = words::leads_to_number(&word.to_lowercase());
            at += word.len();
            if words > 5 {
                return None;
            }
            continue;
        }
        match c {
            ' ' | '\u{A0}' => {}
            // "appelez-moi", "toll-free", "don't"
            '-' | '\'' | '’' if rest[c.len_utf8()..].starts_with(char::is_alphabetic) && !text[..at].ends_with(' ') => {}
            ':' if !words::is_plain_verb(label) => leads = true,
            ',' if words::is_contact(label) => leads = true,
            _ => return None,
        }
        at += c.len_utf8();
    }
    None
}

/// `03-1234-5678に電話`: the number stands before the word.
fn before_call(text: &str, label: usize, call: &Label) -> Option<Found> {
    let end = ["に", "へ", "まで", "に、"].iter().find_map(|to| text[..label].strip_suffix(to))?.trim_end().len();
    let written = text[floor(text, end.saturating_sub(24))..end].bytes().rev().take_while(|b| b.is_ascii_digit() || matches!(b, b'-' | b' ' | b'(' | b')')).count();
    let start = end - text[end - written..end].trim_start().len();
    read(text, start, call).filter(|found| found.end == end)
}

/// The number after the label that ends at `from`.
fn after_label(text: &str, from: usize, label: &Label) -> Option<Found> {
    let limit = floor(text, from + REACH);
    let mut at = from;
    // Whether a word such as "number" said that one follows.
    let mut numbered = label.number == Number::Said;
    // Inside of "for Jane Roe": any words, up to "is" or a colon.
    let mut about = false;
    let (mut lines, mut commas) = (0, 0);
    // `phone2`, "Phone 2"
    let mut indexed = false;
    // The label stood in a question, or "please" behind it.
    let (mut asked, mut pleased) = (false, false);
    // The word before was an abbreviation, whose full stop doesn't end the sentence.
    let mut short = true;
    while at < limit {
        let rest = &text[at..limit];
        let c = rest.chars().next()?;
        // "SSN on application 468288779"
        if about && c.is_ascii_digit() && words::is_ssn(label) && words::is_on_paper(&text[from..at]) {
            about = false;
        }
        if c.is_ascii_digit() || c.is_ascii_uppercase() || (c.is_ascii_lowercase() && !about) {
            if !about && (numbered || matches!(label.number, Number::Free | Number::Bank)) {
                if let Some(found) = read(text, at, label) {
                    // "Phone 2: 0.873452" may be a figure: there only one that is written as some country's numbers are.
                    if indexed && found.kind == Kind::Phone && shapes::called(text, at) != Some(found.end) {
                        return None;
                    }
                    let bank = label.number != Number::Bank || words::is_banks(text, label, from, (found.start, found.end), numbered);
                    return bank.then_some(found);
                }
            }
            if c.is_ascii_digit() {
                // `phone1:`, "Phone 2:", "passport for I-9:"
                let len = rest.bytes().take_while(u8::is_ascii_digit).count();
                let index = rest[len..].trim_start_matches(['"', '\'', ' ']).starts_with([':', '=']) && !rest[len..].starts_with(":0");
                if len > 1 || !index {
                    return None;
                }
                at += len;
                indexed = true;
                continue;
            }
        }
        if c.is_alphabetic() {
            let word = words::word(rest);
            let len = word.len();
            let lower = word.to_lowercase();
            // "The account number, please?" and the answer below.
            if lines > 0 && words::is_speaker(&lower) && text[at + len..].starts_with(':') && text[..at].trim_end_matches([' ', '>', '*']).ends_with('\n') {
                at += len + 1;
                continue;
            }
            if about {
                if sentence::says(&lower) && at + len < limit && !text[at + len..].starts_with(|c: char| c.is_alphanumeric()) {
                    about = false;
                }
            } else if lower == "id" {
                if matches!(label.number, Number::NotId | Number::Bank) || text[..at].ends_with(|c: char| c == '_' || c.is_lowercase()) && label.number == Number::Free {
                    return None;
                }
                numbered = true;
            } else if words::is_number_word(&lower) || lower == "n" && text[at + len..].starts_with(['.', '°', 'º']) {
                numbered = true;
            } else if (sentence::preposition(&lower) || words::is_pronoun(&lower)) && text[at + len..].starts_with(' ') && !text[..at].ends_with(['_', '-']) {
                // "for Jane Roe is", "we have for her is"
                about = true;
            } else if !(sentence::says(&lower) || sentence::adverb(&lower) || matches!(lower.as_str(), "value" | "s" | "the" | "der" | "le" | "el" | "il" | "card" | "or" | "please" | "down" | "listed" | "as") || words::is_state(word)) {
                return None;
            }
            pleased |= lower == "please";
            short = len <= 4;
            at += len;
            continue;
        }
        match c {
            ' ' | '\t' | '\u{A0}' => {}
            '\r' => {}
            '\n' => {
                lines += 1;
                if lines > 2 || about {
                    return None;
                }
                // The answer, behind who gives it: `[10:26] kim: 880214477`.
                let line = rest[1..].split('\n').next().unwrap_or("");
                if let Some(name) = (asked || pleased && line.starts_with('[')).then(|| line[..floor(line, 40)].rfind(": ")).flatten() {
                    at += 1 + name + 2;
                    (asked, pleased) = (false, false);
                    continue;
                }
            }
            '(' => {
                // "the SSN on file (078051120)"
                if about && rest[1..].starts_with(|c: char| c.is_ascii_digit()) {
                    about = false;
                }
                // `(030) 231250`
                if !about && (numbered || label.number == Number::Free) {
                    if let Some(found) = read(text, at, label) {
                        return Some(found);
                    }
                }
                // `(SSN)`, `(MM/DD/YYYY)`, but the number itself may stand in them too.
                let inside = &rest[1..];
                let first = inside.chars().next()?;
                if !(first.is_ascii_digit() || (first.is_ascii_uppercase() && read(text, at + 1, label).is_some())) {
                    let close = inside.find([')', '\n']).filter(|&i| inside[i..].starts_with(')') && !inside[..i].contains(|c: char| c.is_ascii_digit()));
                    if let Some(close) = close {
                        at += close + 2;
                        short = false;
                        continue;
                    }
                }
            }
            '<' => {
                // A tag, or the `<` of an address.
                if rest[1..].starts_with(|c: char| c == '/' || c.is_ascii_alphabetic()) {
                    let close = rest.find('>')?;
                    at += close + 1;
                    continue;
                }
            }
            '#' | '№' => numbered = true,
            // `{"text":"MRN"},"value":"00482913"`
            '}' if !rest.starts_with("},\"") => return None,
            'º' | '°' => {}
            ':' | '：' | '=' => about = false,
            '.' => {
                // `getByLabel('SSN').fill('…')`
                if let Some(call) = [".fill(", ".type(", ".sendKeys(", ".send_keys(", ".setValue(", ".pressSequentially("].iter().find(|call| rest.starts_with(**call)) {
                    at += call.len();
                    continue;
                }
                if about || !short || !text[at + 1..].starts_with([' ', ':', '#', '\n', '\t', '"', '\'']) {
                    return None;
                }
            }
            ',' => {
                commas += 1;
                let after = &text[skip_blanks(text, at + 1)..];
                // "my checking account, no. 880214477"
                let value_next = words::is_number_word(&words::word(after).to_ascii_lowercase()) || after.starts_with('#') || after.starts_with("please") || after.starts_with(['"', '\'', '`']) || after.starts_with(|c: char| c.is_ascii_digit());
                if commas > 1 || !value_next && !about {
                    return None;
                }
            }
            '?' => {
                if !text[at + 1..].starts_with([' ', '\n', '\r']) {
                    return None;
                }
                asked = true;
            }
            '"' | '\'' | '`' | '’' | '”' | '“' | '*' | '_' | '-' | '–' | '—' | '→' | '>' | '[' | ']' | '{' | '}' | ')' | '|' | '\\' | '/' => {}
            _ => return None,
        }
        at += c.len_utf8();
    }
    None
}

/// Whether the six digits `text[start..end]`, which follow the word "PIN", are a postal code of India.
pub(crate) fn is_postal_code(text: &str, start: usize, end: usize) -> bool {
    let code = &text.as_bytes()[start..end];
    code.len() == 6 && code.iter().all(u8::is_ascii_digit) && matches!(code[0], b'1'..=b'8') && words::is_place_in_india(&text[floor(text, start.saturating_sub(64))..floor(text, end + 40)])
}
