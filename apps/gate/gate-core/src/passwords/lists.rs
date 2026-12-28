//! Where a word names more than one password, or one with spaces in it: a column of a table (`name,url,username,password`,
//! as a browser exports them, Markdown, what `psql` prints), a list (`Passwords: …, …`), and the line of an `.env` file.

use super::words::{self, Place};
use super::{bare_value, checked_quote, floor, label, line_end, skip_blanks, whole, Kind, Label, LONGEST, NAME, STEMS};
use crate::personal::table::rows;

/// How far back the line above a table's head is looked for, twice over.
const ABOVE: usize = 2048;

/// Whether a field of a table's head can end at `at`: a separator or the line's end comes next.
pub(super) fn ends_field(text: &str, at: usize) -> bool {
    let rest = text[at..].trim_start_matches([' ', '"', '\'', '`', '*', '\r']);
    // "Password (staging)"
    let more = rest.starts_with('(').then(|| rest[..floor(rest, 40)].find(')')).flatten().map_or(0, |i| i + 1);
    rest[more..].trim_start_matches([' ', '"', '\'', '`', '*', '\r']).starts_with([',', ';', '\t', '|', '\n'])
}

/// A column of passwords.
#[derive(Clone, Copy)]
struct Column {
    kind: Kind,
    /// "Passwords", which a table also counts: `Year,Passwords`.
    plural: bool,
}

/// Reads the table whose head the label at `at` stands in, if it does, and gives back up to where nobody needs to look for
/// another.
pub(super) fn read_table(text: &str, at: usize, found: &mut Vec<(usize, usize)>) -> usize {
    rows(text, at, |fields, line| columns(text, fields, line), |column, from, to| found.extend(field(text, column, from, to))).0
}

/// Which of the fields of a table's head name passwords. A number has a shape of its own and a password has none, so the head
/// must be plainly one: names alone, one of them of an account or what else has a password, and no other row above it.
fn columns(text: &str, fields: &[(usize, usize)], line: &str) -> Vec<(usize, Column)> {
    let named: Vec<(usize, Column)> = fields.iter().enumerate().filter_map(|(at, &(from, to))| Some((at, column(text, from, to)?))).collect();
    if named.is_empty() || !is_head(text, fields, line) {
        return Vec::new();
    }
    let others = || fields.iter().enumerate().filter(|(at, _)| !named.iter().any(|(k, _)| k == at)).map(|(_, &(from, to))| &text[from..to]);
    if !others().any(words::is_account) {
        return Vec::new();
    }
    let (places, users) = (others().any(words::is_place), others().any(words::is_user));
    let fits = |kind: Kind| match kind {
        // India's postal code.
        Kind::Pin => !places,
        // `suite,pass,fail`
        Kind::Pass => users,
        _ => true,
    };
    named.into_iter().filter(|(_, column)| fits(column.kind)).collect()
}

fn is_head(text: &str, fields: &[(usize, usize)], line: &str) -> bool {
    let Some(sep) = ['|', '\t', ';', ','].into_iter().find(|&sep| line.trim().contains(sep)) else { return false };
    // A `|` may stand at both ends of a line. Any other line that ends with a separator is one item of a list, or code.
    let edge = |at: usize| sep == '|' && (at == 0 || at + 1 == fields.len());
    let is_name = |field: &str| {
        field.len() <= NAME
            && field.starts_with(|c: char| c.is_alphanumeric() || matches!(c, '_' | '#'))
            && field.chars().all(|c| c.is_alphanumeric() || matches!(c, ' ' | '_' | '-' | '.' | '/' | '#' | '(' | ')' | '&' | '\u{300}'..='\u{36f}' | '\u{900}'..='\u{97f}'))
            && field.split_whitespace().count() <= 4
            && !field.split_whitespace().next().is_some_and(words::is_keyword)
            // "Password (staging)", but not `rotate(url)`.
            && field.matches('(').count() == field.matches(')').count()
            && !field.match_indices('(').any(|(i, _)| field[..i].ends_with(|c: char| !c.is_whitespace()))
    };
    if !fields.iter().enumerate().all(|(at, &(from, to))| is_name(&text[from..to]) || from == to && edge(at)) {
        return false;
    }
    // The line above: the same number of fields says that this one is a row too.
    let from = floor(text, fields[0].0.saturating_sub(ABOVE));
    let Some(start) = text[from..fields[0].0].rfind('\n').map(|i| from + i) else { return true };
    let above = &text[floor(text, start.saturating_sub(ABOVE))..start];
    let above = above[above.rfind('\n').map_or(0, |i| i + 1)..].trim_end();
    let seps = |line: &str| line.matches(sep).count();
    seps(above) != seps(line) || above.ends_with([':', '.', '!', '?'])
}

/// The column that `text[from..to]`, a field of a head, names, if that is one of passwords.
fn column(text: &str, from: usize, to: usize) -> Option<Column> {
    if to - from > NAME {
        return None;
    }
    let hit = STEMS.find_iter(&text[from..to]).last()?;
    let label = label(text, from + hit.start(), from + hit.end()).filter(|label| from <= label.start && label.end <= to)?;
    // "Root password", but not "Forgot password", nor `native.set_password`.
    let before = text[from..label.start].trim();
    if text[label.start..label.end].contains('.') {
        return None;
    }
    // "Password (staging)", "Password *", "password 2"
    let after = text[label.end..to].trim_matches([' ', '*', '#']);
    let more = after.is_empty() || after.starts_with('(') && after.ends_with(')') || after.len() == 1 && after.as_bytes()[0].is_ascii_digit();
    let named = more && !before.split_whitespace().any(words::is_question);
    named.then(|| Column { kind: label.kind, plural: is_plural(&text[label.start..label.end]) })
}

/// The password that a field of such a column is. A plain word is one of a table's own (`required`, `Bitwarden`).
fn field(text: &str, Column { kind, plural }: Column, from: usize, to: usize) -> Option<(usize, usize)> {
    let (from, to) = with_its_signs(text, from, to);
    let value = &text[from..to];
    let is_one = match kind {
        Kind::Pin => words::is_pin(value, ""),
        Kind::Passphrase if words::passphrase(value) => true,
        _ if value.bytes().all(|b| b.is_ascii_digit()) => !plural && (6..=16).contains(&value.len()),
        _ => (words::more_than_a_word(value) || value.matches('-').count() > 1) && words::is_password(value, Place::Quoted, ""),
    };
    is_one.then_some((from, to))
}

/// `text[from..to]`, a field without the quotes and stars around it, with those that are its own: they stand on one side only
/// (`Winter-2026*`), and half a password looks masked and is not.
fn with_its_signs(text: &str, from: usize, to: usize) -> (usize, usize) {
    let is_sign = |b: &&u8| matches!(b, b'"' | b'\'' | b'`' | b'*');
    let bytes = text.as_bytes();
    let before = bytes[..from].iter().rev().take_while(is_sign).count();
    let after = bytes[to..].iter().take_while(is_sign).count();
    let mut around = 0;
    while around < before.min(after) && bytes[from - before + around] == bytes[to + after - 1 - around] {
        around += 1;
    }
    (from - (before - around), to + (after - around))
}

/// Whether a label names several.
pub(super) fn is_plural(name: &str) -> bool {
    let name = name.to_lowercase();
    ["passwords", "passwds", "passcodes", "passphrases", "passwörter", "kennwörter", "contraseñas", "senhas", "wachtwoorden", "salasanat", "пароли", "hasła", "hesla"].iter().any(|word| name.ends_with(word)) || name == "pins"
}

/// How long the sign of a list's item is that `line` starts with: `- `, `* `, `2. `.
pub(super) fn bullet(line: &str) -> usize {
    let digits = line.bytes().take(3).take_while(u8::is_ascii_digit).count();
    let sign = if digits > 0 { digits + usize::from(line[digits..].starts_with(['.', ')'])) } else { ["-", "*", "+", "•"].iter().find(|sign| line.starts_with(**sign)).map_or(0, |sign| sign.len()) };
    if sign > digits && line[sign..].starts_with(' ') { sign + 1 } else { 0 }
}

/// The next password of a list, behind the one that starts at `start` and ends at `at`: `Passwords: …, … and …`, or each on
/// a line of its own under the label.
pub(super) fn next(text: &str, at: usize, start: usize, label: &Label) -> Option<(usize, usize)> {
    if !is_plural(&text[label.start..label.end]) {
        return None;
    }
    let quote = ['"', '\'', '`', '*'];
    let rest = text[at..].trim_start_matches(quote);
    let own = |value: (usize, usize)| (label.kind == Kind::Pin || words::more_than_a_word(&text[value.0..value.1])).then_some(value);
    if text[..start].trim_end_matches(quote).trim_end_matches([' ', '-', '*', '+', '.', ')']).trim_end_matches(|c: char| c.is_ascii_digit() || c == '•' || c == ' ').ends_with('\n') {
        let line = text.len() - rest.trim_start_matches([' ', '\r']).strip_prefix('\n')?.len();
        let line = skip_blanks(text, line);
        let line = line + bullet(&text[line..]);
        let (from, to) = whole(text, line, line_end(text, line), label)?;
        let inner = text[from..to].trim_matches(quote);
        let from = from + text[from..to].find(inner)?;
        return own((from, from + inner.len()));
    }
    let blanks = rest.trim_start_matches(' ');
    let and = |rest: &str| ["and ", "or ", "und ", "oder ", "et ", "y ", "e ", "en ", "& ", "/ "].iter().find_map(|word| rest.strip_prefix(*word)).map(str::len);
    let next = match rest.strip_prefix([',', ';']) {
        Some(more) => and(more.trim_start_matches(' ')).unwrap_or(more.len()),
        None => and(blanks).filter(|_| blanks.len() < rest.len())?,
    };
    let from = skip_blanks(text, text.len() - next);
    own(checked_quote(text, from, label).or_else(|| bare_value(text, from, Place::Said, label))?)
}

/// The value with spaces in it, up to its line's end or a comment, that a line of an `.env` file has without quotes
/// (`DB_PASSWORD=walnut hammer temple garden`); `first` is its first word, if that is a password by itself. `None` where a
/// shell runs a command in that line, or a sentence goes on.
pub(super) fn rest_of_line(text: &str, at: usize, before: &str, first: Option<(usize, usize)>) -> Option<(usize, usize)> {
    let own = before.rsplit('\n').next()?;
    let own = ["export ", "set ", "ENV "].iter().find_map(|word| own.strip_suffix(word)).unwrap_or(own).trim_start_matches([' ', '\t', '-', '+', '>']);
    let line = &text[at..line_end(text, at)];
    let line = match own.chars().next_back() {
        None => line,
        // The string it starts ends with its quote.
        Some(quote @ ('"' | '\'' | '`')) => &line[..line.find(quote).unwrap_or(line.len())],
        _ => return None,
    };
    let line = line[..line.find(" #").unwrap_or(line.len())].trim_end();
    let second = line.split_whitespace().nth(1).filter(|word| word.contains(char::is_alphanumeric))?;
    let code = line.contains(['=', '|', '&', ';', '<', '>', '$', '(', ')', '{', '}', '[', ']', '`', '"', '\\', '/']) || line.split_whitespace().skip(1).any(|word| word.starts_with('-'));
    if line.len() > LONGEST || code || words::is_command(second) {
        return None;
    }
    let whole = match first {
        // `DB_PASSWORD=hunter2 is what I use`
        Some((start, end)) => !(words::more_than_a_word(&text[start..end]) && words::is_sentence(&line[line.find(' ')? + 1..])),
        None => words::passphrase(line),
    };
    whole.then_some((at, at + line.len()))
}
