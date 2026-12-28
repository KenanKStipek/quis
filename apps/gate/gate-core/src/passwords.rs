//! Passwords, passphrases, passcodes and PINs beside a word that names them (`sensitive.secret.password`).
//!
//! A password has no shape of its own, so everything hangs on what stands around it. The word that names it is looked for
//! first ([`label`]: `password`, `DB_PASSWORD`, `smtpPassword`, `Kennwort`), then the place a value can stand in after it
//! ([`after_label`]: behind `:` or `=`, in quotes, after "is", on the next line, in an option of the shell), and then
//! whether what stands there can be a password ([`words`]). The last part decides whether people can work with it: most
//! texts that say `password` hold none, but a type (`password: string`), a reference (`password = req.body.password`), a
//! label of a form, a placeholder or a sentence. So a plain word counts only where nothing else would be written like that:
//! in quotes, or in an `.env` line. Anywhere else a password has a digit, a sign or a capital inside.
//!
//! Every look ahead or back is bounded, so the cost stays linear in the text.
//!
//! What other detectors may use of it:
//! - [`detect`] is for `sensitive` alone, which joins its finds with every other secret: read those, never this again.
//! - To read a text beside a word of your own: [`floor`], [`skip_blanks`], [`next`], [`before`], [`line_end`], [`quoted`]
//!   (any quotes, escaped ones too), and [`words::says`], [`words::adverb`], [`words::preposition`] for a sentence.
//! - All but these take a [`Label`]. A key is one of [`Kind::Key`] and stands in the same places ([`after_label`]): `keys`
//!   says what is one, and where it ends. Another word needs a reader of its own (`personal`).
//! - A secret that [`crate::is_simple_secret`] (a word, a short number) goes only where it was found: count on no repeats.

mod lists;
mod strings;
pub(crate) mod words;

use std::collections::HashMap;

use aho_corasick::{AhoCorasick, MatchKind};
use once_cell::sync::Lazy;

use strings::{written, Mark, Open, Quotes};
use words::Place;

pub(crate) use strings::{texts, Outer, Said, Written};

/// Of a password, and of what stands between its label and it.
const LONGEST: usize = 128;
/// Of a password that people make up, with a sign in it that could end it.
const ORDINARY: usize = 32;
/// How many signs that could end a password one has at most.
const SIGNS: usize = 16;
/// Of a name such as `spring.datasource.password`, on each side of the word.
pub(crate) const NAME: usize = 64;
/// How far a sentence goes from the label to the password.
const SENTENCE: usize = 96;
/// How many words of it are looked at as the password: "is now set to …" is the fourth.
const TRIES: usize = 5;
/// How much of a command is read for its options.
const COMMAND: usize = 512;

/// What a label, or a command that takes a password, holds. The longer of two that start alike goes first.
static STEMS: Lazy<AhoCorasick> = Lazy::new(|| {
    let stems = [
        "pass", "pasword", "pwd", "pw", "pin", "kennwort", "geheimzahl", "contrase", "senha", "wachtwoord", "parol", "hasło", "HASŁO", "haslo", "heslo", "lösenord", "LÖSENORD",
        "losenord", "adgangskode", "salasana", "jelsz", "парол", "Парол", "ПАРОЛ", "şifre", "Şifre", "κωδικ", "Κωδικ", "lozinka", "clave", "mdp", "identified by", "convertto-securestring ", "curl ", "sshpass ",
        "mysql ", "mysqldump ", "mariadb ", "docker login ", "podman login ", "redis-cli ",
        "密码", "密碼", "口令", "パスワード", "パスコード", "暗証番号", "비밀번호", "패스워드", "암호", "كلمة المرور", "كلمة السر", "كلمة مرور", "رمز المرور", "الرقم السري", "סיסמה", "סיסמא", "קוד סודי",
        "पासवर्ड", "कूटशब्द", "पिन", "mật khẩu", "Mật khẩu", "MẬT KHẨU", "Mật Khẩu", "kata sandi", "kode sandi",
    ];
    AhoCorasick::builder().ascii_case_insensitive(true).match_kind(MatchKind::LeftmostLongest).build(stems).expect("valid stems")
});

/// The passwords of `text`, in order, each with what is replaced: only the password, without the label, the quotes and what
/// follows. The one exception is an option of the shell with the password right behind its letter (`mysql -pWinter-2026!`),
/// which goes whole: a placeholder glued to a letter would never be put back.
///
/// `texts` are the text and what its strings say ([`strings::texts`]).
pub(crate) fn detect(texts: &[Said]) -> Vec<Found> {
    let at = |f: Found, said: &Said| Found { start: said.back(f.start), end: said.back(f.end), password: (said.back(f.password.0), said.back(f.password.1)) };
    texts.iter().flat_map(|said| found(&said.text, &said.lines, &said.elsewhere).into_iter().map(move |f| at(f, said))).collect()
}

/// Those whose words stand in none of `elsewhere`.
fn found(text: &str, lines: &[(usize, usize)], elsewhere: &[(usize, usize)]) -> Vec<Found> {
    let glued = |start: usize| text[..start].ends_with(|c: char| crate::scan::is_word_char(c) || c.is_alphanumeric());
    let whole = |(start, end)| Found { start: if glued(start) { floor(text, start.saturating_sub(2)) } else { start }, end, password: (start, end) };
    spans(text, lines, elsewhere).into_iter().map(whole).collect()
}

/// What is replaced for a password, and the password in it.
#[derive(Clone, Copy)]
pub(crate) struct Found {
    pub start: usize,
    pub end: usize,
    pub password: (usize, usize),
}

fn spans(text: &str, lines: &[(usize, usize)], mut elsewhere: &[(usize, usize)]) -> Vec<(usize, usize)> {
    let mut found: Vec<(usize, usize)> = Vec::new();
    let mut at = 0;
    let whole = text;
    let mut line = Quotes::new(lines);
    // How far each command was read for its options: its name further on there is a word of the first one's line.
    let mut read: HashMap<String, usize> = HashMap::new();
    // Up to where the lines were read for a table's head.
    let mut looked = 0;
    for hit in STEMS.find_iter(text) {
        // Inside of the name before, or of the password it names.
        if hit.start() < at {
            continue;
        }
        while let Some((_, rest)) = elsewhere.split_first().filter(|&(&(_, to), _)| to <= hit.start()) {
            elsewhere = rest;
        }
        if elsewhere.first().is_some_and(|&(from, _)| from <= hit.start()) {
            continue;
        }
        let stem = &text[hit.range()];
        // A value never reaches past the string its name stands in.
        let within = |line: &mut Quotes, start: usize, end: usize| {
            line.read(whole, start);
            &whole[..line.string_end(whole, end).unwrap_or(whole.len())]
        };
        if stem.eq_ignore_ascii_case("convertto-securestring ") {
            let text = within(&mut line, hit.start(), hit.end());
            let at = skip_blanks(text, hit.end());
            let at = at + if text[at..].starts_with("-String ") { "-String ".len() } else { 0 };
            found.extend(quoted_value(text, at, Place::Said));
            continue;
        }
        if stem.ends_with(' ') {
            let command = stem.trim_end().to_ascii_lowercase();
            if read.get(&command).is_none_or(|&end| end <= hit.start()) {
                let text = within(&mut line, hit.start(), hit.end());
                let (passwords, end) = in_command(text, &command, hit.end(), &line.open);
                found.extend(passwords);
                read.insert(command, end);
            }
            continue;
        }
        if stem.eq_ignore_ascii_case("identified by") {
            let text = within(&mut line, hit.start(), hit.end());
            let at = skip_blanks(text, hit.end());
            found.extend((next(text, at) != Some('`')).then(|| quoted_value(text, at, Place::Said)).flatten());
            continue;
        }
        let Some(mut label) = label(text, hit.start(), hit.end()) else { continue };
        let text = within(&mut line, label.start, label.end);
        label.quotes = line.open;
        at = label.end;
        if label.start >= looked && lists::ends_field(text, label.end) {
            looked = lists::read_table(text, label.start, &mut found);
        }
        if let Some((start, end)) = after_label(text, &label) {
            found.push((start, end));
            at = end;
            while let Some((start, end)) = lists::next(text, at, start, &label) {
                found.push((start, end));
                at = end;
            }
        }
    }
    found.sort_unstable();
    // Two ways to the same password (`curl -d password=…`).
    found.dedup();
    found
}

/// A word that names a password, with the name it is part of.
pub(crate) struct Label {
    pub start: usize,
    pub end: usize,
    kind: Kind,
    /// Written as variables of the environment are: `DB_PASSWORD`.
    upper: bool,
    /// The quotes it stands in: `"host=db1 password=…"`.
    quotes: Open,
}

impl Label {
    /// The one that `text[start..end]` is.
    pub fn new(text: &str, start: usize, end: usize, kind: Kind) -> Label {
        let name = &text[start..end];
        let upper = name.bytes().any(|b| b.is_ascii_uppercase()) && !name.bytes().any(|b| b.is_ascii_lowercase());
        Label { start, end, kind, upper, quotes: Open::default() }
    }
}

#[derive(Clone, Copy, PartialEq, Eq)]
pub(crate) enum Kind {
    Password,
    /// Passwords of more than one word.
    Passphrase,
    /// `pass` alone, which is also a verb and a noun of many things.
    Pass,
    Pin,
    /// A key or a token ([`crate::keys`]).
    Key,
}

impl Kind {
    /// Of its values.
    fn longest(self) -> usize {
        if self == Kind::Key { crate::keys::LONGEST } else { LONGEST }
    }
}

/// Whether a column called `field` holds passwords: `password`, "Wifi password", `db_pass`. (A PIN has a shape.)
pub(crate) fn names_password(field: &str) -> bool {
    let label = STEMS.find_iter(field).last().and_then(|hit| label(field, hit.start(), hit.end())).filter(|label| label.kind != Kind::Pin);
    // "Password (staging)"
    let ends = |rest: &str| rest.is_empty() || rest.starts_with('(') && rest.ends_with(')');
    label.is_some_and(|label| field[..label.start].split_whitespace().count() < 2 && ends(field[label.end..].trim()))
}

pub(crate) fn in_name(c: char) -> bool {
    c.is_alphanumeric() || matches!(c, '_' | '-' | '.' | '$')
}

/// The label around `text[start..end]`, if the name there ends in a word that names a password: `smtpPassword`, but not
/// `passwordLength`, `showPassword` or `compass`.
fn label(text: &str, start: usize, end: usize) -> Option<Label> {
    // A script without spaces between its words has the word beside others: `您的密码`.
    let in_name = |c| in_name(c) && !words::is_spaceless(c);
    let from = text[..start].char_indices().rev().take(NAME).take_while(|&(_, c)| in_name(c)).last().map_or(start, |(i, _)| i);
    let to = text[end..].char_indices().take(NAME).take_while(|&(_, c)| in_name(c)).last().map_or(end, |(i, c)| end + i + c.len_utf8());
    // The letter of an escape before it isn't its own: `\npassword`.
    let from = crate::escapes::behind_escape_in(text, from, start + 1).unwrap_or(from);
    // A full stop or a dash at its end is the sentence's.
    let to = from + text[from..to].trim_end_matches(['.', '-']).len();
    // Longer than names are: base64 that happens to hold the letters.
    if to < end || start - from >= NAME {
        return None;
    }
    let name = &text[from..to];
    // "type: password" names a type, unless the value of `password` comes after it.
    let own = separator(&text[to..], false).is_some_and(|(kind, _)| matches!(kind, Sep::Colon | Sep::Equals));
    let kind = words::names(name, before(text, from), own)?;
    // `PIN码`
    let to = to + if kind == Kind::Pin { words::code(&text[to..]) } else { 0 };
    Some(Label::new(text, from, to, kind))
}

pub(crate) fn skip_blanks(text: &str, at: usize) -> usize {
    text.len() - text[at..].trim_start_matches([' ', '\t', '\u{A0}']).len()
}

pub(crate) fn next(text: &str, at: usize) -> Option<char> {
    text[at..].chars().next()
}

pub(crate) fn line_end(text: &str, at: usize) -> usize {
    text.as_bytes()[at..].iter().take(4 * LONGEST).position(|&b| b == b'\n').map_or_else(|| floor(text, at + 4 * LONGEST), |i| at + i)
}

/// The end of the line, or `most` bytes on.
fn line_within(text: &str, at: usize, most: usize) -> usize {
    text.as_bytes()[at..].iter().take(most).position(|&b| b == b'\n').map_or_else(|| floor(text, at + most), |i| at + i)
}

/// The start of the line `at` is in, as far back as it matters.
fn line_start(text: &str, at: usize) -> usize {
    let from = floor(text, at.saturating_sub(LONGEST));
    text[from..at].rfind('\n').map_or(from, |i| from + i + 1)
}

/// What stands before `at`, as far back as it matters.
pub(crate) fn before(text: &str, at: usize) -> &str {
    &text[floor(text, at.saturating_sub(LONGEST))..at]
}

/// The last character boundary at or before `at`.
pub(crate) fn floor(text: &str, at: usize) -> usize {
    let mut at = at.min(text.len());
    while !text.is_char_boundary(at) {
        at -= 1;
    }
    at
}

/// The password after `label`, if one stands there.
pub(crate) fn after_label(text: &str, label: &Label) -> Option<(usize, usize)> {
    let before = before(text, label.start);
    let mut at = label.end;
    let direct = next(text, at);
    // `${DB_PASSWORD:-Winter-2026!}`, `${DB_PASSWORD:Winter-2026!}`
    if before.ends_with("${") {
        let rest = &text[at..];
        let skip = [":-", ":=", ":", "-", "="].iter().find(|sep| rest.starts_with(**sep))?.len();
        // `${PW:+…}`, `${PW:?…}`
        if rest[skip..].starts_with(['+', '?', '#', '%', '/']) || rest[skip..].starts_with("s!") {
            return None;
        }
        let end = rest[..floor(rest, LONGEST)].find(['}', '\n'])?;
        let value = rest[skip..end].trim_matches(['"', '\'']);
        let start = label.end + skip + rest[skip..end].find(value).unwrap_or(0);
        return checked(text, start, start + value.len(), Place::Env, label);
    }
    // `setPassword("…")`, `.password("…")`
    if direct == Some('(') {
        let value = quoted(text, skip_blanks(text, at + 1)).filter(|value| next(text, skip_blanks(text, value.after)) == Some(')'))?;
        return (label.kind != Kind::Pass).then(|| checked(text, value.start, value.end, Place::Quoted, label))?;
    }
    // What closes the name: quotes, brackets, Markdown's stars, C's `[]`.
    let closed = at + closers(&text[at..]);
    let quote_closed = text[at..closed].contains(['"', '\'', '`']);
    at = skip_blanks(text, closed);
    if at > label.end {
        // "PIN code:", "password 1:"
        at = skip_blanks(text, at + words::noun(&text[at..]));
    }
    let rest = &text[at..];
    if let Some(sep) = separator(rest, at > closed) {
        return after_separator(text, at, sep, label, before);
    }
    // Without a `:` or a `=` after it, "pass" is a verb or a word of a list.
    let user = words::after_user(before);
    if label.kind == Kind::Pass && !words::pair(before) && !user && !matches!(rest.chars().next(), Some('\r' | '\n' | '|' | '>' | '<')) {
        return None;
    }
    match rest.chars().next() {
        // `{"name": "DB_PASSWORD", "value": "…"}`; `("password", "…")`, `.fill('#password', '…')`; `getByLabel("Password").fill("…")`
        Some(',') if quote_closed => value_field(text, at + 1, label, before).or_else(|| second_argument(text, skip_blanks(text, at + 1), label, before)),
        Some(')') if quote_closed => {
            let call = [".fill(", ".type(", ".sendKeys(", ".send_keys(", ".setValue(", ".pressSequentially("].iter().find(|call| rest[1..].starts_with(**call))?;
            quoted_value(text, at + 1 + call.len(), Place::Quoted)
        }
        // `ENV["DB_PASSWORD"] || "…"`
        Some('|' | '?') if rest.starts_with("||") || rest.starts_with("??") => checked_quote(text, skip_blanks(text, at + 2), label),
        Some('|') if rest.starts_with("| ") => cell(text, at + 1, label),
        // `<password>…</password>`, `<string name="password">…</string>`
        Some('>') if !rest.starts_with(">=") => element(text, at + 1, label),
        Some('<') if rest.starts_with("</") => element(text, at, label),
        Some('\r' | '\n') => next_line(text, at, label),
        // `<property name="password" value="…"/>`
        _ if quote_closed && rest.starts_with("value=") => quoted_as(text, at + "value=".len(), label),
        // `variable "db_password" {` and its default
        Some('{') if quote_closed => {
            let line = line_end(text, at);
            let inner = text[line..].trim_start();
            let start = text.len() - inner.len();
            let value = inner.strip_prefix("default")?.trim_start_matches([' ', '\t']).strip_prefix('=')?;
            (start - line < LONGEST).then(|| quoted_as(text, skip_blanks(text, text.len() - value.len()), label))?
        }
        // In a form's `type="password" name="x1"` nothing else is.
        _ if quote_closed || at == label.end => {
            let at = possessive(text, at)?;
            checked_quote(text, at, label).or_else(|| bare_value(text, at, Place::Said, label))
        }
        _ if at > closed => in_words(text, at, label),
        _ => None,
    }
}

/// The second of two arguments, the first of which is the label: `append("password", "…")`, `fill('#password', '…')`.
/// Lists of names look alike, so nothing may stand around the two, and the value is more than a word.
fn second_argument(text: &str, at: usize, label: &Label, before: &str) -> Option<(usize, usize)> {
    let first = before.trim_end_matches(['#', '.']).trim_end_matches(|c: char| c.is_alphanumeric() || matches!(c, '[' | '=' | '-'));
    let first = first.trim_end_matches('[').strip_suffix(['"', '\'', '`'])?;
    if !first.trim_end().ends_with(['(', '{', '[']) {
        return None;
    }
    let value = quoted(text, at)?;
    let ends = next(text, skip_blanks(text, value.after)).is_some_and(|c| matches!(c, ')' | '}' | ']'));
    (ends && words::more_than_a_word(&text[value.start..value.end])).then(|| checked(text, value.start, value.end, Place::Quoted, label))?
}

/// The `value` beside a `name` or a `key` that is the label, in JSON: `"name": "DB_PASSWORD", "value": "…"`.
fn value_field(text: &str, at: usize, label: &Label, before: &str) -> Option<(usize, usize)> {
    let named = before.trim_end_matches(['"', '\'', '\\', ' ']).strip_suffix(':')?.trim_end_matches(['"', '\'', '\\', ' ']);
    let window = &text[at..floor(text, at + LONGEST)];
    let rest = window.trim_start().trim_start_matches(['"', '\'', '\\']);
    let rest = rest.strip_prefix("value").or_else(|| rest.strip_prefix("Value"))?.trim_start_matches(['"', '\'', '\\', ' ']).strip_prefix(':')?;
    let named = ["name", "Name", "key", "Key"].iter().any(|name| named.ends_with(name));
    named.then(|| checked_quote(text, skip_blanks(text, at + window.len() - rest.len()), label))?
}

/// How long what closes a name is.
fn closers(rest: &str) -> usize {
    let mut len = 0;
    let bytes = rest.as_bytes();
    while len < 8 {
        match bytes.get(len) {
            Some(b'"' | b'\'' | b'`' | b'\\' | b']' | b'*') => len += 1,
            Some(b'[') if bytes.get(len + 1) == Some(&b']') => len += 2,
            Some(b'?') if bytes.get(len + 1) == Some(&b':') => len += 1,
            Some(b'_') => len += 1,
            _ => break,
        }
        // `password\nuser`: the backslash is of the text's line break.
        if bytes[len - 1] == b'\\' && !matches!(bytes.get(len), Some(b'"' | b'\'' | b'\\')) {
            return len - 1;
        }
    }
    len
}

/// What stands between a name and its value.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Sep {
    Colon,
    Equals,
    /// Only a text in quotes is compared to (`==`, `!=`).
    Compared,
    /// `->`, `–`, ` - `
    Dash,
}

fn separator(rest: &str, spaced: bool) -> Option<(Sep, usize)> {
    let one = |s: &str, sep| rest.starts_with(s).then_some((sep, s.len()));
    if rest.starts_with("::") {
        return None;
    }
    one("===", Sep::Compared)
        .or_else(|| one("!==", Sep::Compared))
        .or_else(|| one("==", Sep::Compared))
        .or_else(|| one("!=", Sep::Compared))
        .or_else(|| one("=>", Sep::Equals))
        .or_else(|| one(":=", Sep::Equals))
        .or_else(|| one("=", Sep::Equals))
        .or_else(|| one(":", Sep::Colon))
        .or_else(|| one("：", Sep::Colon))
        .or_else(|| one("->", Sep::Dash))
        .or_else(|| one("→", Sep::Dash))
        .or_else(|| one("–", Sep::Dash))
        .or_else(|| one("—", Sep::Dash))
        .or_else(|| (spaced && rest.starts_with("- ")).then_some((Sep::Dash, 1)))
}

/// The value after `password:`, `password =` and the like, the separator at `sep`.
fn after_separator(text: &str, sep: usize, (kind, len): (Sep, usize), label: &Label, before: &str) -> Option<(usize, usize)> {
    let touching = sep == label.end;
    // `**Password:** Winter-2026!`
    let mut stars = sep + len;
    while label.start > 0 && matches!(text.as_bytes().get(stars), Some(b'*' | b'_')) && before.ends_with(['*', '_']) {
        stars += 1;
    }
    let at = skip_blanks(text, stars);
    if label.kind == Kind::Pass && (kind == Sep::Dash || kind == Sep::Compared) {
        return None;
    }
    if kind == Sep::Dash || kind == Sep::Compared {
        let bare = || match kind {
            // `pw->name` is C.
            Sep::Dash if touching && at == sep + len && text[sep..].starts_with("->") => None,
            Sep::Dash => bare_value(text, at, Place::Said, label),
            // `DB_PASSWORD==x7!Kq;b2`: the second is the password's.
            _ if touching && text[sep..].starts_with("==") => bare_value(text, sep + 1, Place::Equals, label).filter(|&(start, end)| words::generated(&text[start..end], Place::Env)),
            _ => None,
        };
        return quoted_value(text, at, Place::Quoted).or_else(bare);
    }
    if matches!(next(text, at), None | Some('\n' | '\r')) {
        if label.kind == Kind::Key {
            // `const API_KEY =`, `"api_key":` and the string on the next line, as formatters break it.
            let string = text.len() - text[at..].trim_start().len();
            let value = (string - at < LONGEST).then(|| checked_quote(text, string, label))?;
            if value.is_some() || kind == Sep::Equals {
                return value;
            }
        }
        return (kind == Sep::Colon).then(|| next_line(text, at, label))?;
    }
    // `user, password = "jane", "…"`
    if kind == Sep::Equals && before.ends_with(", ") && words::pair(&format!("{}:", before.trim_end_matches([',', ' ']).lines().next_back().unwrap_or(""))) {
        let first = quoted(text, at)?;
        let then = skip_blanks(text, first.after);
        return (next(text, then) == Some(',')).then(|| checked_quote(text, skip_blanks(text, then + 1), label))?;
    }
    // `kind === "password" ? "password" : "select"`
    if kind == Sep::Colon && words::one_of_two(before, touching) {
        // But code chooses no value that a generator made.
        let value = in_quotes(text, at).map(|value| (value.start, value.end)).or_else(|| bare_value(text, at, Place::Colon, label));
        return value.filter(|&(start, end)| words::generated(&text[start..end], Place::Colon));
    }
    // `user/pass: jane/Winter-2026!`
    if words::pair(before) {
        return second_of_pair(text, at, label);
    }
    if label.kind == Kind::Key && quoted_within(text, at, label.kind.longest()).is_some() || in_quotes(text, at).is_some() {
        return checked_quote(text, at, label);
    }
    let place = if kind == Sep::Equals && label.upper && touching && at == sep + len {
        Place::Env
    } else if kind == Sep::Equals && (before.ends_with(['?', '&']) || text[at..floor(text, at + LONGEST)].split_whitespace().next().is_some_and(words::query)) {
        Place::Query
    } else if before.ends_with("--") {
        Place::Option
    } else if kind == Sep::Equals {
        Place::Equals
    } else {
        Place::Colon
    };
    let value = bare_value(text, at, place, label);
    let line = if place == Place::Env && label.kind != Kind::Key { lists::rest_of_line(text, at, before, value) } else { None };
    line.or(value).or_else(|| in_code(text, at, label)).or_else(|| phrase(text, at, label))
}

/// A text in quotes further on in the line of a value that is code: after a type (`password: string = "…"`), in what
/// makes a string of it (`String::from("…")`), or as the default of a variable (`process.env.PW || "…"`,
/// `os.getenv("PW", "…")`).
fn in_code(text: &str, at: usize, label: &Label) -> Option<(usize, usize)> {
    let line = &text[at..line_within(text, at, LONGEST)];
    let quote = line.find(['"', '\''])?;
    let code = line[..quote].trim_end();
    let quoted_at = |i: usize| checked_quote(text, skip_blanks(text, at + i), label);
    // Up to the first quote: a type and a `=`, or a call that makes a string.
    if let Some(annotation) = code.strip_suffix('=') {
        let is_type = !annotation.contains(['(', ',', ';', '=', '{']) && annotation.len() < 40;
        return is_type.then(|| quoted_at(quote))?;
    }
    if words::operator(code) {
        return quoted_at(quote);
    }
    let call = code.strip_suffix('(')?;
    if words::makes_string(call) {
        return quoted_at(quote);
    }
    // The name of a variable, then its default.
    let name = quoted(text, at + quote)?;
    let mut then = skip_blanks(text, name.after);
    if words::reads_variable(call) && next(text, then) == Some(',') {
        return checked_quote(text, skip_blanks(text, then + 1), label);
    }
    // `ENV["PW"] || "…"`, `os.getenv("PW") or "…"`
    then += text[then..].len() - text[then..].trim_start_matches([']', ')', ' ']).len();
    let op = ["||", "??", "or "].iter().find(|op| text[then..].starts_with(**op))?;
    checked_quote(text, skip_blanks(text, then + op.len()), label)
}

/// The text in quotes at `at`, all of it: a quote inside is doubled in SQL (`'It''s-4-me'`) and written `'\\''` in a shell. A
/// letter or a digit right behind the closing quote says that it is one of the value's own, or that none was opened.
fn in_quotes(text: &str, at: usize) -> Option<Quoted> {
    let mut value = quoted(text, at)?;
    let Some(quote) = text[..value.after].chars().next_back().filter(|&c| matches!(c, '"' | '\'' | '`') && next(text, at) == Some(c)) else { return Some(value) };
    let window = &text[at..floor(text, value.start + LONGEST + 16)];
    // The quotes from the closing one on, and whether one is open again.
    let mut closed = value.after - at;
    loop {
        let rest = &window[closed..];
        let word = |rest: &str| rest.starts_with(char::is_alphanumeric);
        // Where the value goes on.
        let from = if quote == '\'' && rest.starts_with("\\''") {
            closed + 3
        } else if rest.starts_with(quote) && word(&rest[1..]) {
            closed + 1
        } else if word(rest) {
            closed
        } else {
            break;
        };
        closed = from + window[from..].find([quote, '\n']).filter(|&i| window[from + i..].starts_with(quote))? + 1;
        (value.end, value.after) = (at + closed - 1, at + closed);
    }
    // `"x7!"?Kq;b2`: one that begins with a quote.
    let word = &window[..window.find(char::is_whitespace).unwrap_or(window.len())];
    let rest = word.get(closed..).unwrap_or("");
    let code = rest.starts_with([',', ';', ')', '}', ']', ':', '.', '+', '\\']);
    (code || !rest.contains(char::is_alphanumeric) || !words::generated(word, Place::Equals)).then_some(value)
}

fn checked_quote(text: &str, at: usize, label: &Label) -> Option<(usize, usize)> {
    if label.kind == Kind::Key {
        // No key holds a quote.
        let value = quoted_within(text, at, label.kind.longest())?;
        return checked(text, value.start, value.end, Place::Quoted, label);
    }
    whole_quote(text, at, |start, end| checked(text, start, end, Place::Quoted, label))
}

/// The password in quotes at `at`. Where something is glued to the closing quote (`'Winter-2026!'ENV['PW']`) and all of it
/// is no password, what stands in the quotes can still be one: then all of it goes.
fn whole_quote(text: &str, at: usize, check: impl Fn(usize, usize) -> Option<(usize, usize)>) -> Option<(usize, usize)> {
    let first = quoted(text, at)?;
    let value = in_quotes(text, at);
    if let Some(value) = &value {
        let found = check(value.start, value.end);
        if found.is_some() || value.end == first.end {
            return found;
        }
    }
    check(first.start, first.end)?;
    let after = value.map_or(first.after, |value| value.after);
    let line = &text[after..line_within(text, after, LONGEST)];
    let end = after + line.find(char::is_whitespace).unwrap_or(line.len());
    // What follows is hidden already.
    Some(if words::holds_placeholder(&text[at..end]) { (first.start, first.end) } else { (at, end) })
}

/// The words of a passphrase without quotes, up to the end of the line or the sentence.
fn phrase(text: &str, at: usize, label: &Label) -> Option<(usize, usize)> {
    if label.kind != Kind::Passphrase {
        return None;
    }
    let line = text[at..line_end(text, at)].trim_end();
    let line = line.strip_suffix('.').unwrap_or(line);
    words::passphrase(line).then_some((at, at + line.len()))
}

/// `jane/Winter-2026!`, `jane / Winter-2026!`, `jane:Winter-2026!`: the second. Or the password alone.
fn second_of_pair(text: &str, at: usize, label: &Label) -> Option<(usize, usize)> {
    let alone = |&(start, end): &(usize, usize)| !text[start..end].contains(['/', ':']);
    second(text, at, label).or_else(|| checked_quote(text, at, label).or_else(|| bare_value(text, at, Place::Colon, label)).filter(alone))
}

fn second(text: &str, at: usize, label: &Label) -> Option<(usize, usize)> {
    let line = &text[at..line_within(text, at, LONGEST)];
    let first = line.find([' ', '/', ':'])?;
    let sep = line[first..].trim_start_matches(' ');
    let rest = sep.strip_prefix(['/', ':'])?;
    if first == 0 || rest.starts_with('/') {
        return None;
    }
    let value = skip_blanks(text, at + line.len() - rest.len());
    checked_quote(text, value, label).or_else(|| bare_value(text, value, Place::Said, label))
}

/// A cell of a table, after its `|`: `| password | Winter-2026! |`.
fn cell(text: &str, at: usize, label: &Label) -> Option<(usize, usize)> {
    let at = skip_blanks(text, at);
    let end = at + text[at..line_within(text, at, label.kind.longest())].find('|')?;
    if let Some(value) = quoted(text, at).filter(|value| value.after <= end && text[value.after..end].trim().is_empty()) {
        return checked(text, value.start, value.end, Place::Said, label);
    }
    whole(text, at, end, label)
}

/// What an element holds after the label's own tags: `<password>…</password>`, `Password</td><td>…</td>`.
fn element(text: &str, mut at: usize, label: &Label) -> Option<(usize, usize)> {
    let mut tag = "";
    for _ in 0..6 {
        at = text.len() - text[at..].trim_start().len();
        if at - label.end > 2 * LONGEST {
            return None;
        }
        if next(text, at) != Some('<') {
            break;
        }
        let len = text[at..floor(text, at + LONGEST)].find('>')? + 1;
        tag = &text[at..at + len];
        at += len;
    }
    // Another name, not a value.
    if ["<key", "<name", "<th", "<label", "<dt"].iter().any(|name| tag.starts_with(name)) {
        return None;
    }
    let end = at + text[at..floor(text, at + label.kind.longest())].find('<')?;
    (text[end..].starts_with("</") && words::more_than_a_word(text[at..end].trim())).then(|| whole(text, at, end, label))?
}

/// `text[start..end]` without the space around it, if that is one word and a password.
fn whole(text: &str, start: usize, end: usize, label: &Label) -> Option<(usize, usize)> {
    let value = text[start..end].trim();
    let from = start + text[start..end].find(value).unwrap_or(0);
    (!value.contains(char::is_whitespace)).then(|| checked(text, from, from + value.len(), Place::Said, label))?
}

/// The line after a label that ends its own, one blank line between them at most: `Password:` and then the password alone,
/// or the `value:` of a `name: DB_PASSWORD`.
fn next_line(text: &str, at: usize, label: &Label) -> Option<(usize, usize)> {
    let rest = &text[at..];
    let start = at + rest.len() - rest.trim_start().len();
    if start - at > LONGEST || text[at..start].matches('\n').count() > 2 {
        return None;
    }
    // ``` under "My API key:", `- ` and `1. ` under "API keys:"; `Passwords:` and a list.
    let start = if label.kind == Kind::Key {
        crate::keys::first_item(text, start, label)
    } else if lists::is_plural(&text[label.start..label.end]) {
        start + lists::bullet(&text[start..])
    } else {
        start
    };
    let end = line_end(text, start);
    let line = text[start..end].trim_end();
    // The value of a pair of lines, as in Kubernetes.
    if let Some(value) = line.strip_prefix("value").map(|rest| rest.trim_start_matches('"')) {
        let value = value.strip_prefix([':', '=']).map(str::trim_start)?;
        let at = start + line.len() - value.len();
        return checked_quote(text, at, label).or_else(|| bare_value(text, at, Place::Env, label));
    }
    // A heading or a label alone on its line, not the end of a sentence or of code.
    let own = text[line_start(text, label.start)..label.start].trim_start_matches([' ', '\t', '#', '*', '-', '>', '_']);
    let colon = text[label.end..at].contains([':', '：']);
    if !colon && (label.kind == Kind::Pass || own.ends_with(|c: char| !c.is_whitespace())) {
        return None;
    }
    if own.split_whitespace().count() > 8 || own.contains(['"', '=', '(', '{', '[', '<', ',', ';']) {
        return None;
    }
    let inner = line.trim_matches(['*', '`', '"', '\'']);
    let from = start + line.find(inner).unwrap_or(0);
    whole(text, from, from + inner.len(), label)
}

/// After "password": a text in quotes, a word that can only be a password, or a sentence that says it.
fn in_words(text: &str, at: usize, label: &Label) -> Option<(usize, usize)> {
    let before = before(text, label.start);
    let option = text[label.start..label.end].starts_with('-') && !before.ends_with(in_name);
    if let Some(value) = quoted(text, at) {
        // "Get passwd `struct`."
        let code = next(text, at) == Some('`') && !words::more_than_a_word(&text[value.start..value.end]);
        return (!code).then(|| checked_quote(text, at, label))?;
    }
    // "login jane password hunter2"
    let user = words::after_user(before);
    let place = if option || user { Place::Option } else { Place::Beside };
    if option || user || label.kind != Kind::Pass {
        if let Some(value) = bare_value(text, at, place, label) {
            return Some(value);
        }
    }
    if option { None } else { said(text, at, label) }
}

/// "The password's …": where the password starts.
fn possessive(text: &str, at: usize) -> Option<usize> {
    let from = floor(text, at.saturating_sub(1));
    ["'s ", "’s "].iter().find_map(|s| [from, at].iter().find(|&&i| text[i..].starts_with(s)).map(|i| skip_blanks(text, i + s.len())))
}

/// The password a sentence names: "the password for the wifi is …", "set the password to …". Words may stand between only
/// where they say what it is for.
fn said(text: &str, at: usize, label: &Label) -> Option<(usize, usize)> {
    let limit = line_within(text, at, SENTENCE);
    let mut pos = at;
    let mut about = false;
    let mut place = Place::Beside;
    let mut tries = 0;
    while pos < limit {
        pos = skip_blanks(text, pos);
        if pos >= limit {
            return None;
        }
        if place == Place::Said {
            tries += 1;
            if tries > TRIES {
                return None;
            }
            if words::pair(before(text, label.start)) {
                return second_of_pair(text, pos, label);
            }
            // "is <b>…</b>"
            pos += ["<b>", "<strong>", "<code>", "<em>", "<kbd>"].iter().find(|tag| text[pos..].starts_with(**tag)).map_or(0, |tag| tag.len());
            // "is: …", "is **…**"
            let from = pos + text[pos..].len() - text[pos..].trim_start_matches([':', ' ', '(', '*']).len();
            if let Some(value) = checked_quote(text, from, label).or_else(|| bare_value(text, from, Place::Said, label)).or_else(|| phrase(text, from, label)) {
                return Some(value);
            }
            // The tag was the last that is read.
            if pos >= limit {
                return None;
            }
        }
        let len = text[pos..limit].find([' ', '\t']).unwrap_or(limit - pos);
        let word = &text[pos..pos + len];
        // "SELECT password FROM users WHERE id = …"
        if word.contains(['<', '\\', '|', '{', '=']) && word != "=" || word.eq_ignore_ascii_case("where") {
            return None;
        }
        let clean = word.trim_matches([',', '(', ')', '*']);
        if words::says(clean) && !(about && clean == "to") {
            place = Place::Said;
            // "the password to the wifi is …", "the password on db3 is …"
            about |= words::preposition(clean);
            if word.ends_with(':') && text[pos + len..limit].trim().is_empty() {
                return next_line(text, pos + len, label);
            }
        } else if words::adverb(clean) && place == Place::Said {
        } else if words::preposition(clean) || word.starts_with('(') {
            about = true;
            place = Place::Beside;
        } else if !about {
            return None;
        } else {
            place = Place::Beside;
        }
        // "Password for db1: …"
        if about && word.ends_with([':', '：']) {
            place = Place::Said;
        } else if word.ends_with(['.', '!', '?', ';']) {
            return None;
        }
        pos += len;
    }
    None
}

/// A text in quotes.
pub(crate) struct Quoted {
    pub start: usize,
    pub end: usize,
    /// Behind the closing quote.
    pub after: usize,
}

/// The text in quotes at `at`, on one line: with a string's prefix (`b"…"`), escaped (`\"…\"`), or in a language's own.
pub(crate) fn quoted(text: &str, at: usize) -> Option<Quoted> {
    quoted_within(text, at, LONGEST)
}

/// [`quoted`], for a value of up to `longest`.
fn quoted_within(text: &str, at: usize, longest: usize) -> Option<Quoted> {
    let rest = &text[at..];
    let prefix = rest.bytes().take(2).take_while(|b| matches!(b, b'b' | b'r' | b'u' | b'L' | b'@' | b'&')).count();
    let start = if rest[prefix..].trim_start_matches('\\').starts_with(['"', '\'']) { prefix } else { 0 };
    let slashes = rest[start..].bytes().take(8).take_while(|&b| b == b'\\').count();
    let open = rest[start + slashes..].chars().next()?;
    let close: &[char] = match open {
        '"' | '\'' | '`' => &[open],
        '“' | '„' | '”' => &['”', '“', '"'],
        '‘' | '’' => &['’', '\''],
        '«' => &['»'],
        '»' => &['«'],
        _ => return None,
    };
    let inner = start + slashes + open.len_utf8();
    let window = &rest[..floor(rest, inner + longest + 16)];
    let mut end = None;
    let mut escaped = 0;
    for (i, c) in window[inner..].char_indices() {
        if c == '\n' {
            return None;
        }
        if close.contains(&c) && escaped == slashes {
            end = Some((inner + i - escaped, inner + i + c.len_utf8()));
            break;
        }
        // A backslash before another is one of the text's own.
        escaped = if c == '\\' { escaped + 1 } else { 0 };
        if slashes == 0 && escaped == 2 {
            escaped = 0;
        }
    }
    let (end, after) = end?;
    let value = window[inner..end].trim();
    let from = at + inner + window[inner..end].find(value)?;
    // `"…"` in Markdown's backticks: without either.
    let inside = (open == '`' && value.trim_start_matches('\\').starts_with(['"', '\''])).then(|| quoted(text, from)).flatten().filter(|q| q.after == from + value.len());
    Some(inside.map_or(Quoted { start: from, end: from + value.len(), after: at + after }, |q| Quoted { after: at + after, ..q }))
}

fn quoted_value(text: &str, at: usize, place: Place) -> Option<(usize, usize)> {
    whole_quote(text, at, |start, end| words::is_password(&text[start..end], place, "").then_some((start, end)))
}

/// [`quoted_value`], for what only the label's name tells.
fn quoted_as(text: &str, at: usize, label: &Label) -> Option<(usize, usize)> {
    if label.kind == Kind::Key { checked_quote(text, at, label) } else { quoted_value(text, at, Place::Quoted) }
}

/// Whether a sign ends a value without quotes.
#[derive(Clone, Copy, PartialEq, Eq)]
enum Ends {
    Yes,
    /// It can, but it can also be one of the password's: `Blue7;Horse9`.
    Perhaps,
    No,
}

/// Whether `c`, a sign with `rest` behind it, ends a value without quotes; `last` is whether only what closes follows up to
/// the next space. For a backslash, see [`ends_written`].
fn ends(c: char, rest: &str, last: bool, place: Place, quotes: &Open) -> Ends {
    let sure = |yes| if yes { Ends::Yes } else { Ends::Perhaps };
    let word = |rest: &str| rest.starts_with(char::is_alphanumeric);
    match c {
        '"' | '\'' | '`' | ';' if last => Ends::Yes,
        '"' | '\'' | '`' => sure(quotes.has(c, 0) && !word(rest)),
        ';' => sure(words::starts_pair(rest, true)),
        '&' => {
            let entity = ["quot;", "apos;", "lt;", "gt;", "nbsp;", "#34;", "#39;"].iter().find_map(|entity| rest.strip_prefix(entity));
            match entity {
                Some(rest) => sure(!word(rest)),
                None if words::starts_pair(rest.strip_prefix("amp;").unwrap_or(rest), false) => Ends::Yes,
                // `&v=2`
                None if place == Place::Query => sure(rest.trim_start_matches(|c: char| c.is_ascii_alphanumeric() || c == '_').starts_with('=')),
                None => Ends::No,
            }
        }
        '<' if words::tag(rest) => Ends::Yes,
        '<' if rest.starts_with(|c: char| c == '/' || c.is_ascii_alphabetic()) => Ends::Perhaps,
        ',' if words::starts_key(rest) || words::starts_quoted_key(rest) => Ends::Yes,
        ',' if rest.starts_with(['"', '\'', '}', ')']) => Ends::Perhaps,
        _ => Ends::No,
    }
}

/// [`ends`] for what is written with the backslashes at `at` of `window`: where the value would end, and where what they
/// belong to does.
fn ends_written(window: &str, at: usize, quotes: &Open) -> (Ends, usize, usize) {
    let sure = |yes| if yes { Ends::Yes } else { Ends::Perhaps };
    let (from, to, mark) = written(window, at);
    match mark {
        Mark::Quote(quote, depth) => (sure(quotes.has(quote, depth) && !window[to..].starts_with(char::is_alphanumeric)), from, to),
        // White space of the string it is written in.
        Mark::Blank { depth, .. } => (sure(quotes.any_from(depth) || words::starts_key(&window[to..])), from, to),
        Mark::Other => (Ends::Perhaps, at, to),
    }
}

/// The value without quotes at `at`: up to the next space, or to what can't be part of it. Where a sign may end it or be one
/// of its own, all of it goes: half a password looks masked and is not.
fn bare_value(text: &str, at: usize, place: Place, label: &Label) -> Option<(usize, usize)> {
    let at = if matches!(place, Place::Said | Place::Beside) { at + usize::from(next(text, at) == Some('(')) } else { at };
    // The opening quote of a page's source: `password=&quot;…&quot;`.
    let at = at + ["&quot;", "&#34;", "&#39;", "&apos;"].iter().find(|quote| text[at..].starts_with(**quote)).map_or(0, |quote| quote.len());
    if label.kind == Kind::Key {
        return crate::keys::value(text, at, floor(text, at + label.kind.longest() + 1));
    }
    let window = &text[at..floor(text, at + LONGEST + 1)];
    // Beside a word of a script like Chinese the text goes on without a space: `密码：Winter-2026!，请勿外传`.
    let ascii = words::is_other_script(&text[label.start..label.end]);
    let window = &window[..window.find(|c: char| c.is_whitespace() || c == '\u{0}' || ascii && !c.is_ascii()).unwrap_or(window.len())];
    let closing = window.trim_end_matches(['"', '\'', '`', ';', '\\', '.', ',', ':', ')', ']', '}', '>']).len();
    let (mut end, mut first) = (window.len(), None);
    let (mut looked_at, mut signs) = (0, 0);
    for (i, c) in window.char_indices() {
        // What stands behind a backslash was looked at with it.
        if i < looked_at || !matches!(c, '"' | '\'' | '`' | ';' | '\\' | '&' | '<' | ',') {
            continue;
        }
        signs += 1;
        // Code or data without a space, not a password.
        if signs > SIGNS {
            return None;
        }
        // A key may go on behind the space: `;User Id=jane`.
        let rest = if c == ';' { &text[at + i + 1..floor(text, at + i + 32)] } else { &window[i + 1..] };
        let (ends, at) = match c {
            '\\' if i >= closing => (Ends::Yes, i),
            '\\' => {
                let (ends, at, to) = ends_written(window, i, &label.quotes);
                looked_at = to;
                (ends, at)
            }
            _ => (ends(c, rest, i >= closing, place, &label.quotes), i),
        };
        match ends {
            Ends::Yes => {
                end = at;
                break;
            }
            Ends::Perhaps => first = first.or(Some(at)),
            Ends::No => {}
        }
    }
    let of = |end: usize| {
        let end = at + without_closers(&window[..end], place, text[..at].ends_with('*')).len();
        checked(text, at, end, place, label)
    };
    // Longer than any: a key or a token, which other detectors know.
    let whole = if end <= LONGEST { Some(end) } else { None };
    let Some(first) = first else { return of(whole?) };
    // `"Winter-2026!"Jane`: quotes that close in the middle of a word. All of it goes, or none.
    let in_quotes = || {
        let value = quoted(text, at).filter(|value| value.after <= at + end)?;
        checked(text, value.start, value.end, Place::Quoted, label)?;
        whole.map(|end| (at, at + without_closers(&window[..end], place, false).len()))
    };
    match whole {
        // Longer than people's passwords are, it is code unless a generator made it, or what stands before the sign is one.
        Some(end) => of(end).filter(|_| end <= ORDINARY || words::generated(&window[..end], place)).or_else(in_quotes).or_else(|| {
            let found = of(first)?;
            let (start, end) = (found.0, at + without_closers(&window[..end], place, false).len());
            // What follows is hidden already.
            Some(if words::holds_placeholder(&text[start..end]) { found } else { (start, end) })
        }),
        None => of(first),
    }
}

/// `value` without what closes the sentence, the brackets or the emphasis around it.
fn without_closers(mut value: &str, place: Place, emphasis: bool) -> &str {
    let env = place == Place::Env;
    let bold = value.trim_end_matches(['.', ',', ':']);
    if emphasis || (!env && bold.ends_with("**")) {
        value = bold.trim_end_matches('*');
    }
    loop {
        value = match value.chars().next_back() {
            Some('.' | ',' | ':') if !env => &value[..value.len() - 1],
            Some('?') if matches!(place, Place::Said | Place::Beside) => &value[..value.len() - 1],
            Some(')') if !value.contains('(') => &value[..value.len() - 1],
            Some(']') if !value.contains('[') => &value[..value.len() - 1],
            Some('}') if !value.contains('{') => &value[..value.len() - 1],
            Some('>') if !value.contains('<') => &value[..value.len() - 1],
            _ => return value,
        };
    }
}

/// `text[start..end]`, if it can be what `label` names, at such a place.
fn checked(text: &str, start: usize, end: usize, place: Place, label: &Label) -> Option<(usize, usize)> {
    let value = text.get(start..end)?;
    if label.kind == Kind::Key {
        return if place == Place::Quoted { crate::keys::whole_value(text, start, end) } else { crate::keys::value(text, start, end) };
    }
    let name = &text[label.start..label.end];
    // Or a link to the text about it: `'pwd': 'pwd#module-pwd'`.
    if value.split('#').next().is_some_and(|value| value.eq_ignore_ascii_case(name)) {
        return None;
    }
    let after = &text[end..floor(text, end + 24)];
    let ok = match label.kind {
        Kind::Pin => {
            let own = words::own_pin(before(text, label.start)) && !(place == Place::Equals && after.starts_with([';', ',']));
            own && words::is_pin(value, after) && !words::is_postal_code(value, name, before(text, label.start)) && (place != Place::Beside || name.ends_with("PIN"))
        }
        // "passcode 8274"
        _ if place == Place::Beside && name.to_ascii_lowercase().ends_with("passcode") && words::is_pin(value, after) && !after.starts_with(':') => true,
        Kind::Passphrase if matches!(place, Place::Quoted | Place::Said) && words::passphrase(value) => true,
        Kind::Password | Kind::Passphrase if place == Place::Quoted && words::phrase(value) => true,
        // "parola" is any word in Italian.
        _ if words::any_word(name) => words::more_than_a_word(value) && words::is_password(value, place, after),
        Kind::Pass => words::is_password(value, place, after) && (label.end - label.start > 4 || words::more_than_a_word(value)),
        _ => words::is_password(value, place, after),
    };
    ok.then_some((start, end))
}

/// How long the first word of `text` is, which ends at white space, that of a string written out in it too.
fn word_len(text: &str, quotes: &Open) -> usize {
    let word = &text[..text.find(char::is_whitespace).unwrap_or(text.len())];
    let mut at = 0;
    while let Some(k) = word[at..].find('\\') {
        let (from, to, mark) = written(word, at + k);
        if matches!(mark, Mark::Blank { depth, .. } if quotes.any_from(depth)) {
            return from;
        }
        at = to;
    }
    word.len()
}

/// The passwords among the options of the command that ends at `at` (`curl -u jane:…`, `sshpass -p …`, `mysql -p…`), and
/// how far it was read for them. `quotes` are open around it.
fn in_command(text: &str, command: &str, at: usize, quotes: &Open) -> (Vec<(usize, usize)>, usize) {
    let rest = &text[at..floor(text, at + COMMAND)];
    let user = command == "curl";
    // The options whose value stands right behind them.
    let short: &[&str] = match command {
        "curl" => &["--user=", "--proxy-user=", "-u"],
        "sshpass" | "mysql" | "mysqldump" | "mariadb" => &["-p"],
        _ => &[],
    };
    let mut found = Vec::new();
    let mut pos = 0;
    // The option whose value comes next.
    let mut takes = false;
    while pos < rest.len() {
        let word = rest[pos..].trim_start_matches([' ', '\t']);
        pos = rest.len() - word.len();
        // The line, unless a backslash carries it on, or the command ends here.
        if word.starts_with("\\\n") {
            pos += 2;
            continue;
        }
        if word.starts_with(|c: char| c.is_whitespace() || matches!(c, '|' | ';' | ')' | '&')) || word_len(word, quotes) == 0 {
            break;
        }
        // An option with its value in quotes right behind it.
        let mut option = "";
        let (start, end, after) = match quoted(text, at + pos) {
            Some(q) => (q.start - at, q.end - at, q.after - at),
            None => {
                let len = word_len(word, quotes);
                // `-p'Winter-2026!'`, `--user="jane:Winter-2026!"`: the option, and a text in quotes to the word's end.
                let glued = word[..len].find(['"', '\'']).filter(|&i| short.contains(&&word[..i]));
                match glued.and_then(|i| Some((&word[..i], in_quotes(text, at + pos + i)?))) {
                    Some((name, q)) => {
                        option = name;
                        (q.start - at, q.end - at, q.after - at)
                    }
                    // What closes behind it is not the shell's: "Run `mysql -pWinter-2026!`."
                    None => (pos, pos + word[..len].trim_end_matches(['`', '"', '\'', ';', ',', ')']).len().max(1), pos + len),
                }
            }
        };
        // Past what is read, or the next command.
        if start > rest.len() || end > rest.len() || command.starts_with(&rest[start..end]) {
            break;
        }
        let value = &rest[start..end];
        let glued = match option {
            "" => short.iter().find_map(|name| value.strip_prefix(name)).filter(|v| !v.is_empty() && (!user || v.contains(':'))),
            _ => Some(value),
        };
        let value = glued.or(takes.then_some(value));
        takes = match command {
            "curl" => matches!(&rest[start..end], "-u" | "--user" | "-U" | "--proxy-user"),
            "sshpass" | "docker login" | "podman login" => &rest[start..end] == "-p",
            "redis-cli" => &rest[start..end] == "-a",
            _ => false,
        };
        if let Some(value) = value {
            let value = if user { value.split_once(':').map(|(_, password)| password) } else { Some(value) };
            if let Some(value) = value.filter(|v| words::is_password(v, Place::Credential, "")) {
                found.push((at + end - value.len(), at + end));
            }
            // `sshpass` runs another command after it.
            if command == "sshpass" {
                break;
            }
        }
        pos = after.max(pos + 1);
    }
    (found, at + pos.min(rest.len()))
}
