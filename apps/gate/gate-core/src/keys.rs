//! Keys and tokens (`sensitive.secret.<provider>`): the ones of many providers by their shape, and any random value beside
//! a word that names a key.
//!
//! Three ways to one, all of them over the long words of the text alone ([`long_words`]), since a key is at least that
//! long and most of a text is not:
//! - **By its shape** ([`by_shape`]). One automaton looks for the start of every kind in [`table::KEYS`] at once, and only
//!   where one stands is the rest compared ([`shape`]).
//! - **Beside the ID it belongs to** ([`beside_ids`]): AWS's and Twilio's, as people copy the two.
//! - **Beside its name** ([`labelled`]): "my AWS secret access key is …", `--token …`, a cell of a table, a column of a CSV
//!   whose head says so. The places a value stands in are those of a password ([`crate::passwords::after_label`]), and the
//!   columns those of personal numbers ([`crate::personal::table::rows`]). What stands there must look like a key: random,
//!   or exactly as the provider that is named writes its own.
//!
//! Every look ahead or back is bounded, so the cost stays linear in the text.

mod shape;
mod table;
#[cfg(test)]
mod tests;
mod words;

use aho_corasick::Input;

use crate::passwords::{self, floor, in_name, skip_blanks, Kind, Label, Said};
use shape::{class, is, turns, Class, ALNUM, BASE64, CAPITALS, DIGIT, UNDERSCORE, WORDY};
use words::Named;

/// The longest key beside its name.
pub(crate) const LONGEST: usize = 512;
/// The shortest key there is, its first letters included.
const SHORTEST: usize = 15;
/// How far a key stands from the word that names it.
const REACH: usize = 128;
/// How far above its first key the head of a table stands.
const ABOVE: usize = 512;
/// How far behind a key stands the word that names it.
const BEHIND: usize = 64;
/// How far a secret stands from the ID it belongs to.
const BESIDE: usize = 160;

/// A key of the text.
pub(crate) struct Found {
    pub start: usize,
    pub end: usize,
    pub signal: &'static str,
    /// As the detectors of [`crate::sensitive`] have one: a key's own shape says more than the word beside it.
    pub priority: u8,
    /// Whether it stands where any random key is one ([`ANY`]), whatever its provider: then that is a name of it too.
    pub any: bool,
    /// Whether it is this kind for sure: by its own shape, or because its own name says so (`MISTRAL_API_KEY=`, "my Azure API
    /// key is"). Where somebody is only named near it, or an ID stands near, it may be anybody's.
    pub sure: bool,
    /// What the same key is already found as, if this is one name more: it says something where the policy treats the two
    /// differently, and nothing otherwise.
    pub beside: Option<&'static str>,
}

/// Its shape names it.
const BY_SHAPE: u8 = 1;
/// The word beside it names it: on one span, what an older detector says stays.
const BY_NAME: u8 = 5;
/// The signal of a key beside its name whose provider isn't known.
pub(crate) const ANY: &str = "sensitive.secret.api_key";
/// What opens with "Bearer" is a login token, whatever else it is.
const BEARER: &str = "sensitive.secret.bearer_token";
const AZURE: &str = "sensitive.secret.azure_key";

/// The keys of `text`; `texts` are the text and what its strings say ([`crate::passwords::texts`]). Two may be one, found in
/// two ways, or overlap. With `asides` also what else says whose a key is that is only found as a random one ([`Found::beside`]), and whether
/// that is sure ([`Found::sure`]).
pub(crate) fn detect(text: &str, texts: &[Said], asides: bool) -> Vec<Found> {
    let words = long_words(text.as_bytes());
    if words.is_empty() {
        return Vec::new();
    }
    let (mut found, accounts) = by_shape(text, &words);
    beside_ids(text, &accounts, &mut found);
    if words.iter().any(|word| word.mixed) {
        // No key goes over the end of a line.
        for said in texts.iter().filter(|said| !said.again) {
            let mut named = Vec::new();
            if std::ptr::eq(said.text.as_ref(), text) {
                labelled(said, &words, asides, &mut named);
            } else {
                labelled(said, &long_words(said.text.as_bytes()), asides, &mut named);
            }
            found.extend(named.into_iter().map(|key| Found { start: said.back(key.start), end: said.back(key.end), ..key }));
        }
    }
    found
}

/// The kinds of keys, each with its signal, what tells it, and its provider's names: for the test that holds a text for
/// each.
#[doc(hidden)]
pub fn kinds() -> impl Iterator<Item = (&'static str, &'static [&'static str], &'static [&'static str])> {
    table::KEYS.iter().map(|key| (key.signal, key.starts, key.names))
}

/// A long word: a run of characters that keys are made of, and what stands around them in a URL or an assignment.
struct Word {
    start: usize,
    end: usize,
    /// Whether it has letters and digits, or small and capital letters as no name has them.
    mixed: bool,
}

fn long_words(bytes: &[u8]) -> Vec<Word> {
    let mut words = Vec::new();
    // One of `SHORTEST` characters or more has one at every `SHORTEST`th place.
    let mut at = SHORTEST - 1;
    let mut done = 0;
    while let Some(&b) = bytes.get(at) {
        if !is(b, WORDY) {
            at += SHORTEST;
            continue;
        }
        let (mut start, mut end, mut kinds) = (at, at, 0);
        while start > done && is(bytes[start - 1], WORDY) {
            start -= 1;
            kinds |= class(bytes[start]);
        }
        while let Some(&b) = bytes.get(end).filter(|&&b| is(b, WORDY)) {
            end += 1;
            kinds |= class(b);
        }
        if end - start >= SHORTEST {
            let has = |class| kinds & class != 0;
            let mixed = has(ALNUM & !DIGIT) && (has(DIGIT) || (has(CAPITALS) && 6 * turns(&bytes[start..end]) > end - start));
            words.push(Word { start, end, mixed });
        }
        done = end;
        at = end + SHORTEST;
    }
    words
}

/// The keys whose shape tells them, and where the IDs of Twilio's accounts end.
fn by_shape(text: &str, words: &[Word]) -> (Vec<Found>, Vec<usize>) {
    let (mut found, mut accounts) = (Vec::new(), Vec::new());
    // Where the last key ends: some go on over what ends a word.
    let mut done = 0;
    for word in words {
        let mut at = word.start.max(done);
        while at < word.end {
            let Some(hit) = table::STARTS.find(Input::new(text).range(at..word.end)) else { break };
            // Another may start inside of what turns out to be none: `xoxb-` in `xoxe.xoxb-`.
            at = hit.start() + 1;
            if table::is_account(hit.pattern()) {
                accounts.extend(table::account(text, hit.start()));
                continue;
            }
            let key = table::starting(hit.pattern()).iter().find_map(|&(key, len)| Some((key, key.at(text, hit.start(), hit.start() + len)?)));
            if let Some((key, (start, end))) = key {
                found.push(Found { start, end, signal: key.signal, priority: BY_SHAPE, any: false, sure: true, beside: None });
                at = at.max(end);
                done = done.max(end);
            }
        }
    }
    (found, accounts)
}

/// The secrets that stand near an ID they belong to, without a word that says what they are: two lines, `ID / secret`, a
/// CSV without its head, `Client("AC…", "…")`. AWS's secrets stand on either side of the ID, Twilio's after it.
fn beside_ids(text: &str, accounts: &[usize], found: &mut Vec<Found>) {
    let ids: Vec<(usize, usize)> = found.iter().filter(|f| f.signal == table::AWS_ID).map(|f| (f.start, f.end)).collect();
    for (start, end) in ids {
        for (from, to) in [(start.saturating_sub(BESIDE), start), (end, text.len().min(end + BESIDE))] {
            let secrets = runs(text, from, to, BASE64).filter(|&(a, b)| table::is_aws_secret(&text[a..b]));
            found.extend(secrets.map(|(start, end)| Found { start, end, signal: table::AWS_SECRET, priority: BY_NAME, any: false, sure: false, beside: None }));
        }
    }
    for &id in accounts {
        let secrets = runs(text, id, text.len().min(id + BESIDE), ALNUM).filter(|&(a, b)| table::is_twilio_token(&text[a..b]));
        found.extend(secrets.map(|(start, end)| Found { start, end, signal: table::TWILIO, priority: BY_NAME, any: false, sure: false, beside: None }));
    }
}

/// The runs of characters of a kind in `text[from..to]`, one that goes on over either end aside, and one that is part of
/// a name.
fn runs(text: &str, from: usize, to: usize, class: Class) -> impl Iterator<Item = (usize, usize)> + '_ {
    let bytes = text.as_bytes();
    let mut at = from;
    std::iter::from_fn(move || loop {
        let start = at + bytes[at..to].iter().position(|&b| is(b, class))?;
        at = start + bytes[start..to].iter().take_while(|&&b| is(b, class)).count();
        let joins = |i: usize| is(bytes[i], class | UNDERSCORE);
        if !(start > 0 && joins(start - 1)) && !bytes.get(at).is_some_and(|_| joins(at)) {
            return Some((start, at));
        }
    })
}

/// What of `ranges` lies in none of `elsewhere`, both in order.
fn outside(ranges: &[(usize, usize)], mut elsewhere: &[(usize, usize)]) -> Vec<(usize, usize)> {
    let mut parts = Vec::with_capacity(ranges.len());
    for &(mut from, to) in ranges {
        while let Some((&(start, end), rest)) = elsewhere.split_first().filter(|&(&(start, _), _)| start < to) {
            if from < start {
                parts.push((from, start));
            }
            from = from.max(end);
            if end > to {
                break;
            }
            elsewhere = rest;
        }
        if from < to {
            parts.push((from, to));
        }
    }
    parts
}

/// The keys beside a word that names one, or in a column whose head does.
fn labelled(said: &Said, words: &[Word], asides: bool, found: &mut Vec<Found>) {
    let text = said.text.as_ref();
    let values: Vec<&Word> = words.iter().filter(|word| word.mixed).collect();
    let mut near: Vec<(usize, usize)> = Vec::new();
    for value in &values {
        let (from, to) = (value.start.saturating_sub(ABOVE), text.len().min(value.end + BEHIND));
        match near.last_mut() {
            Some(last) if from <= last.1 => last.1 = to,
            _ => near.push((from, to)),
        }
    }
    // Up to where a name, or its value, was read; up to where the lines have been read for a table's head; and the first
    // of `values` that isn't before the name.
    let (mut at, mut looked, mut next) = (0, 0, 0);
    let near = outside(&near, &said.elsewhere);
    for hit in near.iter().flat_map(|&(from, to)| words::NOUNS.find_iter(Input::new(text).range(from..to))) {
        if hit.start() < at {
            continue;
        }
        while values.get(next).is_some_and(|value| value.end < hit.end() + SHORTEST) {
            next += 1;
        }
        let close = values.get(next).is_some_and(|value| value.start <= hit.end() + REACH);
        let behind = next.checked_sub(1).is_some_and(|last| values[last].end + BEHIND >= hit.start());
        if words::is_scheme(hit.pattern()) {
            if let Some(key) = close.then(|| after_scheme(text, hit.start(), hit.end())).flatten() {
                if asides {
                    let bearer = text[hit.start()..hit.end()].eq_ignore_ascii_case("bearer ").then_some(BEARER);
                    let more = |signal, sure| Found { signal, any: false, sure, beside: Some(ANY), ..key };
                    found.extend(bearer.map(|signal| more(signal, true)));
                    found.extend(of_the_host(text, key.start, key.end).map(|signal| more(signal, false)));
                }
                found.push(key);
            }
            continue;
        }
        let Some((label, named)) = label(text, hit.start(), hit.end()) else { continue };
        at = label.end;
        if label.start >= looked && ends_field(text, label.end) {
            looked = read_table(text, label.start, asides, found);
        }
        if behind {
            if let Some(key) = before_label(text, &label, named) {
                let own = asides.then(|| Own::of(&text[key.end..label.start], &text[label.start..label.end], ""));
                add(text, key, own.as_ref(), found);
            }
        }
        if !close {
            continue;
        }
        let first = passwords::after_label(text, &label).or_else(|| in_brackets(text, label.end)).or_else(|| option_after(text, label.end)).or_else(|| further_on(text, &label));
        // `#define kSecretKey kSecretKey`; "Invalid API key (request_id: …)"
        let another = |start: usize| text[label.end..start].split(|c: char| !c.is_alphanumeric()).rfind(|word| !word.is_empty()).is_some_and(words::is_of_another);
        let Some((start, end)) = first.filter(|&(start, end)| !text[label.start..label.end].ends_with(&text[start..end]) && !another(start)) else { continue };
        let mut value = Some((start, end));
        while let Some((start, end)) = value {
            let named = if named == Named::Any && alone(text, &label, start) { Named::Alone } else { named };
            let before = floor(text, label.start.saturating_sub(words::WINDOW));
            let line = text[before..label.start].rfind('\n').map_or(before, |i| before + i + 1);
            let Some((signal, any)) = signal(&text[line..start], &text[start..end], named) else { break };
            let own = asides.then(|| Own::of(&text[before..label.start], &text[label.start..label.end], &text[label.end..first_end(text, label.end, start)]));
            add(text, Found { start, end, signal, priority: BY_NAME, any, sure: true, beside: None }, own.as_ref(), found);
            if asides && signal == ANY {
                let near = of_azure(&text[line..start]).or_else(|| provider(parent(text, line), &text[start..end]));
                found.extend(near.map(|signal| Found { start, end, signal, priority: BY_NAME, any: false, sure: false, beside: Some(ANY) }));
            }
            at = end;
            // "API keys: …, …"
            let more = text[..label.end].ends_with(['s', 'S']);
            value = more.then(|| next_of_list(text, end)).flatten().filter(|next| next.0 < label.end + LONGEST);
        }
    }
}

/// Whether "key" is a word of a sentence or the first of its line or its string ("the key is …", "Key: …"), and neither it nor
/// the value at `start` stands in quotes of its own: in code, a key is a name more often than a secret.
fn alone(text: &str, label: &Label, start: usize) -> bool {
    let name = &text[label.start..label.end];
    let quote = |c: char| matches!(c, '"' | '\'' | '`');
    let quoted = text[..label.start].ends_with(quote) && text[label.end..].starts_with(quote) || text[..start].ends_with(quote);
    name.len() <= 4 && !quoted && !text[..label.start].ends_with(|c: char| in_name(c) || matches!(c, '[' | '{' | '<' | '#' | '@' | '/'))
}

/// The first of the values in brackets after a name: `"api_keys": ["…", "…"]`.
fn in_brackets(text: &str, at: usize) -> Option<(usize, usize)> {
    let rest = &text[at..floor(text, at + 64)];
    let value = rest.trim_start_matches(['"', '\'', '`', ' ']).strip_prefix([':', '='])?.trim_start().strip_prefix(['[', '(', '{'])?.trim_start().strip_prefix(['"', '\''])?;
    word_at(text, at + rest.len() - value.len())
}

/// The key that a sentence starts with and names after it: "… is my API key", "Use … as the access token".
fn before_label(text: &str, label: &Label, named: Named) -> Option<Found> {
    let before = passwords::before(text, label.start);
    let before = before.trim_end().trim_end_matches("the").trim_end_matches(" an").trim_end_matches(" a").trim_end();
    let before = [" is", " as", " ist", " als"].iter().find_map(|word| before.strip_suffix(word))?.trim_end_matches(['"', '\'', '`', '*', ' ']);
    let end = label.start - passwords::before(text, label.start).len() + before.len();
    let start = end - before.bytes().rev().take_while(|&b| is(b, WORDY)).count();
    let whole = value(text, start, end) == Some((start, end));
    let (signal, any) = whole.then(|| signal(&text[end..label.end], &text[start..end], named))??;
    Some(Found { start, end, signal, priority: BY_NAME, any, sure: true, beside: None })
}

/// The value of an option behind the name in a command: `gh secret set API_KEY --body "…"`, `--name api-key --value …`.
fn option_after(text: &str, at: usize) -> Option<(usize, usize)> {
    let rest = &text[at..floor(text, at + 32)];
    let option = rest.trim_start_matches(['"', '\'']).trim_start_matches(' ');
    let value = ["--body", "--value", "--secret-string", "--data", "-b", "-v"].iter().find_map(|name| option.strip_prefix(name))?;
    let value = value.strip_prefix(['=', ' '])?.trim_start_matches([' ', '"', '\'']);
    word_at(text, at + rest.len() - value.len())
}

/// Where the first key under a name stands: past the line that opens a fence of Markdown, and the sign of a list's item, if
/// the name is for several.
pub(crate) fn first_item(text: &str, at: usize, label: &Label) -> usize {
    let fence = text[at..floor(text, at + 32)].strip_prefix("```").and_then(|rest| {
        let line = rest.find('\n').filter(|&line| rest[..line].trim_end().bytes().all(|b| b.is_ascii_alphanumeric()))?;
        Some(at + 3 + line + 1)
    });
    let at = skip_blanks(text, fence.unwrap_or(at));
    if text[..label.end].ends_with(['s', 'S']) { skip_name(text, skip_bullet(text, at)) } else { at }
}

/// Past the sign of a list's item: `- `, `* `, `2. `, `3) `.
fn skip_bullet(text: &str, at: usize) -> usize {
    let line = &text[at..];
    let digits = line.bytes().take(3).take_while(u8::is_ascii_digit).count();
    let sign = if digits > 0 { digits + usize::from(line[digits..].starts_with(['.', ')'])) } else { ["-", "*", "+", "•"].iter().find(|sign| line.starts_with(**sign)).map_or(0, |sign| sign.len()) };
    if sign > digits && line[sign..].starts_with(' ') { skip_blanks(text, at + sign) } else { at }
}

/// Past the name of an item: `prod: …`.
fn skip_name(text: &str, at: usize) -> usize {
    let line = &text[at..floor(text, at + 32)];
    let name = line.find(|c: char| !(c.is_alphanumeric() || matches!(c, ' ' | '_' | '-'))).unwrap_or(0);
    if name > 0 && line[name..].starts_with(": ") { skip_blanks(text, at + name + 1) } else { at }
}

/// The value a sentence ends in or stops at for, some words after the name: "the key doesn't work: …", "I got a new key
/// today, …". It must look like nothing but a key.
fn further_on(text: &str, label: &Label) -> Option<(usize, usize)> {
    // A name in code is in no sentence.
    let name = &text[label.start..label.end];
    if name.contains('_') || name.as_bytes().windows(2).any(|pair| pair[0].is_ascii_lowercase() && pair[1].is_ascii_uppercase()) {
        return None;
    }
    let at = label.end;
    let rest = &text[at..floor(text, at + 80)];
    // Words alone up to it: no code, and no other sentence.
    let words = rest.find(|c: char| !(c.is_alphanumeric() || matches!(c, ' ' | '\'' | '’' | ',' | ':' | '-' | '–'))).unwrap_or(rest.len());
    let stops = rest[..words].match_indices([':', ',', '-', '–']).map(|(i, stop)| i + stop.len()).filter(|&i| rest[i..].starts_with(' '));
    stops.filter_map(|i| word_at(text, at + i + 1)).find(|&(from, to)| words::scrambled(&text[from..to]))
}

/// The next of a list, after a comma or an "and", or on the next line.
fn next_of_list(text: &str, at: usize) -> Option<(usize, usize)> {
    let rest = &text[at..floor(text, at + 24)];
    let after = rest.trim_start_matches(['"', '\'', '`', '*']);
    let blanks = after.trim_start_matches([' ', '.']);
    let sep = after.strip_prefix(',').or_else(|| ["and ", "or ", "/ ", "und ", "et ", "y "].iter().find_map(|word| blanks.strip_prefix(word)));
    let Some(sep) = sep else {
        // The next line, or the one behind an empty one.
        let line = after.trim_start_matches([' ', '\r']).strip_prefix('\n')?;
        let item = skip_name(text, skip_bullet(text, at + rest.len() - line.trim_start().len()));
        return word_at(text, item + text[item..].len() - text[item..].trim_start_matches(['"', '\'', '`', '*']).len());
    };
    let sep = sep.trim_start();
    let value = sep.strip_prefix("and ").unwrap_or(sep).trim_start_matches([' ', '-', '*', '"', '\'', '`']);
    word_at(text, at + rest.len() - value.len())
}

/// The value at `at`, up to a space, a quote or what else ends one.
fn word_at(text: &str, at: usize) -> Option<(usize, usize)> {
    let window = &text[at..floor(text, at + LONGEST + 1)];
    value(text, at, at + window.find(|c: char| c.is_whitespace() || matches!(c, '"' | '\'' | '`' | ',' | ';' | ')' | ']' | '}' | '\\')).unwrap_or(window.len()))
}

/// Reads the table whose head the name at `at` stands in, if it does; back comes up to where nobody needs to look again.
fn read_table(text: &str, at: usize, asides: bool, found: &mut Vec<Found>) -> usize {
    let (end, _) = crate::personal::table::rows(text, at, |fields, line| columns(text, fields, line), |(from, to, named), start, end| {
        // A column `token` holds ids as often as keys; one called `apikey` or `secret` doesn't.
        let id = words::is_uuid(&text[start..end]) && text[from..to].eq_ignore_ascii_case("token");
        if value(text, start, end) == Some((start, end)) && !id && !alone_on_its_line(text, start, end) {
            if let Some((signal, any)) = signal(&text[from..to], &text[start..end], named) {
                let own = asides.then(|| Own::of("", &text[from..to], ""));
                add(text, Found { start, end, signal, priority: BY_NAME, any, sure: true, beside: None }, own.as_ref(), found);
            }
        }
    });
    end
}

/// Whether nothing but a comma stands beside the value on its line: an argument of a call or an item of a list, no row.
fn alone_on_its_line(text: &str, start: usize, end: usize) -> bool {
    let quote = ['"', '\'', '`'];
    let begins = text[..start].trim_end_matches(quote).trim_end_matches([' ', '\t']).ends_with('\n');
    begins && text[end..].trim_start_matches(quote).strip_prefix(',').is_some_and(|rest| rest.trim_start_matches([' ', '\r']).starts_with('\n'))
}

/// Whether a field of a table's head can end at `at`: a separator or the line's end comes next.
fn ends_field(text: &str, at: usize) -> bool {
    text[at..].trim_start_matches([' ', '"', '\'', '`', '*', '\r', ')']).starts_with([',', ';', '\t', '|', '\n'])
}

/// Which of the fields of a table's head name keys, and what each says. A line that holds a key is no head.
fn columns(text: &str, fields: &[(usize, usize)], line: &str) -> Vec<(usize, (usize, usize, Named))> {
    let is_key = |&(from, to): &(usize, usize)| value(text, from, to) == Some((from, to)) && words::random(&text[from..to]);
    let columns: Vec<_> = fields.iter().enumerate().filter_map(|(at, &(from, to))| Some((at, column(text, from, to)?))).collect();
    let none = columns.is_empty() || fields.iter().any(is_key) || !line.contains('|') && is_list(text, fields, line);
    if none { Vec::new() } else { columns }
}

/// Whether a line with separators is no head of a table but code, a sentence, or a list: with one item to a line
/// (`"token",`), or broken at a comma.
fn is_list(text: &str, fields: &[(usize, usize)], line: &str) -> bool {
    let names = |&(from, to): &(usize, usize)| {
        let field = &text[from..to];
        let code = field.contains(['{', '}', ';', '=']) || field.contains("->") || field.contains("::") || field.starts_with("//");
        // `f(a, token)`: a bracket closes in the field it opens in.
        !code && field.matches(['(', '[']).count() == field.matches([')', ']']).count()
    };
    fields[1..].iter().all(|(from, to)| from == to) || line.trim_end_matches('\r').ends_with(", ") || !fields.iter().all(names)
}

/// The column that `text[from..to]`, a field of a head, names, if that is one of keys: the field and what it says.
fn column(text: &str, from: usize, to: usize) -> Option<(usize, usize, Named)> {
    if to - from > passwords::NAME {
        return None;
    }
    let field = &text[from..to];
    // Of a list of a program's symbols.
    if field.starts_with('_') {
        return None;
    }
    let hit = words::NOUNS.find_iter(field).filter(|hit| !words::is_scheme(hit.pattern())).last()?;
    let (label, named) = label(field, hit.start(), hit.end())?;
    let rest = field[label.end..].trim_matches([' ', '(', ')', '*', '#']);
    (rest.is_empty() || rest.len() == 1).then_some((from, to, named))
}

/// The value right after the word that opens it in a header: `Bearer …`, `SSWS …`.
fn after_scheme(text: &str, start: usize, end: usize) -> Option<Found> {
    if text[..start].ends_with(in_name) {
        return None;
    }
    let (from, to) = word_at(text, skip_blanks(text, end))?;
    words::random(&text[from..to]).then_some(Found { start: from, end: to, signal: ANY, priority: BY_NAME, any: true, sure: true, beside: None })
}

/// The name that the noun at `start` ("key", "token") is the last word of, if a key can be called that.
fn label(text: &str, start: usize, end: usize) -> Option<(Label, Named)> {
    let from = text[..start].char_indices().rev().take(passwords::NAME).take_while(|&(_, c)| in_name(c)).last().map_or(start, |(i, _)| i);
    let to = text[end..].char_indices().take(passwords::NAME).take_while(|&(_, c)| in_name(c)).last().map_or(end, |(i, c)| end + i + c.len_utf8());
    let to = from + text[from..to].trim_end_matches(['.', '-']).len();
    if to < end || start - from >= passwords::NAME {
        return None;
    }
    // `arn:aws:secretsmanager:…:secret:name`
    if text[..from].ends_with(':') && passwords::before(text, from).rsplit(char::is_whitespace).next().is_some_and(|word| word.contains("arn:")) {
        return None;
    }
    // One of the engine's own placeholders.
    if text[from..to].strip_prefix("SECRET_").is_some_and(|number| number.bytes().all(|b| b.is_ascii_digit())) && !text[to..].starts_with('=') {
        return None;
    }
    let reading = words::names(&text[from..to], passwords::before(text, from), &text[to..floor(text, to + 16)])?;
    Some((Label::new(text, from - reading.before, to + reading.after, Kind::Key), reading.named))
}

/// What of `text[start..end]`, which stands where a value does, can be a key: up to what ends one. Whether it is one is
/// for [`signal`] to say.
pub(crate) fn value(text: &str, start: usize, end: usize) -> Option<(usize, usize)> {
    // `concat!("API_KEY", "=…")`
    let start = start + usize::from(text[start..end].starts_with('='));
    let whole = &text[start..end];
    let len = shape::run(whole.as_bytes(), 0, WORDY, LONGEST + 1);
    let rest = &whole[len..];
    // `f(x)`, `$x`, an address, `Map<K>`: no key goes on like that.
    let code = rest.strip_prefix('<').is_some_and(|rest| rest.starts_with(|c: char| c.is_ascii_alphabetic()) && !passwords::words::tag(rest));
    if len > LONGEST || code || rest.starts_with(['(', '[', '{', '@', '$', '#', '|']) {
        return None;
    }
    let value = whole[..len].trim_end_matches(['.', ':']);
    words::possible(value).then_some((start, start + value.len()))
}

/// [`value`], for one in quotes: all of it, if it is random with other signs in it too (`SECRET_KEY = "…#x&…"`).
pub(crate) fn whole_value(text: &str, start: usize, end: usize) -> Option<(usize, usize)> {
    let whole = text.get(start..end)?;
    let signs = whole.len() <= LONGEST && whole.bytes().all(|b| b.is_ascii_graphic()) && !whole.bytes().all(|b| is(b, WORDY));
    if signs && !whole.starts_with(['$', '<', '{', '%']) && !["${", "{{", "()"].iter().any(|code| whole.contains(code)) && words::possible(whole) && words::random(whole) {
        return Some((start, end));
    }
    value(text, start, end)
}

/// The key's own name: the words that name it, and what stands right before and behind them.
struct Own {
    /// All three, and which of its letters are the label's: "Secret access key" may be cut in two.
    whole: words::Names,
    label: (usize, usize),
    before: words::Names,
    after: words::Names,
}

impl Own {
    fn of(before: &str, label: &str, after: &str) -> Own {
        // Another sentence, setting or cell is another's.
        let ends = |c: char| matches!(c, '.' | ',' | ';' | '!' | '?' | '=' | '|' | '\n' | '\t');
        let (before, after) = (before.rsplit(ends).next().unwrap_or(""), after.split(ends).next().unwrap_or(""));
        let (whole, before, end) = (words::Names::of(&format!("{before}{label}{after}")), words::Names::of(before), words::Names::of(label).len());
        Own { whole, label: (before.len(), before.len() + end), before, after: words::Names::of(after) }
    }

    fn has(&self, name: &str) -> bool {
        self.whole.has_over(name, self.label) || self.before.ends_in(name) || self.after.begins_with(name)
    }

    /// The provider that it names and that has keys like `value`. Azure's are of many shapes, so its name is enough.
    fn provider(&self, value: &str) -> Option<&'static str> {
        let of_this_shape = table::KEYS.iter().find(|key| key.names.iter().any(|name| self.has(name)) && key.is(value));
        of_this_shape.map(|key| key.signal).or_else(|| self.has("azure").then_some(AZURE))
    }
}

/// Up to where the words between a name and its value are read.
fn first_end(text: &str, from: usize, to: usize) -> usize {
    floor(text, to.min(from + words::WINDOW)).max(from)
}

/// Adds `key`, which the words around it name, and says whether its `own` name does. If that names somebody else, it is
/// theirs too.
fn add(text: &str, key: Found, own: Option<&Own>, found: &mut Vec<Found>) {
    let whose = own.and_then(|own| own.provider(&text[key.start..key.end]));
    let sure = own.is_none() || key.signal == ANY || whose == Some(key.signal);
    if let Some(signal) = whose.filter(|signal| *signal != key.signal) {
        found.push(Found { signal, any: false, sure: true, beside: Some(key.signal), ..key });
    }
    found.push(Found { sure, ..key });
}

/// The provider that is named in `around` and has keys like `value`. Azure's are of many shapes, so its name is enough.
fn provider(around: &str, value: &str) -> Option<&'static str> {
    let names = words::Names::of(around);
    let of_this_shape = table::KEYS.iter().find(|key| key.names.iter().any(|name| names.has(name)) && key.is(value));
    of_this_shape.map(|key| key.signal).or_else(|| of_azure(around))
}

fn of_azure(around: &str) -> Option<&'static str> {
    words::Names::of(around).has("azure").then_some(AZURE)
}

/// The line that what starts at `line` stands under, if there is one near: `mistral:` or `new Mistral({` above `  token: …`.
fn parent(text: &str, line: usize) -> &str {
    let indent = |line: &str| line.len() - line.trim_start_matches([' ', '\t', '-']).len();
    let own = indent(&text[line..]);
    let above = text[floor(text, line.saturating_sub(BESIDE))..line].trim_end_matches('\n').rsplit('\n').take(4);
    above.take_while(|_| line > 0).find(|above| indent(above) < own).map_or("", |above| above.trim_end()).strip_suffix([':', '{', '(', '[']).unwrap_or("")
}

/// The provider whose host a header is sent to, by an address near the key: `curl -H "Authorization: Bearer …" https://api.mistral.ai`.
fn of_the_host(text: &str, start: usize, end: usize) -> Option<&'static str> {
    let (after, before) = (&text[end..floor(text, end + BESIDE)], &text[floor(text, start.saturating_sub(BESIDE))..start]);
    [(after, after.find("://")), (before, before.rfind("://"))].into_iter().find_map(|(near, at)| {
        let host = &near[at? + 3..];
        provider(&host[..host.find(|c: char| !(c.is_ascii_alphanumeric() || matches!(c, '.' | '-'))).unwrap_or(host.len())], &text[start..end])
    })
}

/// The signal of `value`, whose name is the last of `window`, if it is a key: of the provider that is named there and has
/// such keys, or of any if it looks random and `named` says enough; and whether it is one of any all the same.
fn signal(window: &str, value: &str, named: Named) -> Option<(&'static str, bool)> {
    let names = words::Names::of(window);
    let any = match named {
        Named::Key => words::random(value),
        Named::Alone => words::scrambled(value) && !words::is_cache_key(value),
        Named::Any => false,
    };
    let of_a_provider = table::KEYS.iter().find(|key| key.names.iter().any(|name| names.has(name)) && key.is(value));
    of_a_provider.map(|key| (key.signal, any)).or(any.then_some((ANY, true)))
}
