//! Which words name a key, and what beside them looks like one.

use aho_corasick::{AhoCorasick, PatternID};
use once_cell::sync::Lazy;

use super::shape::turns;
use crate::passwords::words as sentence;

/// How much before a name is read for the provider's.
pub(super) const WINDOW: usize = 64;

const STEMS: [&str; 14] = ["bearer ", "ssws ", "key", "token", "secret", "credential", "authorization", "schlüssel", "sleutel", "jeton", "clé", "clave", "chave", "chiave"];

/// Whether that is `Bearer …` or `SSWS …`, which name no key but open one.
pub(super) fn is_scheme(noun: PatternID) -> bool {
    noun.as_usize() < 2
}

/// The nouns that a name of a key ends in.
pub(super) static NOUNS: Lazy<AhoCorasick> = Lazy::new(|| AhoCorasick::builder().ascii_case_insensitive(true).build(STEMS).expect("valid nouns"));

/// How much a name says.
#[derive(Clone, Copy, PartialEq, Eq, Debug)]
pub(super) enum Named {
    /// A key: "API key", "auth token".
    Key,
    /// The same, but a word of its own in a sentence: a value counts that looks like nothing else.
    Alone,
    /// Any key, of a door, a map or a table too: only one of a provider that is named beside it counts.
    Any,
}

/// What stands before "key" where it opens something.
const OPENS: &[&str] = &[
    "api", "access", "secret", "auth", "authentication", "authorization", "private", "master", "admin", "service", "account", "license", "licence", "signing", "encryption", "decryption", "shared", "storage",
    "subscription", "app", "application", "integration", "rest", "server", "client", "live", "webhook", "deploy", "personal", "project", "hmac", "bot", "ingest", "ingestion", "instrumentation", "write", "read", "my",
    "our", "your", "mein", "unser", "ma", "mon", "notre", "mi", "minha", "mia",
];

/// What makes of a key one that everybody may see, also with a word between the two ("public API key").
const OPEN: [&str; 3] = ["public", "publishable", "pub"];
/// What makes of a key, a token or a secret none at all.
const NOT_BEFORE: &[&str] = &[
    "next", "page", "cursor", "continuation", "pagination", "csrf", "xsrf", "primary", "foreign", "cache", "partition", "sort", "idempotency", "object", "composite", "unique", "row",
    "lock", "change", "request", "creation", "starting", "action", "update", "sync", "delta", "max", "min", "num", "input", "output", "prompt", "completion", "total", "special", "eos", "bos", "pad", "hash", "etag",
];

/// What a value beside a name for a key is, if one of these stands between the two: "Invalid API key (request_id: …)", "token
/// mint: …".
const ANOTHER: &[&str] = &["id", "ids", "trace", "request", "commit", "sha", "hash", "digest", "checksum", "fingerprint", "mint", "address", "contract"];

pub(super) fn is_of_another(word: &str) -> bool {
    ANOTHER.iter().any(|other| word.eq_ignore_ascii_case(other))
}

/// What a name says, and how much of what stands around it belongs to it too: "my API " before "key", " de API" after
/// "clave".
pub(super) struct Reading {
    pub named: Named,
    pub before: usize,
    pub after: usize,
}

/// What `name` names, `before` being the text it follows and `after` what follows it.
pub(super) fn names(name: &str, before: &str, after: &str) -> Option<Reading> {
    let mut words = sentence::parts(name);
    sentence::trim_suffixes(&mut words);
    let last = words.pop()?;
    let single = last.strip_suffix('s').unwrap_or(&last);
    // `apikey`, `authtoken`
    let (noun, stem) = STEMS[2..].iter().find_map(|noun| Some((*noun, single.strip_suffix(noun)?)))?;
    if !stem.is_empty() {
        words.push(stem.to_string());
    }
    // The words before it in the name, then in the sentence.
    let sentence = before.rsplit(['\n', '.', ',', ';', ':', '!', '?', '=', '(', ')', '"', '|']).next().unwrap_or("");
    let earlier: Vec<&str> = sentence.split(|c: char| !c.is_alphanumeric()).filter(|word| !word.is_empty()).rev().take(3).collect();
    let small: Vec<String> = earlier.iter().map(|word| word.to_lowercase()).collect();
    let prior: Vec<&str> = words.iter().rev().chain(&small).map(String::as_str).take(3).collect();
    // `ClientToken` tells two requests apart (but `client_token` is Vault's), `--recv-keys` takes fingerprints.
    if prior.first().is_some_and(|word| *word == "client" && noun == "token" && !name.contains('_') || *word == "recv") {
        return None;
    }
    // "Max API key" is a person's; `max_output_tokens` is one name.
    if prior.iter().take(2).any(|word| OPEN.contains(word)) || prior.iter().take(words.len().clamp(1, 2)).any(|word| NOT_BEFORE.contains(word)) {
        return None;
    }
    // `?key=…`
    let variable = name.eq_ignore_ascii_case("key") && after.starts_with('=') && before.ends_with(['?', '&']);
    let opens = |word: &str| OPENS.iter().any(|open| word == *open || (open.len() > 3 && word.ends_with(open)));
    // The first of the words before it that says what key it is.
    let first = earlier.iter().zip(&small).take(prior.len().saturating_sub(words.len())).rfind(|(_, small)| opens(small)).map(|(word, _)| word);
    let before = first.map_or(0, |word| before.len() - (word.as_ptr() as usize - before.as_ptr() as usize));
    let api = ["api", "d'api", "d’api", "de api", "do api", "da api", "per api"].iter().find(|api| {
        after.strip_prefix(' ').and_then(|rest| rest.get(..api.len())).is_some_and(|rest| rest.eq_ignore_ascii_case(api))
    });
    if let Some(api) = api {
        return Some(Reading { named: Named::Key, before, after: 1 + api.len() });
    }
    // "token", "secret" and "credential" say it by themselves.
    let named = if matches!(noun, "token" | "secret" | "credential" | "authorization" | "jeton") || variable || prior.iter().any(|word| opens(word)) { Named::Key } else { Named::Any };
    Some(Reading { named, before, after: 0 })
}

/// The names that stand in a text: its letters and digits alone, all small, and where its words start.
pub(super) struct Names {
    letters: String,
    starts: Vec<bool>,
    /// Of `starts`, those behind a space or a sign: `OpenAI` is one word that starts twice.
    apart: Vec<bool>,
}

impl Names {
    pub fn of(text: &str) -> Names {
        let mut names = Names { letters: String::new(), starts: Vec::new(), apart: Vec::new() };
        let mut before = b' ';
        for b in text.bytes() {
            if b.is_ascii_alphanumeric() {
                names.starts.push(!before.is_ascii_alphanumeric() || (b.is_ascii_uppercase() && before.is_ascii_lowercase()));
                names.apart.push(!before.is_ascii_alphanumeric());
                names.letters.push(b.to_ascii_lowercase() as char);
            }
            before = b;
        }
        names
    }

    /// Whether `name` starts one of the words, whatever stands between its own ("New Relic", `NEW_RELIC`).
    pub fn has(&self, name: &str) -> bool {
        self.letters.match_indices(name).any(|(i, _)| self.starts[i])
    }
}

/// What tells the name before it from the one behind it: "Azure and our API key", "Mistral is down, …".
const APART: &[&str] = &[
    "and", "or", "but", "nor", "is", "was", "are", "were", "has", "had", "so", "then", "than", "if", "when", "while", "with", "without", "instead", "via", "vs", "not", "no", "non", "the", "a", "an", "our", "my", "your", "to", "for",
    "und", "oder", "aber", "ist", "war", "et", "ou", "mais", "est", "y", "o", "pero", "es",
];
/// What says whose it is behind its name: "API key for Azure".
const OF: &[&str] = &["", "for", "from", "of", "to", "at", "in", "on", "für", "fr", "von", "bei", "de", "pour", "para", "chez"];
const NOT: [&str; 3] = ["not", "no", "non"];

impl Names {
    /// The words from `at` on, the end of a name; what goes on in the name's own word is one (`AzureAD`).
    fn words_from(&self, at: usize) -> usize {
        let glued = self.starts.get(at) == Some(&true) && !self.apart[at];
        usize::from(glued) + self.apart[at..].iter().filter(|start| **start).count()
    }

    pub fn len(&self) -> usize {
        self.letters.len()
    }

    /// [`Names::has`], for one that has some of the letters `from..to`.
    pub fn has_over(&self, name: &str, (from, to): (usize, usize)) -> bool {
        self.letters.match_indices(name).any(|(i, _)| self.starts[i] && i < to && i + name.len() > from)
    }

    /// Whether `name` starts the last of the words, or the one before it, and the last says no more of what it names
    /// ("Azure OpenAI" before "API key").
    pub fn ends_in(&self, name: &str) -> bool {
        self.letters.match_indices(name).any(|(i, _)| {
            let end = i + name.len();
            let last = self.starts[end..].iter().position(|start| *start).map_or("", |at| &self.letters[end + at..]);
            let before = self.starts[..i].iter().rposition(|start| *start).map_or("", |at| &self.letters[at..i]);
            self.starts[i] && self.words_from(end) <= 1 && !APART.contains(&last) && !NOT.contains(&before)
        })
    }

    /// Whether `name` starts the first of the words, behind one that says whose it is, and at most one follows.
    pub fn begins_with(&self, name: &str) -> bool {
        self.letters.match_indices(name).any(|(i, _)| self.starts[i] && OF.contains(&&self.letters[..i]) && self.words_from(i + name.len()) <= 1)
    }
}

/// What starts something that anyone may see, or a digest.
const PUBLIC: &[&str] = &["pk_", "pk-", "pk.", "sb_publishable_", "phc_", "NRJS-", "sq0idp-", "pubkey-", "sha1-", "sha256-", "sha384-", "sha512-", "sha1:", "sha256:", "sha384:", "sha512:", "md5:", "md5-", "arn:", "urn:"];

/// What stands where a key would.
const STANDS_FOR: &[&str] = &["your", "xxxx", "changeme", "placeholder", "redacted", "insert", "replace", "dummy", "..."];

/// Whether `value` can be a key at all: long enough, more than a word, and nothing that is known to be none.
pub(super) fn possible(value: &str) -> bool {
    let lower = value.to_ascii_lowercase();
    value.len() >= 16
        && value.bytes().any(|b| b.is_ascii_alphabetic())
        && !value.contains("://")
        && !PUBLIC.iter().any(|start| value.starts_with(start))
        && !STANDS_FOR.iter().any(|word| lower.contains(word))
        // The next name of a list of them, in code.
        && !["Key", "Token", "Secret"].iter().any(|noun| value.ends_with(noun))
}

/// Whether `value` is what a cache is stored under: names and a digest, joined by dashes (`node-cache-Linux-x64-pnpm-<sha>`).
pub(super) fn is_cache_key(value: &str) -> bool {
    let Some((names, digest)) = value.rsplit_once('-') else { return false };
    digest.len() >= 32 && digest.bytes().all(|b| b.is_ascii_digit() || matches!(b, b'a'..=b'f')) && names.contains('-') && !random(names)
}

pub(super) fn is_uuid(value: &str) -> bool {
    value.len() == 36 && value.bytes().enumerate().all(|(i, b)| if matches!(i, 8 | 13 | 18 | 23) { b == b'-' } else { b.is_ascii_hexdigit() })
}

/// How many different characters `value` has.
fn different(value: &str) -> u32 {
    value.bytes().fold(0u128, |seen, b| seen | 1 << (b & 127)).count_ones()
}

/// Whether `value` isn't one character or two over and over.
pub(super) fn varied(value: &str) -> bool {
    different(value) >= 6
}

/// Whether `value` looks like a key and like nothing else: long and random, with small and capital letters and digits. An ID
/// or a digest has rarely all three.
pub(super) fn scrambled(value: &str) -> bool {
    let has = |class: fn(&u8) -> bool| value.bytes().any(|b| class(&b));
    value.len() >= 24 && has(u8::is_ascii_lowercase) && has(u8::is_ascii_uppercase) && (value.len() >= 32 || has(u8::is_ascii_digit)) && random(value)
}

/// Whether `value` looks random, and not like a name, a path or a version.
pub(super) fn random(value: &str) -> bool {
    // Letters of one kind alone and digits turn less often.
    let mixed = value.bytes().any(|b| b.is_ascii_lowercase()) && value.bytes().any(|b| b.is_ascii_uppercase());
    // `config/prod/token2`, `app.auth.token1`, but `sk-proj-…`: a word between slashes or dots is a name's.
    let word = |piece: &str| piece.len() >= 4 && (piece.bytes().all(|b| b.is_ascii_lowercase()) || piece.bytes().all(|b| b.is_ascii_uppercase()));
    turns(value.as_bytes()) * if mixed { 4 } else { 7 } > value.len() && different(value) >= 8 && !(value.contains(['/', '.']) && value.split(['/', '.']).any(word))
}
