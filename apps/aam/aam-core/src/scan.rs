//! The scan (docs/aam-plugin.md §4.2): one left-to-right pass over Unicode
//! scalar values that serves restore (keys = placeholders), forward mapping
//! (keys = originals) and session renaming (keys = per-request placeholders).
//!
//! Mirrors `conformance/aam/reference.py` exactly: keys are tried longest first
//! (in scalar values), equal lengths in plain string order; a key edge that is a
//! word character needs a non-word neighbour on that side, but for the end of an escape (`\nEMAIL_1`) and Markdown's
//! emphasis (`_EMAIL_1_`): gate-core's one edge rule ([`gate_core::begins_word`], [`gate_core::ends_word`]), for the scan,
//! the stream's restorer and what reserves names alike; replacement is
//! simultaneous, output is never re-scanned.
//!
//! A word character is gate-core's (`gate_core::is_word_char`, the engine's
//! custom-term scan and stray pass): `_` and every letter or digit of a script
//! written with spaces, accented ones included, so "René" in "Renée" is another
//! word; scripts written without spaces (CJK, kana, Hangul, Thai, …) have no
//! boundary. `conformance/aam/word_chars.json` lists the set.

use std::collections::{BTreeSet, HashMap};
use std::sync::{Arc, OnceLock};

use gate_core::Scanner;

/// A word character for the boundary rule: the engine's own.
pub fn is_word(c: char) -> bool {
    gate_core::is_word_char(c)
}

/// Where a scan put a value, in bytes of its result, and the key that stood there: a place and a placeholder's name, never
/// the value.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Placed {
    pub at: usize,
    pub len: usize,
    pub name: String,
}

/// A compiled dictionary for the scan: ordered keys, indexed by first character.
///
/// Values may be originals (radioactive); `Debug` is deliberately not derived.
#[derive(Clone, Default)]
pub struct Dict {
    /// (key, value), longest key first (scalar values), ties in string order.
    entries: Vec<(String, String)>,
    /// First character of a key → indices into `entries`, in `entries` order.
    by_first: HashMap<char, Vec<usize>>,
    /// Longest key in bytes; bounds how far back a stream restorer must look.
    max_key_bytes: usize,
    /// The keys as one automaton (gate-core's boundary-aware scan, the keys in `entries` order),
    /// built at the first whole-text scan: it finds every occurrence in one pass, so a long
    /// periodic key costs time linear in the text, where comparing it at every position where it
    /// could start is quadratic.
    scanner: OnceLock<Arc<Scanner>>,
    /// For a restore dictionary (`Session::restore_dict`): each placeholder
    /// key's member categories beyond its own (§4.5). Names only.
    members: crate::members::Members,
}

impl Dict {
    pub fn new<K, V, I>(map: I) -> Self
    where
        K: Into<String>,
        V: Into<String>,
        I: IntoIterator<Item = (K, V)>,
    {
        let mut entries: Vec<(String, String)> = map
            .into_iter()
            .map(|(k, v)| (k.into(), v.into()))
            .filter(|(k, _)| !k.is_empty())
            .collect();
        entries.sort_by(|(a, _), (b, _)| {
            b.chars()
                .count()
                .cmp(&a.chars().count())
                .then_with(|| a.cmp(b))
        });
        entries.dedup_by(|a, b| a.0 == b.0);
        let mut by_first: HashMap<char, Vec<usize>> = HashMap::new();
        let mut max_key_bytes = 0;
        for (i, (k, _)) in entries.iter().enumerate() {
            let first = k.chars().next().expect("keys are non-empty");
            by_first.entry(first).or_default().push(i);
            max_key_bytes = max_key_bytes.max(k.len());
        }
        Dict {
            entries,
            by_first,
            max_key_bytes,
            scanner: OnceLock::new(),
            members: crate::members::Members::new(),
        }
    }

    /// The dictionary with `members`: each placeholder key's member
    /// categories beyond its own (§4.5), kept for the keys it has.
    pub fn with_members(mut self, members: crate::members::Members) -> Dict {
        self.members = members.into_iter().filter(|(k, _)| self.get(k).is_some()).collect();
        self
    }

    /// A placeholder key's member categories: its own, then its union's
    /// other members' (§4.5).
    pub fn categories<'a>(&'a self, key: &'a str) -> impl Iterator<Item = &'a str> {
        let own = placeholder_parts(key).map(|(c, _)| c);
        own.into_iter().chain(self.members.get(key).into_iter().flatten().map(String::as_str))
    }

    /// Every key's match in scan order, as `(start, end, entry index)`: at each position the
    /// longest key whose word-character edges have non-word neighbours, then on past it. The
    /// same matches as trying [`match_at`](Self::match_at) at every position.
    fn matches(&self, text: &str) -> Vec<(usize, usize, usize)> {
        let scanner = self
            .scanner
            .get_or_init(|| Arc::new(Scanner::new_nfa(self.entries.iter().map(|(k, _)| k.as_str()))));
        scanner.find_all(text)
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn max_key_bytes(&self) -> usize {
        self.max_key_bytes
    }

    /// Keys in scan order (longest first).
    pub fn keys(&self) -> impl Iterator<Item = &str> {
        self.entries.iter().map(|(k, _)| k.as_str())
    }

    /// Keys starting with `first`, in scan order.
    pub fn keys_starting_with(&self, first: char) -> impl Iterator<Item = &str> {
        self.by_first
            .get(&first)
            .into_iter()
            .flatten()
            .map(|&i| self.entries[i].0.as_str())
    }

    /// The entries whose key passes `keep`, as a new dictionary.
    pub fn filtered(&self, keep: impl Fn(&str) -> bool) -> Dict {
        Dict::new(self.entries.iter().filter(|(k, _)| keep(k)).map(|(k, v)| (k.clone(), v.clone()))).with_members(self.members.clone())
    }

    pub fn get(&self, key: &str) -> Option<&str> {
        let first = key.chars().next()?;
        self.by_first
            .get(&first)?
            .iter()
            .map(|&i| &self.entries[i])
            .find(|(k, _)| k == key)
            .map(|(_, v)| v.as_str())
    }

    /// Entry index of the key matching `text` at byte offset `pos`, if any. What stands before `pos` is the raw
    /// input. When the end of `text` decides whether the match ends there, it counts as the end of
    /// a word only if `at_end_is_boundary`.
    pub(crate) fn match_at(&self, text: &str, pos: usize, at_end_is_boundary: bool) -> Option<usize> {
        let rest = &text[pos..];
        let first = rest.chars().next()?;
        let candidates = self.by_first.get(&first)?;
        let mut begins = None;
        for &i in candidates {
            let key = &self.entries[i].0;
            if !rest.starts_with(key.as_str()) {
                continue;
            }
            if is_word(first) && !*begins.get_or_insert_with(|| gate_core::begins_word(text, pos)) {
                continue;
            }
            let last = key.chars().next_back().expect("keys are non-empty");
            if is_word(last) && !gate_core::ends_word_so_far(text, pos + key.len()).unwrap_or(at_end_is_boundary) {
                continue;
            }
            return Some(i);
        }
        None
    }

    /// Single-pass simultaneous replacement of every key with its value.
    pub fn scan_replace(&self, text: &str) -> String {
        self.scan_replace_with(text, |_| {})
    }

    /// `scan_replace`, adding every value it substitutes to `emitted`. For
    /// forward mapping and session renaming the values are placeholders, so
    /// this is how the plugin learns what it emitted (docs/aam-plugin.md
    /// §4.5): a placeholder-shaped word already in `text` is not a key here,
    /// so it is never reported, as scanning the output would.
    pub fn scan_replace_tracked(&self, text: &str, emitted: &mut BTreeSet<String>) -> String {
        self.scan_replace_with(text, |value| {
            if !emitted.contains(value) {
                emitted.insert(value.to_string());
            }
        })
    }

    fn scan_replace_with(&self, text: &str, mut substituted: impl FnMut(&str)) -> String {
        if self.entries.is_empty() {
            return text.to_string();
        }
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        for (start, end, i) in self.matches(text) {
            let value = &self.entries[i].1;
            out.push_str(&text[cursor..start]);
            out.push_str(value);
            substituted(value);
            cursor = end;
        }
        out.push_str(&text[cursor..]);
        out
    }

    /// `scan_replace`, with where in the result each value stands and the key it took the place of.
    pub fn scan_replace_noting(&self, text: &str) -> (String, Vec<Placed>) {
        let mut placed = Vec::new();
        if self.entries.is_empty() {
            return (text.to_string(), placed);
        }
        let mut out = String::with_capacity(text.len());
        let mut cursor = 0;
        for (start, end, i) in self.matches(text) {
            let (key, value) = &self.entries[i];
            out.push_str(&text[cursor..start]);
            placed.push(Placed { at: out.len(), len: value.len(), name: key.clone() });
            out.push_str(value);
            cursor = end;
        }
        out.push_str(&text[cursor..]);
        (out, placed)
    }

    /// Keys in order of matched occurrence (the same scan as `scan_replace`).
    pub fn find_matches(&self, text: &str) -> Vec<&str> {
        if self.entries.is_empty() {
            return Vec::new();
        }
        self.matches(text).into_iter().map(|(_, _, i)| self.entries[i].0.as_str()).collect()
    }

    /// Where in `text` the keys stand (the same scan as `scan_replace`), each with its value.
    pub fn places(&self, text: &str) -> Vec<(std::ops::Range<usize>, String)> {
        if self.entries.is_empty() {
            return Vec::new();
        }
        self.matches(text).into_iter().map(|(start, end, i)| (start..end, self.entries[i].1.clone())).collect()
    }

    pub(crate) fn entry(&self, i: usize) -> (&str, &str) {
        let (k, v) = &self.entries[i];
        (k, v)
    }
}

/// Whether `word` has the placeholder shape `^[A-Z][A-Z0-9_]*_[1-9][0-9]*$`,
/// at any number of digits.
fn placeholder_shaped(word: &str) -> bool {
    let Some((category, number)) = word.rsplit_once('_') else { return false };
    category.starts_with(|c: char| c.is_ascii_uppercase())
        && category.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && number.starts_with(|c: char| ('1'..='9').contains(&c))
        && number.bytes().all(|b| b.is_ascii_digit())
}

/// Add every placeholder-shaped word of `text` to `into`: each maximal run of
/// ASCII word characters `[A-Za-z0-9_]` that is a placeholder
/// (`^[A-Z][A-Z0-9_]*_[1-9][0-9]*$`), or that holds one behind the end of an escape (`\nSECRET_1`) or between `_`
/// (`_SECRET_1_`), as gate-core's `placeholder_words` reads
/// them. Restore's scan can only match a placeholder that is such a word
/// ([`gate_core::words_of_run`]: the same edge rule, and here every way to read the run), so this is
/// a superset of every literal a reply's restore could mistake for an emitted
/// placeholder. Read as typed and as sent: gate-core's output drops removable
/// invisibles (`SECRET_<U+200B>1` goes out as `SECRET_1`), so the words of the
/// text with every one deleted count too, and, where the text holds `0` +
/// U+FE00 (the one selector the engine keeps between ASCII characters), those
/// with that selector read as a boundary. A pass or three over the bytes, each
/// run checked once: linear, with nothing kept but the words found.
pub fn placeholder_words(text: &str, into: &mut std::collections::HashSet<String>) {
    ascii_placeholder_words(text, into);
    if text.is_ascii() || !text.chars().any(gate_core::is_removable_invisible) {
        return;
    }
    let sent: String = text.chars().filter(|&c| !gate_core::is_removable_invisible(c)).collect();
    ascii_placeholder_words(&sent, into);
    if text.contains("0\u{FE00}") {
        let bounded: String = text.replace("0\u{FE00}", "0 ").chars().filter(|&c| !gate_core::is_removable_invisible(c)).collect();
        ascii_placeholder_words(&bounded, into);
    }
}

/// The placeholder words of `text` as typed.
fn ascii_placeholder_words(text: &str, into: &mut std::collections::HashSet<String>) {
    // Every placeholder holds a `_`: only the runs around one are read (`str::find` skips to it
    // fast), each once, so the pass stays linear and most text is never looked at byte by byte.
    let bytes = text.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut from = 0;
    while let Some(k) = text[from..].find('_') {
        let at = from + k;
        let mut start = at;
        while start > 0 && is_word(bytes[start - 1]) {
            start -= 1;
        }
        let mut end = at + 1;
        while end < bytes.len() && is_word(bytes[end]) {
            end += 1;
        }
        from = end;
        // The cheap check first: a digit, and nothing behind it but `_`.
        if !text[start..end].trim_end_matches('_').ends_with(|c: char| c.is_ascii_digit()) {
            continue;
        }
        gate_core::words_of_run(text, start, end, |from, to| {
            let word = &text[from..to];
            if placeholder_shaped(word) && !into.contains(word) {
                into.insert(word.to_string());
            }
        });
    }
}

/// `(category, number)` of a placeholder `^[A-Z][A-Z0-9_]*_[1-9][0-9]*$`
/// (docs/aam-plugin.md §4.1); `None` if `s` is not one.
pub fn placeholder_parts(s: &str) -> Option<(&str, u64)> {
    let (category, number) = s.rsplit_once('_')?;
    let mut cat = category.chars();
    if !cat.next().is_some_and(|c| c.is_ascii_uppercase()) {
        return None;
    }
    if !cat.all(|c| c.is_ascii_uppercase() || c.is_ascii_digit() || c == '_') {
        return None;
    }
    let mut num = number.chars();
    if !num.next().is_some_and(|c| ('1'..='9').contains(&c)) {
        return None;
    }
    if !num.all(|c| c.is_ascii_digit()) {
        return None;
    }
    Some((category, number.parse().ok()?))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn placeholder_shapes() {
        assert_eq!(placeholder_parts("API_KEY_3"), Some(("API_KEY", 3)));
        assert_eq!(placeholder_parts("SECRET_10"), Some(("SECRET", 10)));
        assert_eq!(placeholder_parts("A__1"), Some(("A_", 1)));
        assert_eq!(placeholder_parts("SECRET_0"), None);
        assert_eq!(placeholder_parts("SECRET_01"), None);
        assert_eq!(placeholder_parts("Secret_1"), None);
        assert_eq!(placeholder_parts("SECRET-1"), None);
        assert_eq!(placeholder_parts("_1"), None);
        assert_eq!(placeholder_parts("SECRET"), None);
    }

    /// The scan as `match_at` at every position, left to right: what `matches` must equal.
    fn by_positions(d: &Dict, text: &str) -> Vec<(usize, usize, usize)> {
        let (mut found, mut pos) = (Vec::new(), 0);
        while pos < text.len() {
            match d.match_at(text, pos, true) {
                Some(i) => {
                    let key = &d.entries[i].0;
                    found.push((pos, pos + key.len(), i));
                    pos += key.len();
                }
                None => pos += text[pos..].chars().next().unwrap().len_utf8(),
            }
        }
        found
    }

    #[test]
    fn the_one_pass_scan_matches_trying_every_position() {
        let mut state = 7u64;
        let mut next = |n: usize| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (state >> 33) as usize % n
        };
        let alphabet = ['a', 'b', ' ', '@', 'é', '_', '-', '東', '\\', 'n', '%', '2', '0'];
        let word = |len: usize, next: &mut dyn FnMut(usize) -> usize| -> String {
            (0..len).map(|_| alphabet[next(alphabet.len())]).collect()
        };
        for _ in 0..2_000 {
            let count = 1 + next(6);
            let keys: Vec<String> = (0..count).map(|_| { let len = 1 + next(4); word(len, &mut next) }).collect();
            let d = Dict::new(keys.iter().enumerate().map(|(i, k)| (k.clone(), format!("K_{i}"))));
            let len = next(60);
            let text = word(len, &mut next);
            assert_eq!(d.matches(&text), by_positions(&d, &text), "{keys:?} in {text:?}");
        }
    }

    /// Every text of a few pieces of escapes, emphasis and placeholders: what restore finds in it was reserved, and a stream
    /// of it, cut anywhere, is restored like the whole.
    #[test]
    fn what_restore_finds_is_reserved_and_a_stream_finds_the_same() {
        const PIECES: &[&str] = &[
            "\\", "n", "\\n", "\\u000", "a", "\\u00e9", "\\ud83d", "\\ude00", "\\x0", "%", "0A", "%20", "%E4%B8", "%AD", "\u{1B}[", "\\x1b[", "1;", "31m", "_", "__", "SECRET_1", "SECRET_1", "SECRET_12", "ADSECRET_1", "1",
            " ", "é", "中", "\u{200B}",
        ];
        let dict = Arc::new(Dict::new([("SECRET_1", "one"), ("SECRET_12", "twelve"), ("ADSECRET_1", "ad"), ("SECRET_1_2", "both")]));
        let mut state = 11u64;
        let mut next = |n: usize| {
            state = state.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (state >> 33) as usize % n
        };
        let mut found = 0;
        for _ in 0..60_000 {
            let text: String = (0..1 + next(8)).map(|_| PIECES[next(PIECES.len())]).collect();
            let mut reserved = std::collections::HashSet::new();
            placeholder_words(&text, &mut reserved);
            let sent: String = text.chars().filter(|&c| !gate_core::is_removable_invisible(c)).collect();
            for text in [&text, &sent] {
                let matches = dict.find_matches(text);
                found += matches.len();
                assert!(matches.iter().all(|key| reserved.contains(*key)), "{text:?}: {matches:?}, {reserved:?}");
                assert_eq!(dict.matches(text), by_positions(&dict, text), "{text:?}");
                let mut stream = crate::stream::StreamRestorer::new(dict.clone());
                let (mut restored, mut rest) = (String::new(), text.as_str());
                while !rest.is_empty() {
                    let n = rest.char_indices().nth(1 + next(4)).map_or(rest.len(), |(at, _)| at);
                    restored += &stream.push(&rest[..n]);
                    rest = &rest[n..];
                }
                restored += &stream.finish();
                assert_eq!(restored, dict.scan_replace(text), "{text:?}");
            }
        }
        assert!(found > 20_000, "{found}");
    }

    /// A stream's restorer keeps only the end of what went on, and that is enough.
    #[test]
    fn a_long_stream_holds_back_little_and_forgets_the_rest() {
        let dict = Arc::new(Dict::new([("SECRET_1", "one")]));
        let color = format!("\u{1B}[{}m", "1".repeat(40));
        let unit = format!("{color}SECRET_1 {color}___SECRET_1___ x{}SECRET_1 \\nSECRET_1", "_".repeat(3));
        let text = unit.repeat(400);
        let mut stream = crate::stream::StreamRestorer::new(dict.clone());
        let mut restored = String::new();
        for (i, c) in text.char_indices() {
            restored += &stream.push(&text[i..i + c.len_utf8()]);
        }
        restored += &stream.finish();
        assert_eq!(restored, dict.scan_replace(&text));
        assert_eq!(restored.matches("one").count(), 400 * 3);
    }

    #[test]
    fn longest_key_in_scalar_values_wins() {
        // "éé" is 2 scalars / 4 bytes; "abc" is 3 scalars / 3 bytes.
        let d = Dict::new([("éé", "1"), ("ééé", "2")]);
        assert_eq!(d.scan_replace("ééé"), "2");
        let d = Dict::new([("ab", "x"), ("abc", "y")]);
        assert_eq!(d.keys().collect::<Vec<_>>(), vec!["abc", "ab"]);
    }
}
