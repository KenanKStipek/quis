//! Boundary-aware literal scan — the engine-side twin of the AAM scan
//! (`conformance/aam/reference.py`, `scan`).
//!
//! One left-to-right pass; at each position the longest matching key wins;
//! a key whose first (last) character is a word character only matches when
//! the character before (after) it is not one. Used for `custom_terms`
//! detection and for the obfuscation forward (stray) pass.
//!
//! A word character is `_` or a letter or digit of a script written with
//! spaces between words: `[A-Za-z0-9_]` and every other such letter, accented
//! ones included, so "René" inside "Renée" is another word, as "Ann" inside
//! "Annie" is. Scripts written without spaces (CJK, kana,
//! Hangul, Thai, Lao, Tibetan, Myanmar, Khmer, Javanese, Tai Tham, Tangut …)
//! have no boundary to judge: "東京支店" is found in "東京支店で". Nor do the
//! scripts that glue prepositions and conjunctions to the next word (Hebrew,
//! Arabic, Syriac, Ethiopic, Coptic …): "תל אביב" is found in "לתל אביב".
//! The full list, with a reason per range, is `NO_BOUNDARY` below.
//!
//! Where a word character is the end of an escape (`\nAnn`) or Markdown's emphasis (`_Ann_`), it is none of a word:
//! [`crate::begins_word`] and [`crate::ends_word`] are the whole rule.
//!
//! The set is one committed table (`word_chars.rs`, [`word_char_ranges`]),
//! generated once from a pinned Unicode version ([`WORD_CHAR_UNICODE_VERSION`])
//! by the test `word_char_table` below, which also writes the same ranges to
//! `conformance/aam/word_chars.json` and `packages/aam/src/word-chars.ts`. No
//! build reads its toolchain's or runtime's Unicode tables for this rule, so
//! the native engine, the wasm, TypeScript and Python agree whatever their
//! Unicode version. The AAM scans (`aam-core`, TypeScript, Python,
//! `reference.py`) all read this table.

use aho_corasick::{AhoCorasick, AhoCorasickKind, MatchKind};

use crate::escapes::{begins_word, ends_word};

pub use crate::word_chars::WORD_CHAR_UNICODE_VERSION;
use crate::word_chars::{WORD_CHAR_BMP, WORD_CHAR_PLANE_1};

/// A compiled set of literal keys, found by the boundary rule. aam-core's scan (`Dict`) uses it too,
/// so the engine and the plugin judge a key's boundaries with the same code.
pub struct Scanner {
    automaton: Option<Automaton>,
    keys: Vec<String>,
}

enum Automaton {
    Library(AhoCorasick),
    Plain(Plain),
}

impl Automaton {
    /// Calls `each` with every occurrence of a key in `text` (its start, its end, the key), those in others too, until it says
    /// to stop.
    fn overlapping(&self, text: &str, mut each: impl FnMut(usize, usize, usize) -> bool) {
        match self {
            Automaton::Library(library) => {
                for m in library.find_overlapping_iter(text) {
                    if !each(m.start(), m.end(), m.pattern().as_usize()) {
                        return;
                    }
                }
            }
            Automaton::Plain(plain) => plain.overlapping(text.as_bytes(), each),
        }
    }

    fn memory_usage(&self) -> usize {
        match self {
            Automaton::Library(library) => library.memory_usage(),
            Automaton::Plain(plain) => plain.states.capacity() * std::mem::size_of::<State>() + plain.lengths.capacity() * 4,
        }
    }
}

/// From how many bytes of keys on [`Plain`] looks for them. What the library's builder does with the states where a key ends
/// (it puts them first, and follows where each went) takes a step for each pair of them at worst: a text of 100 KB that is one
/// original with short ones all through it took 8 s.
const LARGE: usize = 8 * 1024;

/// The automaton of Aho and Corasick with nothing done for speed: its build is linear in the keys whatever they are, for
/// originals as long as their text.
struct Plain {
    states: Vec<State>,
    /// The states behind the first one, by their byte: most of a text is read there.
    begins: Vec<u32>,
    /// The keys' lengths.
    lengths: Vec<u32>,
}

/// A state: the keys' first bytes up to here. 0 stands for none, the first state is the start.
#[derive(Clone, Copy, Default)]
struct State {
    byte: u8,
    /// The first of those behind it, and the next beside it.
    child: u32,
    sibling: u32,
    /// The longest end of it that is a state too.
    fail: u32,
    /// The key that ends here, counted from 1, and the next state on the way of `fail` where one does.
    key: u32,
    ends: u32,
}

impl Plain {
    /// Of `keys`, each other than the rest and none empty.
    fn new(keys: &[String]) -> Plain {
        let mut plain = Plain { states: vec![State::default()], begins: vec![0; 256], lengths: keys.iter().map(|key| key.len() as u32).collect() };
        for (k, key) in keys.iter().enumerate() {
            let mut at = 0;
            for &byte in key.as_bytes() {
                at = match plain.behind(at, byte) {
                    0 => {
                        let new = plain.states.len() as u32;
                        plain.states.push(State { byte, sibling: plain.states[at as usize].child, ..State::default() });
                        plain.states[at as usize].child = new;
                        if at == 0 {
                            plain.begins[usize::from(byte)] = new;
                        }
                        new
                    }
                    next => next,
                };
            }
            plain.states[at as usize].key = k as u32 + 1;
        }
        // By their length: what a state fails to is shorter.
        let mut queue = std::collections::VecDeque::from([0]);
        while let Some(at) = queue.pop_front() {
            let mut child = plain.states[at as usize].child;
            while child != 0 {
                let State { byte, sibling, .. } = plain.states[child as usize];
                let fail = if at == 0 { 0 } else { plain.next(plain.states[at as usize].fail, byte) };
                let of_fail = plain.states[fail as usize];
                let state = &mut plain.states[child as usize];
                (state.fail, state.ends) = (fail, if of_fail.key != 0 { fail } else { of_fail.ends });
                queue.push_back(child);
                child = sibling;
            }
        }
        plain
    }

    /// The state behind `at` with `byte`, 0 where there is none.
    fn behind(&self, at: u32, byte: u8) -> u32 {
        if at == 0 {
            return self.begins[usize::from(byte)];
        }
        let mut child = self.states[at as usize].child;
        while child != 0 && self.states[child as usize].byte != byte {
            child = self.states[child as usize].sibling;
        }
        child
    }

    /// The state that `byte` leads to from `at`.
    fn next(&self, mut at: u32, byte: u8) -> u32 {
        loop {
            match self.behind(at, byte) {
                0 if at == 0 => return 0,
                0 => at = self.states[at as usize].fail,
                next => return next,
            }
        }
    }

    fn overlapping(&self, text: &[u8], mut each: impl FnMut(usize, usize, usize) -> bool) {
        let mut at = 0;
        for (i, &byte) in text.iter().enumerate() {
            at = self.next(at, byte);
            let state = self.states[at as usize];
            let mut ends = if state.key != 0 { at } else { state.ends };
            while ends != 0 {
                let State { key, ends: next, .. } = self.states[ends as usize];
                let k = key as usize - 1;
                if !each(i + 1 - self.lengths[k] as usize, i + 1, k) {
                    return;
                }
                ends = next;
            }
        }
    }
}

/// A word character for the boundary rule (see the module docs): ASCII
/// `[A-Za-z0-9_]`, else a binary search of the committed table.
pub fn is_word_char(c: char) -> bool {
    if c.is_ascii() {
        return c.is_ascii_alphanumeric() || c == '_';
    }
    let u = c as u32;
    let (table, low) = match u >> 16 {
        0 => (WORD_CHAR_BMP, u as u16),
        1 => (WORD_CHAR_PLANE_1, u as u16),
        _ => return false,
    };
    let i = table.partition_point(|&(start, _)| start <= low);
    i > 0 && low <= table[i - 1].1
}

/// The committed word-character table as inclusive ranges of scalar values.
pub fn word_char_ranges() -> Vec<(u32, u32)> {
    let bmp = WORD_CHAR_BMP.iter().map(|&(a, b)| (u32::from(a), u32::from(b)));
    let plane_1 = WORD_CHAR_PLANE_1.iter().map(|&(a, b)| (0x10000 + u32::from(a), 0x10000 + u32::from(b)));
    bmp.chain(plane_1).collect()
}

/// Below this many bytes of text, [`Scanner::new_nfa_for`] builds the non-contiguous NFA. Measured on the
/// fixed pipeline's stray pass (`aam.user`, sensitive text, release, paired): the non-contiguous NFA saves
/// 4 µs at 0.25 KB and 2 µs at 0.5 KB, and costs 1 µs at 1 KB, 7 µs at 2 KB and 60 µs at 10 KB.
pub(crate) const SHORT_SCAN: usize = 1024;

impl Scanner {
    /// Empty keys are ignored. Duplicate keys collapse to the first index.
    pub fn new<I, S>(keys: I) -> Scanner
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Scanner::build(keys, None)
    }

    /// [`new`](Self::new), as a contiguous NFA, whose build is linear in the keys' length whatever
    /// their shape: for keys taken from the text itself (the stray pass's originals), which can be
    /// long and periodic. A DFA's build follows a failure chain as long as such a key from each of its
    /// states, which is quadratic: one 40 KB email took 17 s. The contiguous NFA is the non-contiguous
    /// one packed (no failure chains followed), and searches faster.
    pub fn new_nfa<I, S>(keys: I) -> Scanner
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        Scanner::build(keys, Some(AhoCorasickKind::ContiguousNFA))
    }

    /// [`new_nfa`](Self::new_nfa) for a scan of `text_len` bytes: the non-contiguous NFA below
    /// [`SHORT_SCAN`] bytes, the contiguous one from there. They are the same automaton, one packed, so
    /// the matches are the same; on a short text the cheaper build outweighs the slower search.
    pub(crate) fn new_nfa_for<I, S>(keys: I, text_len: usize) -> Scanner
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let kind = if text_len < SHORT_SCAN { AhoCorasickKind::NoncontiguousNFA } else { AhoCorasickKind::ContiguousNFA };
        Scanner::build(keys, Some(kind))
    }

    fn build<I, S>(keys: I, kind: Option<AhoCorasickKind>) -> Scanner
    where
        I: IntoIterator<Item = S>,
        S: Into<String>,
    {
        let mut unique: Vec<String> = Vec::new();
        let mut seen: std::collections::HashSet<String> = std::collections::HashSet::new();
        for key in keys {
            let key = key.into();
            if !key.is_empty() && seen.insert(key.clone()) {
                unique.push(key);
            }
        }
        let automaton = if unique.is_empty() {
            None
        } else if kind.is_some() && unique.iter().map(String::len).sum::<usize>() >= LARGE {
            Some(Automaton::Plain(Plain::new(&unique)))
        } else {
            let library = AhoCorasick::builder().match_kind(MatchKind::Standard).kind(kind).build(&unique);
            Some(Automaton::Library(library.expect("literal automaton builds")))
        };
        Scanner {
            automaton,
            keys: unique,
        }
    }

    pub fn keys(&self) -> &[String] {
        &self.keys
    }

    /// The heap this scanner holds: the automaton's and the keys'.
    /// What a host that keeps many scanners (the hosted gate's term sets) counts them by.
    pub fn memory_usage(&self) -> usize {
        let keys = self.keys.capacity() * std::mem::size_of::<String>() + self.keys.iter().map(String::capacity).sum::<usize>();
        self.automaton.as_ref().map_or(0, Automaton::memory_usage) + keys
    }

    /// Non-overlapping matches `(start, end, key_index)` in scan order, byte
    /// offsets into `text`.
    pub fn find_all(&self, text: &str) -> Vec<(usize, usize, usize)> {
        self.find_in(text, 0, text.len())
    }

    /// Like [`find_all`](Self::find_all) but restricted to `text[from..to]`.
    /// Boundaries are still judged against the full `text`, so a match at the
    /// edge of the window sees the real neighbouring characters.
    pub fn find_in(&self, text: &str, from: usize, to: usize) -> Vec<(usize, usize, usize)> {
        self.find_in_with(text, from, to, |_, _| false)
    }

    /// [`find_all`](Self::find_all), with a boundary also wherever `edge(at, before)` says: at the
    /// start of an occurrence (`before`: the character before `at`), or at its end.
    pub(crate) fn find_all_with(&self, text: &str, edge: impl Fn(usize, bool) -> bool) -> Vec<(usize, usize, usize)> {
        self.find_in_with(text, 0, text.len(), edge)
    }

    fn find_in_with(&self, text: &str, from: usize, to: usize, edge: impl Fn(usize, bool) -> bool) -> Vec<(usize, usize, usize)> {
        let Some(automaton) = &self.automaton else {
            return Vec::new();
        };
        let window = &text[from..to];
        // Every candidate occurrence that satisfies the boundary rule.
        let mut candidates: Vec<(usize, usize, usize)> = Vec::new();
        automaton.overlapping(window, |start, end, idx| {
            let (start, end) = (from + start, from + end);
            if self.bounded_with(text, start, end, idx, &edge) {
                candidates.push((start, end, idx));
            }
            true
        });
        // Scan order: leftmost first, longest first at the same position.
        candidates.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
        let mut out = Vec::new();
        let mut cursor = from;
        for (start, end, idx) in candidates {
            if start >= cursor {
                out.push((start, end, idx));
                cursor = end;
            }
        }
        out
    }

    /// Every occurrence `(start, end, key_index)` that satisfies the
    /// boundary rule, overlapping ones included, less those an earlier one
    /// contains: sorted by start, each reaches past the end of every one
    /// before it (at one start, the longest). So the union of the spans is
    /// the union of every boundary-valid occurrence, and an occurrence
    /// overlapping another is never left out. The search reads at most
    /// `budget` occurrences, boundary-valid or not; past that, `None`.
    pub fn find_overlapping(&self, text: &str, budget: usize) -> Option<Vec<(usize, usize, usize)>> {
        self.find_overlapping_with(text, budget, |_, _| false)
    }

    /// [`find_overlapping`](Self::find_overlapping), with a boundary also wherever `edge(at, before)`
    /// says (as [`find_all_with`](Self::find_all_with)).
    pub(crate) fn find_overlapping_with(&self, text: &str, budget: usize, edge: impl Fn(usize, bool) -> bool) -> Option<Vec<(usize, usize, usize)>> {
        let Some(automaton) = &self.automaton else {
            return Some(Vec::new());
        };
        let mut found = Vec::new();
        let mut left = budget;
        let mut within = true;
        automaton.overlapping(text, |start, end, idx| {
            within = left > 0;
            left = left.saturating_sub(1);
            if within && self.bounded_with(text, start, end, idx, &edge) {
                found.push((start, end, idx));
            }
            within
        });
        if !within {
            return None;
        }
        found.sort_unstable_by(|a, b| a.0.cmp(&b.0).then(b.1.cmp(&a.1)));
        let mut reach = 0;
        found.retain(|&(_, end, _)| {
            let past = end > reach;
            reach = reach.max(end);
            past
        });
        Some(found)
    }

    /// The boundary rule for key `idx` at `text[start..end]`, with a boundary also wherever `edge`
    /// says.
    fn bounded_with(&self, text: &str, start: usize, end: usize, idx: usize, edge: &impl Fn(usize, bool) -> bool) -> bool {
        let key = &self.keys[idx];
        let word = |c: Option<char>| c.is_some_and(is_word_char);
        let left_ok = !word(key.chars().next()) || begins_word(text, start) || edge(start, true);
        let right_ok = !word(key.chars().next_back()) || ends_word(text, end) || edge(end, false);
        left_ok && right_ok
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Any keys and any text: both automata find the same.
    #[test]
    fn the_plain_automaton_finds_what_the_library_finds() {
        let mut seed = 5u64;
        let mut pick = |n: usize| {
            seed ^= seed << 13;
            seed ^= seed >> 7;
            seed ^= seed << 17;
            (seed >> 16) as usize % n
        };
        let mut found = 0;
        for round in 0..20_000 {
            let letters = 1 + pick(3);
            let mut word = |most: usize| -> String { (0..1 + pick(most)).map(|_| ['a', 'b', '\u{e9}'][pick(letters)]).collect() };
            let mut keys: Vec<String> = (0..1 + round % 7).map(|_| word(8)).collect();
            keys.sort_unstable();
            keys.dedup();
            let text = word(40);
            let library = AhoCorasick::builder().match_kind(MatchKind::Standard).build(&keys).unwrap();
            let all = |automaton: &Automaton| {
                let mut all = Vec::new();
                automaton.overlapping(&text, |start, end, key| {
                    all.push((start, end, key));
                    true
                });
                all.sort_unstable();
                all
            };
            let plain = all(&Automaton::Plain(Plain::new(&keys)));
            assert_eq!(plain, all(&Automaton::Library(library)), "{keys:?} in {text:?}");
            found += plain.len();
        }
        assert!(found > 100_000, "{found}");
    }

    #[test]
    fn find_overlapping_keeps_each_occurrence_no_earlier_one_contains() {
        let scanner = Scanner::new(["Acme Corp", "Corp Labs", "Acme", "Labs", "Acme Corpus"]);
        let text = "Acme Corp Labs";
        let found = |budget| scanner.find_overlapping(text, budget).map(|f| f.iter().map(|&(a, b, _)| &text[a..b]).collect::<Vec<_>>());
        assert_eq!(found(4), Some(vec!["Acme Corp", "Corp Labs"]));
        // Four occurrences are read (the boundary rule refuses none here): a budget of three is passed.
        assert_eq!(found(3), None);
    }

    fn found<'a>(scanner: &'a Scanner, text: &str) -> Vec<&'a str> {
        scanner
            .find_all(text)
            .into_iter()
            .map(|(_, _, i)| scanner.keys()[i].as_str())
            .collect()
    }

    /// The automaton for a short scan is the non-contiguous NFA, for a longer one the contiguous NFA, and
    /// both find the same occurrences.
    #[test]
    fn the_automaton_for_a_scan_depends_on_its_length_and_not_its_matches() {
        let keys = ["Acme Corp", "Corp Labs", "Acme", "Labs", "Acme Corpus", "a", "ab", "b a", "SECRET_1", "東京"];
        let short = Scanner::new_nfa_for(keys, SHORT_SCAN - 1);
        let long = Scanner::new_nfa_for(keys, SHORT_SCAN);
        let kind = |scanner: &Scanner| match scanner.automaton.as_ref().unwrap() {
            Automaton::Library(library) => Some(library.kind()),
            Automaton::Plain(_) => None,
        };
        assert_eq!(kind(&short), Some(AhoCorasickKind::NoncontiguousNFA));
        assert_eq!(kind(&long), Some(AhoCorasickKind::ContiguousNFA));
        assert_eq!(kind(&Scanner::new_nfa(["ab".repeat(LARGE / 2)])), None);
        let mut text = String::new();
        for i in 0..400 {
            text.push_str(["Acme Corp Labs ", "ab a b ", "SECRET_1x ", "東京で ", "Acme Corpus\u{200B}", "b ab a"][i * 7 % 6]);
        }
        let edge = |at: usize, _: bool| at.is_multiple_of(5);
        assert_eq!(short.find_all_with(&text, edge), long.find_all_with(&text, edge));
        assert_eq!(short.find_overlapping_with(&text, usize::MAX, edge), long.find_overlapping_with(&text, usize::MAX, edge));
        assert!(!short.find_all(&text).is_empty());
    }

    #[test]
    fn boundary_rule_matches_the_aam_scan() {
        let s = Scanner::new(["SECRET_1", "Ann"]);
        assert_eq!(found(&s, "SECRET_10 XSECRET_1 SECRET_1A"), Vec::<&str>::new());
        assert_eq!(found(&s, "Annie and Ann"), vec!["Ann"]);
        assert_eq!(found(&s, "(SECRET_1)"), vec!["SECRET_1"]);
    }

    #[test]
    fn every_letter_of_a_spaced_script_is_a_word_character() {
        // "René" inside "Renée" or "André" inside "Andrés" is another word, as "Ann"
        // inside "Annie" is.
        let s = Scanner::new(["René", "André", "Ann", "Иван"]);
        assert_eq!(found(&s, "Bonjour René, Renée a appelé."), vec!["René"]);
        assert_eq!(found(&s, "Hola André, ¿viste a Andrés y a Andréa?"), vec!["André"]);
        assert_eq!(found(&s, "Anné, Ann"), vec!["Ann"]);
        assert_eq!(found(&s, "Иванов и Иван"), vec!["Иван"]);
        // Scripts written without spaces between words have no word boundary to judge.
        let cjk = Scanner::new(["東京支店", "서울"]);
        assert_eq!(found(&cjk, "東京支店で会議、서울에서"), vec!["東京支店", "서울"]);
    }

    #[test]
    fn letters_of_scripts_with_glued_prefixes_keep_no_boundary() {
        // Hebrew and Arabic glue prepositions and conjunctions to the next
        // word ("לתל אביב" = to Tel Aviv, "ومحمد" = and Muhammad), as Amharic does ("በአዲስ አበባ").
        // A custom term behind one is still the term: found, so it is obfuscated, not leaked.
        let s = Scanner::new(["תל אביב", "محمد", "አዲስ አበባ"]);
        assert_eq!(found(&s, "לתל אביב ובתל אביב, ومحمد و محمد"), vec!["תל אביב", "תל אביב", "محمد", "محمد"]);
        assert_eq!(found(&s, "ከአዲስ አበባ ወደ አዲስ አበባ"), vec!["አዲስ አበባ", "አዲስ አበባ"]);
        // Presentation forms too.
        let s = Scanner::new(["\u{FEE3}\u{FEA4}\u{FEE4}\u{FEAA}"]);
        assert_eq!(found(&s, "\u{FEED}\u{FEE3}\u{FEA4}\u{FEE4}\u{FEAA}").len(), 1);
    }

    #[test]
    fn letters_of_scripts_written_without_spaces_keep_no_boundary() {
        // Javanese, Tai Tham, New Tai Lue and Tangut are written without spaces between words,
        // like Thai: a term inside a run of text is found.
        let s = Scanner::new(["ꦗꦏꦂꦠ", "ᨩᩮ᩠ᨿᨦ", "ᦵᦋᧂ", "\u{17001}\u{17002}"]);
        assert_eq!(found(&s, "ꦲꦶꦁꦗꦏꦂꦠꦲꦶ").len(), 1);
        assert_eq!(found(&s, "ᨾᩱ᩠ᨿᨩᩮ᩠ᨿᨦᨾᩱ᩠ᨿ").len(), 1);
        assert_eq!(found(&s, "ᦟᦲᦵᦋᧂᦟᦲ").len(), 1);
        assert_eq!(found(&s, "\u{17000}\u{17001}\u{17002}\u{17003}").len(), 1);
        // Conjoining Hangul Jamo (decomposed Korean) like precomposed Hangul: particles glued.
        let s = Scanner::new(["\u{1109}\u{1165}\u{110B}\u{116E}\u{11AF}"]);
        assert_eq!(found(&s, "\u{1109}\u{1165}\u{110B}\u{116E}\u{11AF}\u{110B}\u{1166}").len(), 1);
    }

    #[test]
    fn longest_key_wins_at_a_position() {
        let s = Scanner::new(["Project", "Project Falcon"]);
        assert_eq!(found(&s, "see Project Falcon now"), vec!["Project Falcon"]);
    }

    #[test]
    fn non_word_edges_need_no_boundary() {
        let s = Scanner::new(["-x-"]);
        assert_eq!(found(&s, "a-x-b"), vec!["-x-"]);
    }

    #[test]
    fn a_failed_boundary_lets_a_shorter_key_match() {
        // "Acme Corp" is followed by a word char; "Acme" is not.
        let s = Scanner::new(["Acme Corpx", "Acme"]);
        assert_eq!(found(&s, "Acme Corp"), vec!["Acme"]);
    }

    #[test]
    fn find_in_judges_boundaries_against_the_whole_text() {
        let s = Scanner::new(["Ann"]);
        let text = "xAnn Ann";
        assert!(s.find_in(text, 1, 4).is_empty());
        assert_eq!(s.find_in(text, 4, 8), vec![(5, 8, 0)]);
    }
}

/// The word-character table's generator and its check. The table is generated
/// once from the Unicode version it states: `char::is_alphanumeric` of a
/// toolchain with that version, minus [`NO_BOUNDARY`]. On a toolchain with
/// another Unicode version the check is skipped (the committed table stays
/// the rule); `UPDATE_WORD_CHARS=1` rewrites the three generated files.
#[cfg(test)]
mod word_char_table {
    use super::*;
    use std::fmt::Write;
    use std::path::PathBuf;

    /// Scripts whose letters keep no word boundary, with why.
    pub(super) const NO_BOUNDARY: &[(u32, u32, &str)] = &[
        // Scripts with glued prefixes (prepositions, conjunctions, articles written on the next
        // word: Hebrew "לתל אביב", Arabic "ومحمد", Amharic "በአዲስ አበባ"). A term behind one is
        // the term; over-obfuscating it is safe, leaking it is not.
        (0x03E2, 0x03EF, "Coptic letters in the Greek block: glued articles and prepositions"),
        (0x0590, 0x08FF, "Hebrew, Arabic, Syriac, Thaana, NKo, Samaritan, Mandaic and their supplements: glued prefixes"),
        (0x0E00, 0x0FFF, "Thai, Lao, Tibetan: written without spaces"),
        (0x1000, 0x109F, "Myanmar: written without spaces"),
        (0x1100, 0x11FF, "Hangul Jamo (decomposed Korean): particles glued, as precomposed Hangul"),
        (0x1200, 0x139F, "Ethiopic and its supplement: glued prepositions (Amharic, Tigrinya)"),
        (0x1780, 0x17FF, "Khmer: written without spaces"),
        (0x1950, 0x19DF, "Tai Le, New Tai Lue: written without spaces"),
        (0x1A00, 0x1AAF, "Buginese, Tai Tham: written without spaces"),
        (0x1B00, 0x1BFF, "Balinese, Sundanese, Batak: traditionally written without spaces"),
        (0x1CC0, 0x1CCF, "Sundanese supplement"),
        (0x2C80, 0x2CFF, "Coptic: glued articles and prepositions"),
        (0x2D80, 0x2DDF, "Ethiopic extended"),
        (0x2E80, 0xA4CF, "CJK radicals, kana, Bopomofo, Hangul compatibility, CJK, Yi: without spaces"),
        (0xA930, 0xA95F, "Rejang: traditionally written without spaces"),
        (0xA960, 0xA97F, "Hangul Jamo extended A: particles glued"),
        (0xA980, 0xA9FF, "Javanese, Myanmar extended B: written without spaces"),
        (0xAA00, 0xAADF, "Cham, Myanmar extended A, Tai Viet: written without spaces"),
        (0xAB00, 0xAB2F, "Ethiopic extended A"),
        (0xAC00, 0xD7FF, "Hangul syllables and Jamo extended B: particles glued"),
        (0xF900, 0xFAFF, "CJK compatibility ideographs"),
        (0xFB1D, 0xFDFF, "Hebrew and Arabic presentation forms A: glued prefixes"),
        (0xFE70, 0xFEFF, "Arabic presentation forms B: glued prefixes"),
        (0xFF66, 0xFFDC, "half-width kana and Hangul"),
        (0x10380, 0x1039F, "Ugaritic: Semitic, glued prefixes"),
        (0x10840, 0x108FF, "Imperial Aramaic, Palmyrene, Nabataean, Hatran: Semitic, glued prefixes"),
        (0x10900, 0x1091F, "Phoenician: Semitic, glued prefixes"),
        (0x10A60, 0x10A9F, "Old South and Old North Arabian: Semitic, glued prefixes"),
        (0x10EC0, 0x10EFF, "Arabic extended C: glued prefixes"),
        (0x10FE0, 0x10FFF, "Elymaic: Aramaic, glued prefixes"),
        (0x11700, 0x1174F, "Ahom: Tai, written without spaces"),
        (0x116D0, 0x116FF, "Myanmar extended C: written without spaces"),
        (0x11EE0, 0x11EFF, "Makasar: written without spaces"),
        (0x11F00, 0x11F5F, "Kawi: written without spaces"),
        (0x16FE0, 0x16FFF, "ideographic symbols (Tangut, Nushu, Old Chinese marks)"),
        (0x17000, 0x18D7F, "Tangut, its components and supplement, Khitan small script: without spaces"),
        (0x1AFF0, 0x1AFFF, "kana extended B"),
        (0x1B000, 0x1B2FF, "kana supplement and extensions, Nushu"),
        (0x1E7E0, 0x1E7FF, "Ethiopic extended B"),
        (0x1EE00, 0x1EEFF, "Arabic mathematical alphabetic symbols"),
        (0x20000, 0x3FFFF, "CJK extensions"),
    ];

    fn generated() -> Vec<(u32, u32)> {
        let mut ranges: Vec<(u32, u32)> = Vec::new();
        for c in (0..=0x10FFFFu32).filter_map(char::from_u32) {
            let u = c as u32;
            let word = if c.is_ascii() {
                c.is_ascii_alphanumeric() || c == '_'
            } else {
                c.is_alphanumeric() && !NO_BOUNDARY.iter().any(|&(a, b, _)| (a..=b).contains(&u))
            };
            if !word {
                continue;
            }
            match ranges.last_mut() {
                Some(last) if last.1 + 1 == u => last.1 = u,
                _ => ranges.push((u, u)),
            }
        }
        ranges
    }

    fn rust_module(ranges: &[(u32, u32)], version: &str) -> String {
        let mut out = String::new();
        out.push_str("//! Generated by `UPDATE_WORD_CHARS=1 cargo test -p gate-core word_char_table` (src/scan.rs)\n");
        let _ = writeln!(out, "//! from Unicode {version}. Do not edit: the word characters of the boundary rule, as inclusive");
        out.push_str("//! ranges (`conformance/aam/word_chars.json` holds the same ranges as scalar values). No word\n");
        out.push_str("//! character lies beyond plane 1 (CJK extensions keep no boundary).\n\n");
        out.push_str("/// The Unicode version the table was generated from.\n");
        let _ = writeln!(out, "pub const WORD_CHAR_UNICODE_VERSION: &str = \"{version}\";\n");
        assert!(ranges.iter().all(|&(a, b)| a >> 16 == b >> 16 && b < 0x20000), "every range within the BMP or plane 1");
        for (name, plane) in [("WORD_CHAR_BMP", 0), ("WORD_CHAR_PLANE_1", 1)] {
            let _ = writeln!(out, "/// Word characters of plane {plane}, as inclusive ranges of the low 16 bits; sorted, disjoint.");
            let _ = writeln!(out, "pub(crate) const {name}: &[(u16, u16)] = &[");
            for (a, b) in ranges.iter().filter(|(a, _)| a >> 16 == plane) {
                let _ = writeln!(out, "    (0x{:04X}, 0x{:04X}),", a & 0xFFFF, b & 0xFFFF);
            }
            out.push_str("];\n");
        }
        out
    }

    fn json(ranges: &[(u32, u32)], version: &str) -> String {
        let mut out = String::from("{\n");
        out.push_str("  \"description\": \"The AAM boundary rule's word characters (docs/aam-plugin.md §4.2): '_' and every letter or digit of a script written with spaces (Rust char::is_alphanumeric at unicode_version), minus the scripts that keep no word boundary — written without spaces (Thai, Lao, Tibetan, Myanmar, Khmer, CJK, kana, Bopomofo, Hangul, Yi …) or with glued prefixes (see NO_BOUNDARY in apps/gate/gate-core/src/scan.rs). Inclusive ranges of Unicode scalar values. Generated with gate-core's table (src/word_chars.rs) by UPDATE_WORD_CHARS=1 cargo test -p gate-core word_char_table; every AAM port reads or checks these ranges.\",\n");
        let _ = writeln!(out, "  \"unicode_version\": \"{version}\",");
        out.push_str("  \"ranges\": [\n");
        let lines: Vec<String> = ranges.iter().map(|(a, b)| format!("    [{a}, {b}]")).collect();
        out.push_str(&lines.join(",\n"));
        out.push_str("\n  ]\n}\n");
        out
    }

    fn ts_module(ranges: &[(u32, u32)], version: &str) -> String {
        let mut out = String::new();
        out.push_str("// Generated by `UPDATE_WORD_CHARS=1 cargo test -p gate-core word_char_table`\n");
        let _ = writeln!(out, "// (apps/gate/gate-core/src/scan.rs) from Unicode {version}. Do not edit: the word characters of");
        out.push_str("// the AAM boundary rule (docs/aam-plugin.md §4.2), gate-core's table, as inclusive ranges of\n");
        out.push_str("// scalar values in hex (`start-end`, space-separated).\n\n");
        let _ = writeln!(out, "export const WORD_CHAR_UNICODE_VERSION = '{version}';\n");
        let hex: Vec<String> = ranges.iter().map(|(a, b)| format!("{a:x}-{b:x}")).collect();
        let _ = writeln!(out, "export const WORD_CHAR_RANGES_HEX =\n  '{}';", hex.join(" "));
        out
    }

    #[test]
    fn the_committed_table_is_sorted_and_disjoint() {
        let ranges = word_char_ranges();
        assert!(ranges.windows(2).all(|w| w[0].1 + 1 < w[1].0));
        assert!(ranges.iter().all(|(a, b)| a <= b && *b <= 0x10FFFF));
        let mut k = 0;
        for c in (0..=0x10FFFFu32).filter_map(char::from_u32) {
            let u = c as u32;
            while k < ranges.len() && ranges[k].1 < u {
                k += 1;
            }
            assert_eq!(is_word_char(c), k < ranges.len() && ranges[k].0 <= u, "U+{u:04X}");
        }
        for c in ['A', 'z', '0', '_', 'é', 'И'] {
            assert!(is_word_char(c), "{c}");
        }
        for c in [' ', '-', '東', 'ก', '«', '\u{a0}'] {
            assert!(!is_word_char(c), "{c:?}");
        }
    }

    #[test]
    fn the_committed_table_is_generated_from_its_rule() {
        let (major, minor, update) = char::UNICODE_VERSION;
        let version = format!("{major}.{minor}.{update}");
        if version != WORD_CHAR_UNICODE_VERSION {
            eprintln!("word_char_table: this toolchain has Unicode {version}, the table {WORD_CHAR_UNICODE_VERSION}: not regenerated");
            return;
        }
        let ranges = generated();
        let root = PathBuf::from(env!("CARGO_MANIFEST_DIR"));
        let files = [
            (root.join("src/word_chars.rs"), rust_module(&ranges, &version)),
            (root.join("../../../conformance/aam/word_chars.json"), json(&ranges, &version)),
            (root.join("../../../packages/aam/src/word-chars.ts"), ts_module(&ranges, &version)),
        ];
        if std::env::var("UPDATE_WORD_CHARS").is_ok_and(|v| v == "1") {
            for (path, text) in &files {
                std::fs::write(path, text).unwrap();
            }
        }
        assert!(
            ranges == word_char_ranges(),
            "src/word_chars.rs is stale: run UPDATE_WORD_CHARS=1 cargo test -p gate-core word_char_table"
        );
        // The ports' copies, where this checkout has them (the gate's image builds gate-core alone).
        for (path, text) in &files[1..] {
            if let Ok(committed) = std::fs::read_to_string(path) {
                assert!(&committed == text, "{} is stale: run UPDATE_WORD_CHARS=1 cargo test -p gate-core word_char_table", path.display());
            }
        }
    }
}
