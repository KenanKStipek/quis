//! The member categories of a map entry (docs/aam-plugin.md §4.5).
//! Overlapping sensitive matches are replaced as one union, named by its
//! highest-priority member, but a union is restored into tool-call arguments
//! only if every member's category allows it, and taint withholds it if any
//! member is a SECRET. A local entry's members are the ones gate-core reports
//! for its placeholder ([`beyond_own`]). A hosted entry's come from the hosted
//! verdict that made it ([`members`]): the sensitive signals on its span, its
//! terms of unknown category. Category names only, never an original: held in
//! memory beside the session's map, never stored, logged or sent.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::pipeline::ToolCallRestore;

/// Placeholder → the categories of its members beyond its own.
pub type Members = BTreeMap<String, BTreeSet<String>>;

/// The categories of gate-core's built-in detectors: every other category is
/// a custom term's.
pub const BUILT_IN_CATEGORIES: &[&str] = &gate_core::BUILT_IN_CATEGORIES;

/// The member category of a custom term whose category can't be told here:
/// a hosted one (`sensitive.custom_term` from the hosted gate: the account's
/// term is the gate's), or a local one matched in another spelling than its
/// value (full-width, split by an invisible: the engine matches the normalized
/// text). It takes the most restrictive of every mode configured for a category
/// that is not built-in and `restore.tool_calls`. Not a category name.
pub const UNKNOWN_TERM: &str = "?term";

/// A built-in sensitive signal's category (`sensitive.secret.openai_key` →
/// SECRET).
pub fn signal_category(name: &str) -> Option<&'static str> {
    if name == "sensitive.secret" || name.starts_with("sensitive.secret.") {
        return Some("SECRET");
    }
    match name {
        "sensitive.email" => Some("EMAIL"),
        "sensitive.phone" => Some("PHONE"),
        "sensitive.card" => Some("CARD"),
        "sensitive.iban" => Some("IBAN"),
        "sensitive.ssn" => Some("SSN"),
        "sensitive.bank_account" => Some("ACCOUNT"),
        "sensitive.routing_number" => Some("ROUTING"),
        "sensitive.passport" => Some("PASSPORT"),
        "sensitive.driver_license" => Some("LICENSE"),
        "sensitive.tax_id" => Some("TAXID"),
        "sensitive.date_of_birth" => Some("DOB"),
        "sensitive.medical_record" => Some("RECORD"),
        "sensitive.national_id" => Some("NATIONALID"),
        "sensitive.person" => Some("PERSON"),
        _ => None,
    }
}

/// The member categories a span can carry, as bits: the built-ins', then [`UNKNOWN_TERM`].
const SPAN_CATEGORIES: [&str; 16] = [
    "SECRET", "EMAIL", "PHONE", "CARD", "IBAN", "SSN", "ACCOUNT", "ROUTING", "PASSPORT", "LICENSE", "TAXID", "DOB", "RECORD", "NATIONALID", "PERSON", UNKNOWN_TERM,
];

/// The span texts the "lies in the original" search compiles, in bytes, at most this many per byte
/// of the judged text plus [`SPAN_TEXT_BASE`]. Honest verdicts give disjoint union spans, well
/// within it; past it (a hostile hosted answer's nested spans) every entry takes every category of
/// a span no longer than its original, which only restricts more.
const SPAN_TEXT_PER_BYTE: usize = 8;
const SPAN_TEXT_BASE: usize = 4096;

/// The members gate-core reports for each placeholder (`Verdict::members`: every member's category,
/// its own included) as a judgment keeps them: beyond the placeholder's own category, where it has
/// any.
pub fn beyond_own(reported: BTreeMap<String, Vec<String>>) -> Members {
    reported
        .into_iter()
        .filter_map(|(placeholder, categories)| {
            let own = crate::scan::placeholder_parts(&placeholder).map(|(c, _)| c);
            let rest: BTreeSet<String> = categories.into_iter().filter(|c| Some(c.as_str()) != own).collect();
            (!rest.is_empty()).then_some((placeholder, rest))
        })
        .collect()
}

/// The members of each entry of `map` (placeholder → original) beyond its own
/// category, where it has any, that `signals` (name, UTF-8 byte span into
/// `text`, the text the verdict judged) found: every sensitive signal whose
/// span holds the entry's original or lies inside it, and every custom term
/// (value, category) of `terms` whose value occurs in the original, else, for a
/// `sensitive.custom_term` signal on it, [`UNKNOWN_TERM`]. `hosted`: the verdict
/// is the hosted gate's, whose custom terms are its own.
///
/// In time linear in the text, the originals and the terms (plus the members found), never by
/// comparing every entry with every signal: one automaton over the originals and the span texts
/// reads each category's merged spans (overlapping spans of one category joined: the span holds the
/// original) and each original (the span lies in it), and one over the term values reads each
/// original. Merging can only find more members than the spans one by one, which only restricts
/// more.
pub fn members<'a>(
    text: &str,
    signals: impl IntoIterator<Item = (&'a str, Option<(usize, usize)>)>,
    map: &BTreeMap<String, String>,
    terms: &[(&str, &str)],
    hosted: bool,
) -> Members {
    if map.is_empty() {
        return Members::new();
    }
    let Over { index, originals, found } = signals_over(text, signals, map);
    // The local terms whose value occurs in each original, by one automaton over the values.
    let mut named: Vec<BTreeSet<String>> = vec![BTreeSet::new(); originals.len()];
    let values: Vec<&(&str, &str)> = terms.iter().filter(|(value, _)| !value.is_empty()).collect();
    if !values.is_empty() {
        let (mut automaton, nodes) = Substrings::new(values.iter().map(|(value, _)| value.as_bytes()));
        let mut node_categories: HashMap<u32, Vec<String>> = HashMap::new();
        for (&node, (_, category)) in nodes.iter().zip(&values) {
            node_categories.entry(node).or_default().push(gate_core::placeholder_category(category));
        }
        for (i, original) in originals.iter().enumerate() {
            automaton.begin();
            automaton.scan(original.as_bytes(), |node| {
                if let Some(categories) = node_categories.get(&node) {
                    named[i].extend(categories.iter().cloned());
                }
            });
        }
    }
    let mut out = Members::new();
    for (placeholder, original) in map {
        let i = index[original.as_str()];
        let mut categories: BTreeSet<String> =
            SPAN_CATEGORIES.iter().enumerate().filter(|(bit, _)| found[i] & (1 << bit) != 0).map(|(_, c)| c.to_string()).collect();
        // A local term found by its value is its category; a term signal no value explains (or the
        // hosted gate's) stays unknown, and so does one on an original the engine matched in another
        // form: there another term may have matched in another spelling than its value.
        if !named[i].is_empty() {
            categories.extend(named[i].iter().cloned());
            if !hosted && in_term_form(original) {
                categories.remove(UNKNOWN_TERM);
            }
        }
        if let Some((own, _)) = crate::scan::placeholder_parts(placeholder) {
            categories.remove(own);
        }
        if !categories.is_empty() {
            out.insert(placeholder.clone(), categories);
        }
    }
    out
}

/// The placeholders of `map` that stand for an own word (a custom term, the person's or their team's) and for nothing else
/// that would name them so. They are counted as own words, whatever category the list files them under (whoever writes the
/// list could else learn from the counts who uses a word). `signals`: those of the verdict on `text`, without those that are
/// off; one without a span may lie over any of them.
///
/// Where the word stands decides, not what else in the text holds it: `jane`, filed under EMAIL, is an own word beside
/// `jane@example.com`. So first come the signals whose span is the original: one of the placeholder's own category, then
/// a term's. An original that is no span (one that grew over the rest of a word) goes by those that lie over it.
pub fn own_words<'a>(text: &str, signals: impl IntoIterator<Item = (&'a str, Option<(usize, usize)>)>, map: &BTreeMap<String, String>) -> BTreeSet<String> {
    const TERM: &str = "sensitive.custom_term";
    let signals: Vec<(&str, Option<(usize, usize)>)> = signals.into_iter().collect();
    if map.is_empty() || !signals.iter().any(|(name, _)| *name == TERM) {
        return BTreeSet::new();
    }
    let category_of = |name: &str| if name == TERM { Some(UNKNOWN_TERM) } else { signal_category(name) };
    let anywhere: Vec<&str> = signals.iter().filter(|(_, span)| span.is_none()).filter_map(|(name, _)| signal_category(name)).collect();
    let exact: HashSet<(&str, &str)> = signals.iter().filter_map(|&(name, span)| Some((category_of(name)?, span.and_then(|(a, b)| text.get(a..b))?.trim_matches(removed_before_matching)))).collect();
    let Over { index, found, .. } = signals_over(text, signals.iter().copied(), map);
    let lies_over = |category: &str, original: &str| SPAN_CATEGORIES.iter().position(|&c| c == category).is_some_and(|bit| found[index[original]] & (1 << bit) != 0);
    let is_own = |placeholder: &str, original: &str| {
        let category = crate::scan::placeholder_parts(placeholder).map_or("", |(category, _)| category);
        let is = |category| exact.contains(&(category, original.trim_matches(removed_before_matching)));
        match () {
            _ if anywhere.contains(&category) || is(category) => false,
            _ if is(UNKNOWN_TERM) => true,
            // An attack's phrase and a name give theirs to nothing that a word lies in: it was filed under them.
            _ if [gate_core::FLAGGED, "PERSON"].contains(&category) => lies_over(UNKNOWN_TERM, original),
            _ => !lies_over(category, original),
        }
    };
    map.iter().filter(|(placeholder, original)| is_own(placeholder, original)).map(|(placeholder, _)| placeholder.clone()).collect()
}

/// The distinct originals of a map, each with the span categories found over it (bits of [`SPAN_CATEGORIES`]).
struct Over<'m> {
    index: HashMap<&'m str, usize>,
    originals: Vec<&'m str>,
    found: Vec<u16>,
}

/// What `signals` say about the originals of `map`: see [`members`].
fn signals_over<'a, 'm>(text: &str, signals: impl IntoIterator<Item = (&'a str, Option<(usize, usize)>)>, map: &'m BTreeMap<String, String>) -> Over<'m> {
    // Each category's spans (bit i: SPAN_CATEGORIES[i]).
    let mut spans: Vec<(usize, usize, u16)> = Vec::new();
    for (name, span) in signals {
        let Some((a, b)) = span else { continue };
        let category = match name {
            "sensitive.custom_term" => Some(UNKNOWN_TERM),
            _ => signal_category(name),
        };
        let Some(bit) = category.and_then(|c| SPAN_CATEGORIES.iter().position(|&k| k == c)) else { continue };
        if a < b && text.get(a..b).is_some() {
            spans.push((a, b, 1 << bit));
        }
    }
    let present = spans.iter().fold(0u16, |m, s| m | s.2);
    // The distinct originals, each with the span categories found for it.
    let mut index: HashMap<&str, usize> = HashMap::new();
    let mut originals: Vec<&str> = Vec::new();
    for original in map.values() {
        index.entry(original.as_str()).or_insert_with(|| {
            originals.push(original.as_str());
            originals.len() - 1
        });
    }
    let mut found = vec![0u16; originals.len()];
    if present != 0 {
        // The span texts no longer than the longest original (only those can lie in one), within
        // their budget (the distinct spans' bytes); past it, every category of a span no longer
        // than an original is its member.
        let longest = originals.iter().map(|o| o.len()).max().unwrap_or(0);
        let fits: Vec<(usize, usize, u16)> = spans.iter().copied().filter(|s| s.1 - s.0 <= longest).collect();
        let distinct: HashSet<(usize, usize)> = fits.iter().map(|s| (s.0, s.1)).collect();
        let size = distinct.iter().fold(0usize, |n, s| n.saturating_add(s.1 - s.0));
        let mut texts: Vec<(&str, u16)> = Vec::new();
        if size <= SPAN_TEXT_PER_BYTE.saturating_mul(text.len()).saturating_add(SPAN_TEXT_BASE) {
            let mut at: HashMap<&str, usize> = HashMap::new();
            for &(a, b, bits) in &fits {
                let k = *at.entry(&text[a..b]).or_insert_with(|| {
                    texts.push((&text[a..b], 0));
                    texts.len() - 1
                });
                texts[k].1 |= bits;
            }
        } else {
            let mut shortest = [usize::MAX; SPAN_CATEGORIES.len()];
            for &(a, b, bits) in &fits {
                let bit = bits.trailing_zeros() as usize;
                shortest[bit] = shortest[bit].min(b - a);
            }
            for (i, original) in originals.iter().enumerate() {
                for (bit, &len) in shortest.iter().enumerate() {
                    if len <= original.len() {
                        found[i] |= 1 << bit;
                    }
                }
            }
        }
        // One automaton over the originals and those span texts.
        let (mut automaton, nodes) = Substrings::new(originals.iter().map(|o| o.as_bytes()).chain(texts.iter().map(|t| t.0.as_bytes())));
        let mut text_bits = vec![0u16; automaton.len()];
        for (&node, &(_, bits)) in nodes[originals.len()..].iter().zip(&texts) {
            text_bits[node as usize] |= bits;
        }
        // The span holds the original: each category's merged spans, read by the automaton (an
        // empty original lies in every span).
        let mut node_bits = vec![0u16; automaton.len()];
        for bit in 0..SPAN_CATEGORIES.len() {
            let mut own: Vec<(usize, usize)> = spans.iter().filter(|s| s.2 == 1 << bit).map(|s| (s.0, s.1)).collect();
            if own.is_empty() {
                continue;
            }
            own.sort_unstable();
            automaton.begin();
            let (mut from, mut to) = own[0];
            for &(a, b) in own.iter().skip(1).chain(std::iter::once(&(usize::MAX, usize::MAX))) {
                if a < to {
                    to = to.max(b);
                    continue;
                }
                automaton.scan(&text.as_bytes()[from..to], |node| node_bits[node as usize] |= 1 << bit);
                (from, to) = (a, b);
            }
        }
        // The span lies in the original: the span texts the automaton finds in each original.
        for (i, (original, &node)) in originals.iter().zip(&nodes).enumerate() {
            found[i] |= if original.is_empty() { present } else { node_bits[node as usize] };
            if !texts.is_empty() {
                automaton.begin();
                automaton.scan(original.as_bytes(), |k| found[i] |= text_bits[k as usize]);
            }
        }
    }
    Over { index, originals, found }
}

/// Whether `original` is already in the form gate-core matches custom terms in: NFKC leaves it
/// unchanged and it holds no character the engine removes first (gate-core's `normalize::is_invisible`:
/// every default-ignorable code point and every invisible format character). Elsewhere a term may
/// have matched in another spelling than its value, so a term signal on it stays [`UNKNOWN_TERM`]
/// beside the terms found by their values. (Interim: gate-core is to report each placeholder's
/// member categories itself.)
fn in_term_form(original: &str) -> bool {
    original.is_ascii() || (!original.chars().any(removed_before_matching) && unicode_normalization::is_nfkc(original))
}

/// gate-core's `normalize::is_invisible` (Unicode 16): a Default_Ignorable_Code_Point or a format
/// character (Cf) other than the visible prepended concatenation marks.
fn removed_before_matching(c: char) -> bool {
    matches!(c as u32,
        0x00AD | 0x034F | 0x061C | 0x115F..=0x1160 | 0x17B4..=0x17B5 | 0x180B..=0x180F
        | 0x200B..=0x200F | 0x202A..=0x202E | 0x2060..=0x206F | 0x3164 | 0xFE00..=0xFE0F
        | 0xFEFF | 0xFFA0 | 0xFFF0..=0xFFFB | 0x13430..=0x1343F | 0x1BCA0..=0x1BCA3
        | 0x1D173..=0x1D17A | 0xE0000..=0xE0FFF)
}

/// No state.
const NONE: u32 = u32::MAX;

/// An Aho–Corasick automaton over bytes, with no boundary rule: which of its patterns occur in a
/// text, each reported once per [`begin`](Self::begin), in time linear in the text plus the
/// patterns reported.
struct Substrings {
    /// The root's transitions, by byte (0: none).
    root: [u32; 256],
    /// Each other state's first child, the next child of its parent, and the byte into it.
    first: Vec<u32>,
    sibling: Vec<u32>,
    byte: Vec<u8>,
    fail: Vec<u32>,
    /// Whether a pattern ends at each state.
    ends: Vec<bool>,
    /// The nearest state on each state's failure chain (itself excluded) where a pattern ends.
    out: Vec<u32>,
    /// The search each state was last reported in.
    seen: Vec<u32>,
    search: u32,
}

impl Substrings {
    /// The automaton, and the state each pattern ends at (the root for an empty one, which is
    /// never reported).
    fn new<'p>(patterns: impl Iterator<Item = &'p [u8]>) -> (Substrings, Vec<u32>) {
        let mut a = Substrings { root: [0; 256], first: vec![NONE], sibling: vec![NONE], byte: vec![0], fail: Vec::new(), ends: vec![false], out: Vec::new(), seen: Vec::new(), search: 0 };
        let mut nodes = Vec::new();
        for pattern in patterns {
            let mut state = 0u32;
            for &byte in pattern {
                let mut child = a.goto(state, byte);
                if child == 0 {
                    child = a.first.len() as u32;
                    a.first.push(NONE);
                    a.byte.push(byte);
                    a.ends.push(false);
                    if state == 0 {
                        a.root[byte as usize] = child;
                        a.sibling.push(NONE);
                    } else {
                        a.sibling.push(a.first[state as usize]);
                        a.first[state as usize] = child;
                    }
                }
                state = child;
            }
            if state != 0 {
                a.ends[state as usize] = true;
            }
            nodes.push(state);
        }
        let n = a.first.len();
        (a.fail, a.out, a.seen) = (vec![0; n], vec![NONE; n], vec![0; n]);
        let mut queue: Vec<u32> = a.root.iter().copied().filter(|&c| c != 0).collect();
        let mut head = 0;
        while let Some(&state) = queue.get(head) {
            head += 1;
            let mut child = a.first[state as usize];
            while child != NONE {
                let byte = a.byte[child as usize];
                let mut f = a.fail[state as usize];
                let mut target = a.goto(f, byte);
                while target == 0 && f != 0 {
                    f = a.fail[f as usize];
                    target = a.goto(f, byte);
                }
                a.fail[child as usize] = target;
                a.out[child as usize] = if a.ends[target as usize] { target } else { a.out[target as usize] };
                queue.push(child);
                child = a.sibling[child as usize];
            }
        }
        (a, nodes)
    }

    /// The state after `byte` from `state`, or 0 (no transition, or back to the root).
    fn goto(&self, state: u32, byte: u8) -> u32 {
        if state == 0 {
            return self.root[byte as usize];
        }
        let mut child = self.first[state as usize];
        while child != NONE {
            if self.byte[child as usize] == byte {
                return child;
            }
            child = self.sibling[child as usize];
        }
        0
    }

    fn len(&self) -> usize {
        self.first.len()
    }

    /// Start a search: each pattern's state is reported once until the next.
    fn begin(&mut self) {
        self.search += 1;
    }

    /// Report the end state of each pattern occurring in `text` (and not yet reported in this
    /// search). A state reported has had every state on its output chain reported too, so the walk
    /// stops at the first one seen.
    fn scan(&mut self, text: &[u8], mut report: impl FnMut(u32)) {
        let mut state = 0u32;
        for &byte in text {
            let mut next = self.goto(state, byte);
            while next == 0 && state != 0 {
                state = self.fail[state as usize];
                next = self.goto(state, byte);
            }
            state = next;
            let mut k = if self.ends[state as usize] { state } else { self.out[state as usize] };
            while k != NONE && self.seen[k as usize] != self.search {
                self.seen[k as usize] = self.search;
                report(k);
                k = self.out[k as usize];
            }
        }
    }
}

/// The tool-call restore mode of a member category: its own (`categories`,
/// else `tool_calls`); an unknown term's ([`UNKNOWN_TERM`]) is the most
/// restrictive of every mode configured for a category that is not built-in
/// and `tool_calls`: its category may be one not configured at all.
pub fn member_mode(category: &str, tool_calls: ToolCallRestore, categories: &BTreeMap<String, ToolCallRestore>) -> ToolCallRestore {
    if category != UNKNOWN_TERM {
        return categories.get(category).copied().unwrap_or(tool_calls);
    }
    let mut modes = categories.iter().filter(|(c, _)| !BUILT_IN_CATEGORIES.contains(&c.as_str())).map(|(_, m)| *m);
    if tool_calls == ToolCallRestore::ProseOnly || modes.any(|m| m == ToolCallRestore::ProseOnly) {
        ToolCallRestore::ProseOnly
    } else {
        ToolCallRestore::All
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    /// The members by comparing every entry with every signal and every term: what [`members`]
    /// must find, at least.
    fn by_comparison(text: &str, signals: &[(&str, Option<(usize, usize)>)], map: &BTreeMap<String, String>, terms: &[(&str, &str)], hosted: bool) -> Members {
        let mut spans: Vec<(&str, &str)> = Vec::new();
        for &(name, span) in signals {
            let Some((a, b)) = span else { continue };
            let category = match name {
                "sensitive.custom_term" => Some(UNKNOWN_TERM),
                _ => signal_category(name),
            };
            if let (Some(category), Some(under)) = (category, text.get(a..b).filter(|u| !u.is_empty())) {
                spans.push((category, under));
            }
        }
        let mut out = Members::new();
        for (placeholder, original) in map {
            let mut found: BTreeSet<String> = spans
                .iter()
                .filter(|(_, under)| under.contains(original.as_str()) || original.contains(under))
                .map(|(category, _)| category.to_string())
                .collect();
            let mut named = false;
            for (value, category) in terms {
                if !value.is_empty() && original.contains(value) {
                    found.insert(gate_core::placeholder_category(category));
                    named = true;
                }
            }
            if named && !hosted && in_term_form(original) {
                found.remove(UNKNOWN_TERM);
            }
            if let Some((own, _)) = crate::scan::placeholder_parts(placeholder) {
                found.remove(own);
            }
            if !found.is_empty() {
                out.insert(placeholder.clone(), found);
            }
        }
        out
    }

    struct Lcg(u64);

    impl Lcg {
        fn next(&mut self, n: usize) -> usize {
            self.0 = self.0.wrapping_mul(6364136223846793005).wrapping_add(1442695040888963407);
            (self.0 >> 33) as usize % n
        }
    }

    const NAMES: [&str; 10] =
        ["sensitive.email", "sensitive.phone", "sensitive.person", "sensitive.secret.openai_key", "sensitive.custom_term", "sensitive.card", "pattern.ward.r1", "sensitive.iban", "sensitive.ssn", "sensitive.national_id"];

    /// A random case on a small alphabet (é and an emoji included): spans of one category either
    /// disjoint or identical when `disjoint`, else anywhere.
    #[allow(clippy::type_complexity)]
    fn case(rng: &mut Lcg, disjoint: bool) -> (String, Vec<(&'static str, Option<(usize, usize)>)>, BTreeMap<String, String>, Vec<(String, String)>) {
        let alphabet = ['a', 'b', ' ', 'é', '😀', 'c'];
        let text: String = (0..1 + rng.next(40)).map(|_| alphabet[rng.next(alphabet.len())]).collect();
        let bounds: Vec<usize> = (0..=text.len()).filter(|&i| text.is_char_boundary(i)).collect();
        let span = |rng: &mut Lcg| {
            let a = bounds[rng.next(bounds.len())];
            let b = bounds[rng.next(bounds.len())];
            (a.min(b), a.max(b))
        };
        let mut signals: Vec<(&'static str, Option<(usize, usize)>)> = Vec::new();
        let mut taken: BTreeMap<&str, Vec<(usize, usize)>> = BTreeMap::new();
        for _ in 0..rng.next(8) {
            let name = NAMES[rng.next(NAMES.len())];
            let (a, b) = span(rng);
            let mine = taken.entry(signal_category(name).unwrap_or(name)).or_default();
            if disjoint && mine.iter().any(|&(x, y)| (x, y) != (a, b) && a < y && x < b) {
                continue;
            }
            mine.push((a, b));
            signals.push((name, if rng.next(10) == 0 { None } else { Some((a, b)) }));
        }
        let mut map = BTreeMap::new();
        for n in 0..rng.next(6) {
            let (a, b) = span(rng);
            let original = if rng.next(4) == 0 { "bé a".to_string() } else { text[a..b].to_string() };
            let category = ["EMAIL", "PERSON", "CODENAME", "SECRET"][rng.next(4)];
            map.insert(format!("{category}_{}", n + 1), original);
        }
        let terms = (0..rng.next(3))
            .map(|_| {
                let (a, b) = span(rng);
                (text[a..b].to_string(), ["codename", "Project"][rng.next(2)].to_string())
            })
            .collect();
        (text, signals, map, terms)
    }

    #[test]
    fn the_linear_members_are_those_found_by_comparison_or_more() {
        let mut rng = Lcg(5);
        let (mut equal, mut more) = (0, 0);
        for round in 0..20_000 {
            let disjoint = round % 2 == 0;
            let (text, signals, map, terms) = case(&mut rng, disjoint);
            let terms: Vec<(&str, &str)> = terms.iter().map(|(v, c)| (v.as_str(), c.as_str())).collect();
            let hosted = rng.next(3) == 0;
            let fast = members(&text, signals.iter().copied(), &map, &terms, hosted);
            let slow = by_comparison(&text, &signals, &map, &terms, hosted);
            if disjoint {
                assert_eq!(fast, slow, "{text:?} {signals:?} {map:?} {terms:?} {hosted}");
            }
            for (placeholder, categories) in &slow {
                let got = fast.get(placeholder).cloned().unwrap_or_default();
                assert!(got.is_superset(categories), "{text:?} {signals:?} {map:?} {terms:?}: {placeholder} {got:?} < {categories:?}");
            }
            if fast == slow { equal += 1 } else { more += 1 }
        }
        assert!(more > 0 && equal > 10_000, "{equal} equal, {more} more");
    }

    /// By the signal, not by the category: which lies over what, one without a span, none for a term, and an attack's.
    #[test]
    fn an_own_word_is_one_by_its_signal() {
        let text = "works council, jane@example.com";
        let map = BTreeMap::from([("EMAIL_1".to_string(), "works council".to_string()), ("EMAIL_2".to_string(), "jane@example.com".to_string()), ("FLAGGED_1".to_string(), "council, jane".to_string())]);
        let own = |signals: &[(&str, Option<(usize, usize)>)]| own_words(text, signals.iter().copied(), &map).into_iter().collect::<Vec<_>>();
        let (term, email) = (("sensitive.custom_term", Some((0, 13))), ("sensitive.email", Some((15, 31))));
        assert_eq!(own(&[term, email]), ["EMAIL_1"]);
        assert_eq!(own(&[term, ("sensitive.passport", Some((15, 31)))]), ["EMAIL_1", "EMAIL_2"], "what no signal explains is nobody's kind");
        assert!(own(&[term, ("sensitive.email", None)]).is_empty());
        assert!(own(&[email]).is_empty());
        // Where it stands: a value that holds it, or that it lies in, is elsewhere.
        let (text, map) = ("jane, jane@example.com", BTreeMap::from([("EMAIL_1".to_string(), "jane".to_string()), ("EMAIL_2".to_string(), "jane@example.com".to_string()), ("FLAGGED_1".to_string(), "jane".to_string())]));
        let (term, email) = (("sensitive.custom_term", Some((0, 4))), ("sensitive.email", Some((6, 22))));
        assert_eq!(own_words(text, [term, email], &map).into_iter().collect::<Vec<_>>(), ["EMAIL_1", "FLAGGED_1"]);
        assert!(own_words(text, [term, email, ("sensitive.email", Some((0, 4)))], &map).iter().eq(["FLAGGED_1"]));
        // An invisible character at an end is no part of either.
        let (text, map) = ("jane\u{200b}, jane@example.com", BTreeMap::from([("EMAIL_1".to_string(), "jane".to_string())]));
        assert_eq!(own_words(text, [("sensitive.custom_term", Some((0, 7))), ("sensitive.email", Some((9, 25)))], &map).len(), 1);
        let map = BTreeMap::from([("EMAIL_1".to_string(), "jane\u{200b}".to_string())]);
        assert_eq!(own_words(text, [("sensitive.custom_term", Some((0, 4))), ("sensitive.email", Some((9, 25)))], &map).len(), 1);
        // A value that grew over the rest of its word is that value still.
        let (text, map) = ("Falcon 00482913x", BTreeMap::from([("RECORD_1".to_string(), "00482913x".to_string())]));
        assert!(own_words(text, [("sensitive.custom_term", Some((0, 6))), ("sensitive.medical_record", Some((7, 15)))], &map).is_empty());
        // And so is a word that did.
        let (text, map) = ("Falcons, 00482913", BTreeMap::from([("RECORD_1".to_string(), "Falcons".to_string()), ("RECORD_2".to_string(), "00482913".to_string())]));
        assert!(own_words(text, [("sensitive.custom_term", Some((0, 6))), ("sensitive.medical_record", Some((9, 17)))], &map).iter().eq(["RECORD_1"]));
        // No span is `council Jennifer`, which holds a word and a repeat of the name.
        let (text, map) = ("Jennifer Miller, council Jennifer", BTreeMap::from([("PERSON_1".to_string(), "Jennifer".to_string()), ("PERSON_2".to_string(), "council Jennifer".to_string())]));
        assert!(own_words(text, [("sensitive.person", Some((0, 8))), ("sensitive.custom_term", Some((17, 24)))], &map).iter().eq(["PERSON_2"]));
        assert!(own_words(text, [term], &BTreeMap::new()).is_empty());
    }

    /// The characters gate-core removes before matching terms, at each end of every range and just
    /// past it: a term `ab` matches `a`, the character, `b` exactly when it is removed.
    #[test]
    fn the_characters_removed_before_matching_are_gate_cores() {
        let mut policy = gate_core::builtin_policy("aam.user").unwrap();
        policy.custom_terms = vec![gate_core::CustomTerm { value: "ab".into(), category: "codename".into() }];
        let matched = |c: char| {
            let verdict = gate_core::process_with_policy(&format!("x a{c}b y"), &policy);
            verdict.signals.iter().any(|s| s.name == "sensitive.custom_term")
        };
        let ranges = [
            (0x00AD, 0x00AD), (0x034F, 0x034F), (0x061C, 0x061C), (0x115F, 0x1160), (0x17B4, 0x17B5), (0x180B, 0x180F),
            (0x200B, 0x200F), (0x202A, 0x202E), (0x2060, 0x206F), (0x3164, 0x3164), (0xFE00, 0xFE0F), (0xFEFF, 0xFEFF),
            (0xFFA0, 0xFFA0), (0xFFF0, 0xFFFB), (0x13430, 0x1343F), (0x1BCA0, 0x1BCA3), (0x1D173, 0x1D17A), (0xE0000, 0xE0FFF),
        ];
        let mut wrong = Vec::new();
        for (first, last) in ranges {
            for code in [first - 1, first, last, last + 1] {
                let Some(c) = char::from_u32(code) else { continue };
                if removed_before_matching(c) != matched(c) {
                    wrong.push(format!("U+{code:04X}: removed {}, matched {}", removed_before_matching(c), matched(c)));
                }
            }
        }
        assert!(wrong.is_empty(), "{wrong:#?}");
        assert!(in_term_form("project acme corp") && in_term_form("Zoë Möwe"));
        assert!(!in_term_form("project acme \u{ff43}orp") && !in_term_form("co\u{200b}rp") && !in_term_form("Zoe\u{308}"));
    }

    #[test]
    fn past_the_span_texts_budget_every_category_of_a_span_no_longer_than_the_original_is_a_member() {
        // A span of up to 3,000 bytes at every byte of a 6,000-byte text: about 15 MB of span
        // texts no longer than the longest original, past the budget.
        let text: String = (0..6_000).map(|i| if i % 7 == 0 { ' ' } else { 'a' }).collect();
        let mut signals: Vec<(&str, Option<(usize, usize)>)> =
            (0..text.len()).map(|i| ("sensitive.person", Some((i, (i + 3_000).min(text.len()))))).collect();
        signals.push(("sensitive.email", Some((10, 15))));
        signals.push(("sensitive.card", Some((20, 26))));
        signals.push(("sensitive.phone", Some((0, 5_000))));
        let map = BTreeMap::from([("ORG_1".to_string(), "b".repeat(3_000)), ("ORG_2".to_string(), "b".repeat(5))]);
        let got = members(&text, signals.iter().copied(), &map, &[], true);
        let set = |c: &[&str]| c.iter().map(|c| c.to_string()).collect::<BTreeSet<String>>();
        // The phone's 5,000 bytes are longer than either original, the card's 6 than ORG_2's 5.
        assert_eq!(got["ORG_1"], set(&["CARD", "EMAIL", "PERSON"]));
        assert_eq!(got["ORG_2"], set(&["EMAIL", "PERSON"]));
        // Within the budget, none of them lies in a run of b.
        let few: Vec<(&str, Option<(usize, usize)>)> = signals.iter().copied().skip(5_990).collect();
        assert_eq!(members(&text, few.iter().copied(), &map, &[], true), Members::new());
    }
}
