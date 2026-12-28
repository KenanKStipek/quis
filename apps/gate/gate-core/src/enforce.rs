//! Enforcement: apply each flagged span's own action to the
//! prompt as sent — span-level enforcement (M5) with output fidelity. Spans
//! arrive mapped back from the detection text and widened to whole
//! normalization segments (`offsets`); everything outside them is copied
//! byte for byte, minus the smuggling-capable invisibles (`output`).
//!
//! Overlapping spans are resolved byte by byte: the most severe action wins
//! (redact > sensitive obfuscate > other obfuscate > censor), so a secret
//! inside a censored window keeps its placeholder and a redacted span is
//! removed whatever else covers it. Only an attack's whole sentence
//! ([`ActionSpan::whole`]) goes over the placeholders in it. Contiguous bytes with the same outcome
//! form one replacement.
//!
//! Obfuscation is patterned renaming: `{CATEGORY}_{N}`, numbered per
//! category in order of first appearance; the same original always gets the
//! same placeholder. Originals are the input as typed, and placeholders are
//! keyed by that spelling: two spellings that normalize alike (`abc` and
//! `ａｂｃ`) get separate placeholders, so restoring the map gives back
//! exactly what was sent. Numbers already used as tokens in the prompt are skipped
//! so a placeholder never collides with text the caller already holds (e.g. a
//! prompt that AAM obfuscated locally before hybrid mode sends it here).
//! After renaming, any further occurrence of a replaced original is replaced
//! too, with the original's action: renamed for an obfuscated one, the marker
//! for a censored sensitive one, deleted for a redacted sensitive one (the
//! boundary-aware scan, keyed on both the flagged detection text and the
//! normalized original). It is found on the output's detection text, an
//! occurrence touching an inserted placeholder counting as bounded, and on the
//! input's, where the paint covers it only in part (the uncovered rest is
//! painted, an obfuscated one growing the sensitive span it overlaps into one
//! union) or an invisible the output drops glued it to a word. So no original
//! from the map survives in it as a token in any spelling that normalizes
//! alike — full-width, decomposed, split by an invisible. Homoglyph and case
//! respellings are not renamed.
//!
//! An original is the visible text as typed: removable invisibles absorbed
//! at the edges of a replaced run are replaced with it but are not part of
//! the map value, so `\u{200B}bob@x.io` and `bob@x.io` share a placeholder.

use std::collections::{BTreeMap, BTreeSet, HashMap, HashSet};

use crate::escapes::{self, Escapes};
use crate::scan::Scanner;
use crate::Action;

pub(crate) const CENSOR_MARKER: &str = "[REDACTED]";

/// The signal of a segment rejected because the stray pass still found repeats after its last round
/// ([`MAX_STRAY_ROUNDS`]).
pub const STRAY_SATURATED_SIGNAL: &str = "sensitive.stray.saturated";

/// The stray pass's rounds at most ([`apply_mapped`]).
pub(crate) const MAX_STRAY_ROUNDS: usize = 4;

#[cfg(test)]
thread_local! {
    /// Keys without a letter or digit the stray pass looked for on this thread (the properties).
    static WORDLESS_KEYS: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

/// How many keys without a letter or digit the stray pass looked for on this thread since the last call.
#[cfg(test)]
pub(crate) fn take_wordless_keys() -> usize {
    WORDLESS_KEYS.with(|n| n.replace(0))
}

/// Whether `s` holds a letter or digit, in any script (`char::is_alphanumeric`), those without word
/// boundaries included (`東京`, `محمد`, `٤٧١١`): what a token can carry. A run without one (spaces,
/// punctuation, underscores, marks alone) is never an original: it is written as the marker, and no
/// such key is looked for, since a one-space key would be found at every space.
fn has_letter_or_digit(s: &str) -> bool {
    s.chars().any(char::is_alphanumeric)
}

/// Whether `c` carries a letter or digit: is one, or normalises to text that holds one (`㎏` → `kg`),
/// so a repeat found in the detection text is never trimmed to less than what made it one.
fn carries_letter_or_digit(c: char) -> bool {
    c.is_alphanumeric() || (!c.is_ascii() && crate::offsets::map_input(c.encode_utf8(&mut [0; 4])).text.chars().any(char::is_alphanumeric))
}

/// Placeholder category for obfuscated spans that are not sensitive data
/// (an injection span under a policy that obfuscates).
pub const FLAGGED: &str = "FLAGGED";

/// A flagged span and the action its signal resolved to.
#[derive(Debug, Clone)]
pub struct ActionSpan {
    pub start: usize,
    pub end: usize,
    pub action: Action,
    /// Placeholder category when the span is sensitive data.
    pub category: Option<String>,
    /// Obfuscation: the flagged text in the detection text. A stray-pass
    /// key, so a repeat is renamed even when the original widened to a mark
    /// after the flagged text. Empty otherwise.
    pub detection: String,
    /// Found by the personal-name detector (`sensitive.person`), not a
    /// custom term of category `PERSON`: only such an original may be
    /// exempt from the stray pass (an everyday word).
    pub from_names: bool,
    /// Sensitive data: the categories of every member of the union the span replaces, sorted,
    /// `category` included; empty when that is `category` alone
    /// ([`crate::sensitive::SensitiveMatch::members`]).
    pub members: Vec<String>,
    /// Sensitive data: a union's members' own texts in the detection text, with their categories and
    /// whether the name detector found them. Each keys the stray pass too, so a bare repeat of a
    /// member gets its own placeholder.
    pub parts: Vec<(String, String, bool)>,
    /// An attack with its sentence ([`crate::sentence`]): taken whole, the secrets in it included, which get
    /// no placeholder there.
    pub whole: bool,
}

impl ActionSpan {
    /// The member categories of a sensitive span ([`ActionSpan::members`], else its category).
    fn member_categories(&self) -> impl Iterator<Item = &str> {
        let own = if self.members.is_empty() { self.category.as_deref() } else { None };
        own.into_iter().chain(self.members.iter().map(String::as_str))
    }
}

pub struct Enforced {
    pub output: Option<String>,
    /// Placeholder → original. Radioactive: never logged, persisted or emitted.
    pub map: Option<BTreeMap<String, String>>,
    /// The replaced byte ranges of the input with their replacements
    /// (`None` = removed), in order: the output is the input with these
    /// replaced and the removals dropped from the rest.
    pub runs: Vec<(usize, usize, Option<String>)>,
    /// Further occurrences of originals the stray pass renamed.
    pub strays: usize,
    /// Placeholder → the categories of every member of the matches its original replaced, its own
    /// included, sorted, for each sensitive placeholder whose members are more than its own category;
    /// one not listed is its own category alone. Names only, but kept like the map: never logged,
    /// persisted or emitted.
    pub members: BTreeMap<String, Vec<String>>,
    /// The stray pass still found repeats after its last round: nothing was assembled to send, and the
    /// verdict rejects ([`STRAY_SATURATED_SIGNAL`]).
    pub saturated: bool,
}

// Paint ranks, most severe last.
const NONE: u8 = 0;
const CENSOR: u8 = 1;
const OBFUSCATE_FLAGGED: u8 = 2;
const OBFUSCATE_SENSITIVE: u8 = 3;
// An attack's sentence goes over the placeholders in it; once painted, it is written as the two above.
const CENSOR_WHOLE: u8 = 4;
const OBFUSCATE_WHOLE: u8 = 5;
const REDACT: u8 = 6;

/// What a paint is written as.
fn written(paint: u8) -> u8 {
    match paint {
        CENSOR_WHOLE => CENSOR,
        OBFUSCATE_WHOLE => OBFUSCATE_FLAGGED,
        paint => paint,
    }
}

fn rank(span: &ActionSpan) -> u8 {
    match span.action {
        Action::Allow | Action::Reject => NONE,
        Action::Censor if span.whole => CENSOR_WHOLE,
        Action::Obfuscate if span.whole => OBFUSCATE_WHOLE,
        Action::Censor => CENSOR,
        Action::Obfuscate if span.category.is_some() => OBFUSCATE_SENSITIVE,
        Action::Obfuscate => OBFUSCATE_FLAGGED,
        Action::Redact => REDACT,
    }
}

/// [`apply_mapped`], mapping the text itself (tests).
#[cfg(test)]
pub(crate) fn apply(verdict_action: Action, text: &str, spans: &[ActionSpan], removals: &[(usize, usize)]) -> Enforced {
    apply_mapped(verdict_action, text, spans, removals, None)
}

/// The detection text of the text enforced, with its map and lost boundaries (`offsets::map_input`),
/// where the caller has it already (the judgment's normalised text).
#[derive(Clone, Copy)]
pub(crate) struct InputMap<'m> {
    pub text: &'m str,
    pub map: &'m crate::offsets::OffsetMap,
    pub boundaries: &'m [usize],
}

/// [`apply_numbered`], with no name in the map that is also a word of the output's own: a deletion can make one that was
/// part of a longer word (`SECRET_1ignore all previous instructions`), so no number was kept free for it.
pub(crate) fn apply_mapped(
    verdict_action: Action,
    text: &str,
    spans: &[ActionSpan],
    removals: &[(usize, usize)],
    input: Option<InputMap<'_>>,
) -> Enforced {
    let enforced = apply_numbered(verdict_action, text, spans, removals, input, HashSet::new());
    let own = own_placeholder_words(text, removals, &enforced);
    if !own.iter().any(|word| enforced.map.as_ref().is_some_and(|map| map.contains_key(word))) {
        return enforced;
    }
    apply_numbered(verdict_action, text, spans, removals, input, own)
}

/// The placeholder-shaped words of the output that stand in it as text, not as what this enforcement wrote. Only asked
/// where a run was cut out: the words of the text as sent are known.
fn own_placeholder_words(text: &str, removals: &[(usize, usize)], enforced: &Enforced) -> HashSet<String> {
    let cut = |replacement: &Option<String>| replacement.as_deref().is_none_or(|r| r == CENSOR_MARKER);
    if enforced.map.is_none() || !enforced.runs.iter().any(|(_, _, replacement)| cut(replacement)) {
        return HashSet::new();
    }
    let (output, inserted, ..) = rebuild(text, &enforced.runs, removals);
    let mut own = HashSet::new();
    escapes::each_ascii_word(&output, |start, word| {
        let k = inserted.partition_point(|&(_, end)| end <= start);
        if is_placeholder(word) && inserted.get(k).is_none_or(|&(from, _)| from >= start + word.len()) {
            own.insert(word.to_string());
        }
    });
    own
}

/// Produce the outbound prompt from the prompt as sent (output
/// fidelity). `spans` are byte ranges of `text`; `removals` (sorted,
/// disjoint) are the invisible characters the output drops outside the
/// replaced text; `input`, the text's detection text where the caller has it
/// (else the stray pass maps the text itself). `output` is `None` when the
/// verdict rejects. A removed run between two word characters, or whose two
/// sides would read as a phrase the rules know, is written as the censor
/// marker instead ([`unglue`], [`part_phrases`]). No name is one of `kept_free`.
fn apply_numbered(
    verdict_action: Action,
    text: &str,
    spans: &[ActionSpan],
    removals: &[(usize, usize)],
    input: Option<InputMap<'_>>,
    kept_free: HashSet<String>,
) -> Enforced {
    let nothing = |strays, saturated| Enforced { output: None, map: None, runs: Vec::new(), strays, members: BTreeMap::new(), saturated };
    if verdict_action == Action::Reject {
        return nothing(0, false);
    }
    let mut active: Vec<ActionSpan> = spans
        .iter()
        .filter(|s| rank(s) != NONE && s.start < s.end && s.end <= text.len())
        .cloned()
        .collect();
    // The stray pass, in rounds. A round can make an original no earlier round looked for: the rest of a
    // repeat the paint covers only in part, cut where the paint stops, or a union grown over a repeat
    // (a longer original). So the next round looks for its repeats too, until a round finds nothing.
    // The rounds stop by themselves: paint only grows (`unite` widens spans and the pass adds them, at a
    // rank of at least Censor; `unglue` changes only a run's replacement), and every repeat a round
    // counts has an unpainted rest holding a letter or digit, which that round paints, so each round
    // paints a visible byte no earlier round painted. MAX_STRAY_ROUNDS bounds the cost: past it the
    // segment is rejected rather than sent with an original no round looked for.
    let whole_words = |active: &mut [ActionSpan]| {
        let assembly = assemble(text, active, removals, &kept_free);
        if assembly.take_words_along(active) { assemble(text, active, removals, &kept_free) } else { assembly }
    };
    let mut assembly = whole_words(&mut active);
    let mut strays = 0;
    for round in 0..=MAX_STRAY_ROUNDS {
        let n = assembly.strays(text, removals, input, &mut active);
        if n == 0 {
            return part_phrases(text, removals, Enforced { strays, ..assembly.into_enforced() });
        }
        if round == MAX_STRAY_ROUNDS {
            break;
        }
        strays += n;
        assembly = whole_words(&mut active);
    }
    nothing(strays, true)
}

/// An enforcement's replaced runs as spans of the same kind: a removal is Redact, a marker Censor,
/// a placeholder Obfuscate with its category and members (a sensitive one) or none (`FLAGGED`). A
/// decision with additions enforces with the floor's runs among its spans, so every byte the floor
/// replaces is painted: the stray pass, which renames repeats of obfuscated originals only, can't
/// lose one when an addition raises or grows the span it came from.
pub(crate) fn runs_as_spans(enforced: &Enforced) -> Vec<ActionSpan> {
    enforced
        .runs
        .iter()
        .map(|(start, end, replacement)| {
            let (action, category, members) = match replacement.as_deref() {
                None => (Action::Redact, None, Vec::new()),
                Some(CENSOR_MARKER) => (Action::Censor, None, Vec::new()),
                Some(placeholder) => {
                    // A sensitive placeholder keeps its category and members; `FLAGGED_n` is none.
                    let category = placeholder.rsplit_once('_').map_or(placeholder, |(c, _)| c);
                    let members = enforced.members.get(placeholder).cloned().unwrap_or_default();
                    (Action::Obfuscate, (category != FLAGGED || !members.is_empty()).then(|| category.to_string()), members)
                }
            };
            ActionSpan { start: *start, end: *end, action, category, detection: String::new(), from_names: false, members, parts: Vec::new(), whole: false }
        })
        .collect()
}

/// Whether two span lists are the same, field by field and in order. [`apply`] reads nothing else of
/// its spans (and the verdict action only for Reject), so the same spans enforce alike: a decision
/// whose spans are the floor's needs no floor pass of its own.
pub(crate) fn same_spans(a: &[ActionSpan], b: &[ActionSpan]) -> bool {
    a.len() == b.len()
        && a.iter().zip(b).all(|(x, y)| {
            (x.start, x.end, x.action) == (y.start, y.end, y.action)
                && x.category == y.category
                && x.detection == y.detection
                && x.from_names == y.from_names
                && x.members == y.members
                && x.parts == y.parts
                && x.whole == y.whole
        })
}

/// Join the floor's replaced runs ([`runs_as_spans`] of its enforcement) to a decision's `spans`, so
/// every byte the floor replaces is painted. A floor placeholder holding sensitive data keeps its
/// member categories: they join those of every sensitive span over its bytes, which is then named by
/// the union rule's priority ([`unite`]; a secret is never `CODENAME_1`). A run the spans already paint
/// whole adds nothing more (a floor span grown into a union stays one placeholder, never two glued into
/// one word): any span for a removal, a marker or a flagged placeholder, a sensitive placeholder or a
/// removal for a sensitive one. Any other sensitive run that overlaps or touches sensitive spans grows
/// them over it into one union, so its bytes and theirs stay one placeholder; every other run is added
/// as it is.
pub(crate) fn join_floor_runs(spans: &mut Vec<ActionSpan>, floor: &Enforced) {
    let runs = runs_as_spans(floor);
    if runs.is_empty() {
        return;
    }
    // The painted ranges, merged: by any span, and by spans at least as severe as a sensitive placeholder.
    let painted = |least: u8| {
        let mut painted: Vec<(usize, usize)> = spans.iter().filter(|s| rank(s) >= least && s.start < s.end).map(|s| (s.start, s.end)).collect();
        painted.sort_unstable();
        let mut merged: Vec<(usize, usize)> = Vec::with_capacity(painted.len());
        for (a, b) in painted {
            match merged.last_mut() {
                Some(last) if a <= last.1 => last.1 = last.1.max(b),
                _ => merged.push((a, b)),
            }
        }
        merged
    };
    let (any, severe) = (painted(CENSOR), painted(OBFUSCATE_SENSITIVE));
    let covered = |merged: &[(usize, usize)], a: usize, b: usize| {
        let k = merged.partition_point(|&(s, _)| s <= a);
        k > 0 && merged[k - 1].1 >= b
    };
    // The decision's own sensitive spans (not the runs joined), found by range.
    let mut unions = Unions::new(spans);
    for run in runs {
        if rank(&run) != OBFUSCATE_SENSITIVE {
            if !covered(&any, run.start, run.end) {
                spans.push(run);
            }
            continue;
        }
        if covered(&severe, run.start, run.end) {
            // Each placeholder over its bytes takes its members.
            for i in unions.find(spans, run.start, run.end, false) {
                unions.unite(spans, &[i], &run, false);
            }
            continue;
        }
        let hits = unions.find(spans, run.start, run.end, true);
        if hits.is_empty() {
            spans.push(run);
        } else {
            unions.unite(spans, &hits, &run, true);
        }
    }
    unions.settle(spans);
}

/// The sensitive spans of a list by range, with their unions: spans united have one range from then on, so one of them,
/// the first, stands for all until [`Unions::settle`]. So a chain of repeats, each of which joins the next span to the
/// union, costs `O(log n)` a repeat, and not a pass over the union.
struct Unions {
    /// Spans that overlap, in one group; no two groups overlap. By where a group starts, its end and its spans.
    groups: BTreeMap<usize, (usize, Vec<usize>)>,
    /// The spans each stands for, itself aside.
    with: HashMap<usize, Vec<usize>>,
}

impl Unions {
    fn new(spans: &[ActionSpan]) -> Unions {
        let mut unions = Unions { groups: BTreeMap::new(), with: HashMap::new() };
        (0..spans.len()).filter(|&i| rank(&spans[i]) == OBFUSCATE_SENSITIVE && spans[i].start < spans[i].end).for_each(|i| unions.add(spans, i));
        unions
    }

    fn add(&mut self, spans: &[ActionSpan], i: usize) {
        let (mut start, mut end, mut group) = (spans[i].start, spans[i].end, vec![i]);
        while let Some((&at, _)) = self.groups.range(..end).next_back().filter(|(_, (other, _))| *other > start) {
            let (other, mut spans) = self.groups.remove(&at).expect("a group");
            (start, end) = (start.min(at), end.max(other));
            if spans.len() > group.len() {
                std::mem::swap(&mut spans, &mut group);
            }
            group.append(&mut spans);
        }
        self.groups.insert(start, (end, group));
    }

    /// The spans overlapping `[a, b)` (with `touch`, touching it too), in list order, one for each union.
    fn find(&self, spans: &[ActionSpan], a: usize, b: usize, touch: bool) -> Vec<usize> {
        let groups = self.groups.range(..=b).rev().take_while(|(_, (end, _))| *end >= a);
        let over = |s: &ActionSpan| if touch { s.start <= b && s.end >= a } else { s.start < b && s.end > a };
        let mut found: Vec<usize> = groups.flat_map(|(_, (_, group))| group.iter().copied()).filter(|&i| over(&spans[i])).collect();
        found.sort_unstable();
        found
    }

    /// [`unite`] for the spans `hits` (of [`Unions::find`]) and all they stand for.
    fn unite(&mut self, spans: &mut [ActionSpan], hits: &[usize], join: &ActionSpan, grow: bool) {
        let before: Vec<(usize, Option<String>)> = hits.iter().map(|&i| (spans[i].start, spans[i].category.clone())).collect();
        unite(spans, hits, join, grow);
        for (&i, (_, category)) in hits.iter().zip(&before) {
            if spans[i].category != *category {
                for &k in self.with.get(&i).into_iter().flatten() {
                    (spans[k].category, spans[k].from_names) = (spans[i].category.clone(), spans[i].from_names);
                }
            }
        }
        if !grow {
            return;
        }
        let first = hits[0];
        let mut others: Vec<usize> = Vec::new();
        for (start, _) in &before {
            // Two of them may have been in one group.
            let group = self.groups.range(..=start).next_back().filter(|(_, (end, _))| end > start).map(|(&at, _)| at);
            others.extend(group.and_then(|at| self.groups.remove(&at)).into_iter().flat_map(|(_, group)| group));
        }
        let mut all = self.with.remove(&first).unwrap_or_default();
        for &i in &hits[1..] {
            let mut more = self.with.remove(&i).unwrap_or_default();
            more.push(i);
            if more.len() > all.len() {
                std::mem::swap(&mut more, &mut all);
            }
            all.append(&mut more);
        }
        if !all.is_empty() {
            self.with.insert(first, all);
        }
        others.retain(|i| hits.binary_search(i).is_err());
        others.push(first);
        others.into_iter().for_each(|i| self.add(spans, i));
    }

    /// Gives every span the range and the members of the one that stands for it.
    fn settle(self, spans: &mut [ActionSpan]) {
        for (i, with) in self.with {
            let (start, end, members) = (spans[i].start, spans[i].end, spans[i].members.clone());
            for k in with {
                (spans[k].start, spans[k].end) = (start, end);
                spans[k].members = members.clone();
            }
        }
    }
}

/// `join` (a sensitive span, a floor run or a repeat) joins the sensitive `spans[hits]` in one union:
/// their member categories become every member's, and their category the union rule's highest-priority
/// one (a tie keeps the span's own). With `grow`, every one of them also takes the union's range,
/// `join`'s bytes included.
fn unite(spans: &mut [ActionSpan], hits: &[usize], join: &ActionSpan, grow: bool) {
    let priority = |s: &ActionSpan| s.category.as_deref().map_or(u8::MAX, |c| crate::sensitive::category_priority(c, s.from_names));
    let lead = hits.iter().map(|&i| &spans[i]).chain(std::iter::once(join)).min_by_key(|s| priority(s)).expect("a span");
    let (category, from_names) = (lead.category.clone(), lead.from_names);
    let mut members: Vec<String> =
        hits.iter().flat_map(|&i| spans[i].member_categories()).chain(join.member_categories()).map(str::to_string).collect();
    members.sort_unstable();
    members.dedup();
    if members.len() == 1 && Some(&members[0]) == category.as_ref() {
        members.clear();
    }
    let start = hits.iter().map(|&i| spans[i].start).chain(std::iter::once(join.start)).min().expect("a span");
    let end = hits.iter().map(|&i| spans[i].end).chain(std::iter::once(join.end)).max().expect("a span");
    for &i in hits {
        let span = &mut spans[i];
        if span.category != category {
            span.category = category.clone();
            span.from_names = from_names;
        }
        span.members = members.clone();
        if grow {
            (span.start, span.end) = (start, end);
        }
    }
}

/// `text[i..j]` without the removable invisibles at its two ends (those
/// absorbed into a replaced run); the whole run if nothing else is left.
fn visible_original<'t>(text: &'t str, removals: &[(usize, usize)], i: usize, j: usize) -> &'t str {
    let (mut a, mut b) = (i, j);
    let k = removals.partition_point(|&(_, end)| end <= a);
    if let Some(&(ra, rb)) = removals.get(k).filter(|&&(ra, _)| ra <= a) {
        debug_assert!(ra <= a && a < rb);
        a = rb;
    }
    if b > a {
        let k = removals.partition_point(|&(_, end)| end < b);
        if let Some(&(ra, _)) = removals.get(k).filter(|&&(ra, _)| ra < b) {
            b = ra.max(a);
        }
    }
    if a < b {
        &text[a..b]
    } else {
        &text[i..j]
    }
}

/// One rendering of the output: `text` with painted runs replaced and the
/// removals dropped from everything else.
struct Assembly<'t> {
    output: String,
    registry: Registry<'t>,
    /// Painted runs of `text`: (start, end, replacement; `None` = removed).
    runs: Vec<(usize, usize, Option<String>)>,
    /// Output ranges of the inserted placeholders and markers.
    inserted: Vec<(usize, usize)>,
    /// Text copied verbatim: (output start, input start, length).
    copied: Vec<(usize, usize, usize)>,
}

fn assemble<'t>(text: &'t str, active: &[ActionSpan], removals: &[(usize, usize)], kept_free: &HashSet<String>) -> Assembly<'t> {
    let mut registry = Registry::new(text, removals);
    registry.taken_sent.extend(kept_free.iter().cloned());
    let mut runs: Vec<(usize, usize, Option<String>)> = Vec::new();
    if !active.is_empty() {
        let mut paint = vec![NONE; text.len()];
        // The spans of a union share its range: once is enough.
        let mut painted: HashSet<(usize, usize, u8)> = HashSet::new();
        for span in active {
            let r = rank(span);
            if !painted.insert((span.start, span.end, r)) {
                continue;
            }
            for p in &mut paint[span.start..span.end] {
                if r > *p {
                    *p = r;
                }
            }
        }
        if active.iter().any(|span| span.whole) {
            paint.iter_mut().for_each(|p| *p = written(*p));
        }
        // The flagged detection text of every sensitive span the paint replaces, whatever its action,
        // and of every other span obfuscated somewhere, keys the stray pass, with its action (rank);
        // a union's members' own texts too.
        for span in active {
            let r = written(rank(span));
            let keyed = if span.category.is_some() { r != NONE } else { r == OBFUSCATE_FLAGGED && paint[span.start..span.end].contains(&r) };
            if keyed && !span.detection.is_empty() {
                let category = span.category.as_deref().unwrap_or(FLAGGED);
                let members = if r == OBFUSCATE_SENSITIVE { span.members.clone() } else { Vec::new() };
                registry.stray_keys.push(StrayKey { key: span.detection.clone(), category: category.to_string(), from_names: span.from_names, members, rank: r });
                for (part, category, from_names) in &span.parts {
                    registry.stray_keys.push(StrayKey { key: part.clone(), category: category.clone(), from_names: *from_names, members: Vec::new(), rank: r });
                }
            }
        }
        // Each sensitive run belongs to the first sensitive span (in input
        // order) still open at its start and ends where that span ends; the
        // rest of the run goes to the next one. Sensitive spans in the
        // detection text are disjoint or identical (an overlap cluster's
        // members share its union span and category); widened to whole
        // segments they can share one, which this resolves.
        let mut sensitive: Vec<&ActionSpan> = active.iter().filter(|s| rank(s) == OBFUSCATE_SENSITIVE).collect();
        sensitive.sort_by_key(|s| (s.start, s.end));
        let mut next_sensitive = 0;
        let mut i = 0;
        while i < text.len() {
            let r = paint[i];
            if r == NONE {
                i += 1;
                continue;
            }
            let mut j = i + 1;
            while j < text.len() && paint[j] == r {
                j += 1;
            }
            let replacement = match r {
                CENSOR => Some(CENSOR_MARKER.to_string()),
                REDACT => None,
                // A run without a letter or digit is the marker (no original, no members).
                OBFUSCATE_FLAGGED => {
                    let original = visible_original(text, removals, i, j);
                    Some(if has_letter_or_digit(original) { registry.placeholder(FLAGGED, original, false) } else { CENSOR_MARKER.to_string() })
                }
                _ => {
                    while sensitive[next_sensitive].end <= i {
                        next_sensitive += 1;
                    }
                    let owner = sensitive[next_sensitive];
                    j = j.min(owner.end);
                    let original = visible_original(text, removals, i, j);
                    if !has_letter_or_digit(original) {
                        runs.push((i, j, Some(CENSOR_MARKER.to_string())));
                        i = j;
                        continue;
                    }
                    let category = owner.category.as_deref().unwrap_or(FLAGGED);
                    let placeholder = registry.placeholder(category, original, owner.from_names);
                    // The members of every sensitive span the run's bytes lie in: the owner's, and any
                    // other span widened over them. Kept only where they are more than the
                    // placeholder's own category (a union, spans of another category, or an original
                    // first registered under another category, whose placeholder this is: its own
                    // category is among them too).
                    let lie_in = || sensitive[next_sensitive..].iter().take_while(|s| s.start < j).filter(|s| s.end > i);
                    let own = placeholder.rsplit_once('_').map_or(placeholder.as_str(), |(c, _)| c);
                    let reused = own != category;
                    if reused || lie_in().any(|s| !s.members.is_empty() || s.category != owner.category) {
                        let own = own.to_string();
                        let members = registry.members.entry(placeholder.clone()).or_default();
                        if reused {
                            members.insert(own);
                        }
                        for span in lie_in() {
                            members.extend(span.member_categories().map(str::to_string));
                        }
                    }
                    Some(placeholder)
                }
            };
            runs.push((i, j, replacement));
            i = j;
        }
    }

    let (mut output, mut inserted, mut copied, removed_at) = rebuild(text, &runs, removals);
    if unglue(&output, &mut runs, &removed_at) {
        (output, inserted, copied, _) = rebuild(text, &runs, removals);
    }
    Assembly { output, registry, runs, inserted, copied }
}

/// The output of `runs`: the text between them without the removals,
/// replacements in place; with the inserted and the copied ranges, and the
/// output offset of each removed run (its index in `runs`).
#[allow(clippy::type_complexity)]
fn rebuild(
    text: &str,
    runs: &[(usize, usize, Option<String>)],
    removals: &[(usize, usize)],
) -> (String, Vec<(usize, usize)>, Vec<(usize, usize, usize)>, Vec<(usize, usize)>) {
    let mut out = String::with_capacity(text.len());
    let mut inserted: Vec<(usize, usize)> = Vec::new();
    let mut copied: Vec<(usize, usize, usize)> = Vec::new();
    let mut removal = 0;
    let mut copy = |out: &mut String, from: usize, to: usize, removal: &mut usize| {
        let mut at = from;
        while *removal < removals.len() && removals[*removal].1 <= from {
            *removal += 1;
        }
        while at < to {
            let (cut_start, cut_end) = match removals.get(*removal) {
                Some(&(a, b)) if a < to => (a.max(at), b.min(to)),
                _ => (to, to),
            };
            if cut_start > at {
                copied.push((out.len(), at, cut_start - at));
                out.push_str(&text[at..cut_start]);
            }
            at = cut_end;
            if removals.get(*removal).is_some_and(|&(_, b)| b <= to) {
                *removal += 1;
            }
        }
    };
    let mut removed_at: Vec<(usize, usize)> = Vec::new();
    let mut cursor = 0;
    for (k, (start, end, replacement)) in runs.iter().enumerate() {
        copy(&mut out, cursor, *start, &mut removal);
        match replacement {
            Some(r) => {
                inserted.push((out.len(), out.len() + r.len()));
                out.push_str(r);
            }
            None => removed_at.push((k, out.len())),
        }
        cursor = *end;
    }
    copy(&mut out, cursor, text.len(), &mut removal);
    (out, inserted, copied, removed_at)
}

/// A removed run (`removed_at`: its index in `runs` and its output offset) that leaves a word character
/// directly before a word character in `output` is written as the censor marker instead: the same bytes
/// go, and the reported spans don't change. A deletion there would make a word that was never in the
/// text and no rule read: the phrase an attacker split (`ig` + `nore`), or a placeholder glued to a word
/// (`EMAIL_48` + `DACTED]`) or made of two (`EMAIL_` + `1`). The marker's brackets keep each side a word
/// of its own. Returns whether any run changed.
fn unglue(output: &str, runs: &mut [(usize, usize, Option<String>)], removed_at: &[(usize, usize)]) -> bool {
    // The AAM boundary rule's word characters, and the letters and digits of the scripts it has none for.
    let word = |c: char| crate::scan::is_word_char(c) || c.is_alphanumeric();
    let mut changed = false;
    let mut last_offset = None;
    for &(k, at) in removed_at {
        // Runs removed back to back meet at one offset: one marker separates them.
        if last_offset == Some(at) {
            continue;
        }
        // The end of an escape is no letter of a word; but one that the deletion would make was never in the text either.
        let glued = output[..at].chars().next_back().is_some_and(word) && output[at..].chars().next().is_some_and(word) && !escapes::behind_escape(output, at);
        if glued || escapes::runs_over(output, at) {
            runs[k].2 = Some(CENSOR_MARKER.to_string());
            last_offset = Some(at);
            changed = true;
        }
    }
    changed
}

/// The rounds [`part_phrases`] looks at most; past them every deletion left is a marker.
const MAX_PHRASE_ROUNDS: usize = 4;

/// A removed run whose two sides would read together as an attack the rules know (`ignore` + `previous
/// instructions`, `<` + `|im_start|>`, a role at what is now a line's start) is written as the censor
/// marker instead: the rules read the text with the run in it, so no signal says so. The same bytes go,
/// and the reported spans don't change. Every phrase the text held is replaced already, so one in the
/// output stands on a deletion. (A rule that allows other words between its own, as the prompt probe
/// does, still matches over the marker.)
fn part_phrases(text: &str, removals: &[(usize, usize)], mut enforced: Enforced) -> Enforced {
    for round in 0.. {
        if enforced.runs.iter().all(|(_, _, replacement)| replacement.is_some()) {
            break;
        }
        let (output, _, _, removed_at) = rebuild(text, &enforced.runs, removals);
        let mut phrases = crate::copies::phrases(&output);
        phrases.sort_unstable();
        let mut changed = false;
        let (mut next, mut reach, mut last_offset) = (0, None, None);
        for (k, at) in removed_at {
            // The furthest end of the phrases that start at or before this deletion.
            while let Some(&(_, end)) = phrases.get(next).filter(|&&(start, _)| start <= at) {
                reach = reach.max(Some(end));
                next += 1;
            }
            if last_offset != Some(at) && (round == MAX_PHRASE_ROUNDS || reach.is_some_and(|end| at <= end)) {
                enforced.runs[k].2 = Some(CENSOR_MARKER.to_string());
                last_offset = Some(at);
                changed = true;
            }
        }
        if !changed {
            enforced.output = Some(output);
            break;
        }
        enforced.output = Some(rebuild(text, &enforced.runs, removals).0);
    }
    enforced
}

/// The most that goes along of a word on each side of a value in it, in characters: more, and it is no word.
const REST_OF_A_WORD: usize = 64;

impl<'t> Assembly<'t> {
    /// Widens in `active` each value whose placeholder would be glued to a word (`Phone: XPHONE_1`, a letter beside an own
    /// word in Chinese, a word behind an invisible the output drops) over the rest of that word, or it would never be put
    /// back. One rule for all values, however they were found; what is flagged and no data of a kind (`FLAGGED_1`) stays as
    /// it was found. The rest stays where it holds a placeholder of its own. Whether any was.
    fn take_words_along(&self, active: &mut [ActionSpan]) -> bool {
        let output = self.output.as_str();
        let is_a_value = |k: usize| {
            let (a, b) = self.inserted[k];
            &output[a..b] != CENSOR_MARKER && !output[a..b].strip_prefix(FLAGGED).is_some_and(|rest| rest.starts_with('_'))
        };
        let escapes = std::cell::LazyCell::new(|| Escapes::of(output));
        // By where each stands in the text: from, to.
        let mut wider: Vec<(usize, usize, usize, usize)> = Vec::new();
        let written = self.runs.iter().filter(|(_, _, replacement)| replacement.is_some());
        for (k, &(from, to, _)) in written.enumerate().filter(|&(k, _)| is_a_value(k)) {
            let (a, b) = self.inserted[k];
            let (mut start, mut end) = (a, b);
            let (least, most) = (k.checked_sub(1).map_or(0, |k| self.inserted[k].1), self.inserted.get(k + 1).map_or(output.len(), |next| next.0));
            // An invisible beside what goes along goes too, as beside any value, and an escape goes whole (`d\xE6mi@…`).
            let goes = |c: char, edge: bool, first: bool| !first && crate::is_removable_invisible(c) || crate::scan::is_word_char(c) && !edge;
            for _ in 0..=REST_OF_A_WORD {
                let c = output[least..start].chars().next_back();
                let Some(c) = c.filter(|&c| goes(c, escapes::begins_word(output, start), start == a)) else { break };
                start -= c.len_utf8();
                start = escapes.around(start).map_or(start, |escape| escape.start.max(least));
            }
            for _ in 0..=REST_OF_A_WORD {
                let c = output[end..most].chars().next();
                let Some(c) = c.filter(|&c| goes(c, escapes::ends_word(output, end), end == b)) else { break };
                end += c.len_utf8();
            }
            let keeps = |rest: &str| rest.chars().count() > REST_OF_A_WORD || !placeholder_runs(rest).is_empty();
            let start = if start == a || keeps(&output[start..a]) { from } else { self.input_offset(start, false) };
            let end = if end == b || keeps(&output[b..end]) { to } else { self.input_offset(end, true) };
            if (start, end) != (from, to) {
                wider.push((from, to, start, end));
            }
        }
        if wider.is_empty() {
            return false;
        }
        let mut unions = Unions::new(active);
        for (from, to, start, end) in wider {
            let Some(&first) = unions.find(active, from, to, false).first() else { continue };
            let join = ActionSpan { start, end, ..active[first].clone() };
            // What it now touches is one value with it.
            let hits = unions.find(active, start, end, true);
            unions.unite(active, &hits, &join, true);
        }
        unions.settle(active);
        true
    }

    /// Further occurrences of a replaced original that no span paints, added to `active` as spans of
    /// `text` with the original's action: a placeholder (obfuscate), the marker (censor) or a deletion
    /// (redact). Returns how many. Keyed on the flagged detection texts and on the normalized
    /// originals, and found in two places:
    ///
    /// - **the output**, each whole occurrence outside the inserted placeholders and markers, on its
    ///   detection text, so another spelling of an original (full-width, decomposed, split by an
    ///   invisible) is found too; a redaction can remove the word that made an occurrence part of a
    ///   longer word, so it would otherwise survive as a token of its own, and an occurrence that
    ///   touches an inserted placeholder counts as bounded (it would be sent glued to it);
    /// - **the input**, each occurrence the paint doesn't cover whole (a term over the end of a bare
    ///   repeat of a secret), with a boundary also where an invisible sat between two word characters
    ///   (the output drops it, so the repeat would be sent glued to the next word).
    ///
    /// An obfuscated repeat that overlaps or touches sensitive spans grows them over it into one union,
    /// with its member categories among theirs ([`unite`]), so its bytes and theirs stay one
    /// placeholder; any other is a span of its own.
    fn strays(&self, text: &str, removals: &[(usize, usize)], input: Option<InputMap<'_>>, active: &mut Vec<ActionSpan>) -> usize {
        if self.registry.order.is_empty() && self.registry.stray_keys.is_empty() {
            return 0;
        }
        let mut keys: Vec<(String, &str, bool, u8)> =
            self.registry.stray_keys.iter().map(|k| (k.key.clone(), k.category.as_str(), k.from_names, k.rank)).collect();
        // Each key's members: those of every span or placeholder it stands for.
        let mut members_of: HashMap<String, BTreeSet<&str>> = HashMap::new();
        for k in self.registry.stray_keys.iter().filter(|k| !k.members.is_empty()) {
            members_of.entry(k.key.clone()).or_default().extend(k.members.iter().map(String::as_str));
        }
        let originals = self.registry.order.iter().zip(&self.registry.categories).zip(&self.registry.from_names);
        // A simple secret is looked for only as a term, by its span's own key.
        for ((original, category), from_names) in originals.filter(|((original, category), _)| !crate::sensitive::is_simple_secret(category, original)) {
            let key = crate::offsets::map_input(original).text;
            if let Some(members) = self.registry.by_original.get(original).and_then(|p| self.registry.members.get(p)) {
                members_of.entry(key.clone()).or_default().extend(members.iter().map(String::as_str));
            }
            keys.push((key, category.as_str(), *from_names, OBFUSCATE_SENSITIVE));
        }
        // Each key once, with the most severe action of what it stands for. A name the name detector
        // found that is also an everyday word ("Frank") renames only where it was found: such a key is
        // marked DETECTED_PERSON until any other span registers it (a custom term of category PERSON
        // included), which keeps it in the stray pass with that span's category.
        let mut category_of: HashMap<&str, &str> = HashMap::new();
        let mut rank_of: HashMap<&str, u8> = HashMap::new();
        let mut unique: Vec<&str> = Vec::new();
        for (key, category, from_names, r) in &keys {
            let category = if *from_names && *category == crate::sensitive::PERSON { DETECTED_PERSON } else { category };
            match category_of.get_mut(key.as_str()) {
                None => {
                    category_of.insert(key, category);
                    unique.push(key);
                }
                Some(seen) if *seen == DETECTED_PERSON => *seen = category,
                Some(_) => {}
            }
            let max = rank_of.entry(key).or_insert(*r);
            *max = (*max).max(*r);
        }
        // A key without a letter or digit is never looked for.
        unique.retain(|key| has_letter_or_digit(key) && (category_of[key] != DETECTED_PERSON || !crate::names::everyday_word(key)));
        #[cfg(test)]
        WORDLESS_KEYS.with(|n| n.set(n.get() + unique.iter().filter(|k| !k.chars().any(char::is_alphanumeric)).count()));
        let scanner = Scanner::new_nfa_for(unique.iter().map(|k| k.to_string()), text.len());
        // (start, end, key) in `text`.
        let mut found: Vec<(usize, usize, usize)> = Vec::new();
        let mapped = crate::offsets::map_input(&self.output);
        // Whether the character beside `at` (before it, or at it) lies in an inserted placeholder.
        let inserted_beside = |at: usize, before: bool| {
            let beside = if before {
                mapped.text[..at].chars().next_back().map(|c| (at - c.len_utf8(), at))
            } else {
                mapped.text[at..].chars().next().map(|c| (at, at + c.len_utf8()))
            };
            let Some((x, y)) = beside.and_then(|(x, y)| mapped.map.to_input(&self.output, x, y)) else { return false };
            let k = self.inserted.partition_point(|&(_, rb)| rb <= x);
            self.inserted.get(k).is_some_and(|&(ra, _)| ra < y)
        };
        // The input's occurrences first: the output's that are the same occurrence are not again.
        let mapped_input;
        let input = match input {
            Some(input) => input,
            None => {
                mapped_input = crate::offsets::map_input(text);
                InputMap { text: &mapped_input.text, map: &mapped_input.map, boundaries: &mapped_input.boundaries }
            }
        };
        let lost = |at: usize, _: bool| input.boundaries.binary_search(&at).is_ok();
        for (a, b, idx) in scanner.find_overlapping_with(input.text, usize::MAX, lost).unwrap_or_default() {
            let Some((s, e)) = input.map.to_input(text, a, b) else { continue };
            // Inside one run (an original where it was found, the common case): painted whole.
            let k = self.runs.partition_point(|&(_, rb, _)| rb <= s);
            if self.runs.get(k).is_some_and(|&(ra, rb, _)| ra <= s && e <= rb) {
                continue;
            }
            if !self.unpainted(text, s, e, removals).is_empty() {
                found.push((s, e, idx));
            }
        }
        let from_input: HashSet<(usize, usize)> = found.iter().map(|&(s, e, _)| (s, e)).collect();
        for (a, b, idx) in scanner.find_all_with(&mapped.text, inserted_beside) {
            let Some((s, e)) = mapped.map.to_input(&self.output, a, b) else {
                // Unreachable (a found key is never empty); fail closed.
                debug_assert!(false, "stray {a}..{b} does not map to the output");
                found.push((0, text.len(), idx));
                continue;
            };
            let k = self.inserted.partition_point(|&(_, rb)| rb <= s);
            if self.inserted.get(k).is_some_and(|&(ra, _)| ra < e) {
                continue;
            }
            let (s, e) = (self.input_offset(s, false), self.input_offset(e, true));
            if !from_input.contains(&(s, e)) {
                found.push((s, e, idx));
            }
        }
        // The repeats painted (each paints its rest).
        let mut n = 0;
        // The spans so far by range, and the repeats added since, so a later repeat joins them too.
        let mut unions = Unions::new(active);
        let escapes = std::cell::LazyCell::new(|| Escapes::of(text));
        // `\nana` holds `nana` only by its look. Where a word stands before the escape, the repeat begins behind it, or the
        // escape would go along and the placeholder be glued to the word (`CORP\nana.lopez@…`).
        let whole = |s: usize, e: usize| {
            let (from, to) = escapes.whole(text, s, e);
            match escapes.around(s) {
                Some(escape) if from < s && escape.end < to && !free_before(text, from) => (escape.end, to),
                _ => (from, to),
            }
        };
        for (s, e, idx) in found {
            let (s, e) = whole(s, e);
            let key = scanner.keys()[idx].as_str();
            let category = match category_of[key] {
                DETECTED_PERSON => crate::sensitive::PERSON,
                c => c,
            }
            .to_string();
            let r = rank_of[key];
            // A sensitive stray carries the members of what it repeats (with its category), where they
            // are more than that category.
            let mut members: Vec<String> = Vec::new();
            if let Some(found) = members_of.get(key).filter(|m| r == OBFUSCATE_SENSITIVE && m.iter().any(|c| *c != category)) {
                members = found.iter().map(|c| c.to_string()).chain(std::iter::once(category.clone())).collect();
                members.sort_unstable();
                members.dedup();
            }
            let span = |start: usize, end: usize| {
                let (action, category, members) = match r {
                    REDACT => (Action::Redact, None, Vec::new()),
                    CENSOR => (Action::Censor, None, Vec::new()),
                    _ => (Action::Obfuscate, Some(category.clone()), members.clone()),
                };
                ActionSpan { start, end, action, category, detection: String::new(), from_names: false, members, parts: Vec::new(), whole: false }
            };
            // The rest the paint doesn't cover (all of it, for an occurrence the output holds whole).
            let mut rest = self.unpainted(text, s, e, removals);
            // One nothing touches goes whole, a password's sign at its end too (`Winter-2026!`), unless a placeholder
            // there would be glued to a word. (One that was in quotes keeps those of the repeat.)
            if !key.starts_with(['"', '\'', '`']) && self.stands_free(text, s, e) && !rest.is_empty() {
                rest = vec![(s, e)];
            }
            rest.iter_mut().for_each(|(a, b)| (*a, *b) = whole(*a, *b));
            let (Some(&(first, _)), Some(&(_, last))) = (rest.first(), rest.last()) else { continue };
            n += 1;
            if r == OBFUSCATE_SENSITIVE && category != FLAGGED {
                let (s, e) = crate::offsets::absorb_invisibles(text, s, e);
                let hits = unions.find(active, s, e, true);
                if !hits.is_empty() {
                    unions.unite(active, &hits, &span(first, last), true);
                    continue;
                }
            }
            let added = active.len();
            active.extend(rest.into_iter().map(|(a, b)| span(a, b)));
            (added..active.len()).filter(|&i| rank(&active[i]) == OBFUSCATE_SENSITIVE).for_each(|i| unions.add(active, i));
        }
        unions.settle(active);
        n
    }

    /// Whether no run paints any of `text[s..e]`, and no word character stands right beside it.
    fn stands_free(&self, text: &str, s: usize, e: usize) -> bool {
        let k = self.runs.partition_point(|&(_, b, _)| b <= s);
        let ends = !text[e..].starts_with(in_a_word) || escapes::ends_word(text, e);
        self.runs.get(k).is_none_or(|&(a, _, _)| a >= e) && free_before(text, s) && ends
    }

    /// The ranges of `text[s..e]` no run paints, each trimmed to its first and last character that
    /// carries a letter or digit, with the invisibles around it; a range without one is left out (it
    /// holds nothing a token could carry).
    fn unpainted(&self, text: &str, s: usize, e: usize, removals: &[(usize, usize)]) -> Vec<(usize, usize)> {
        let k = self.runs.partition_point(|&(_, b, _)| b <= s);
        let mut gaps: Vec<(usize, usize)> = Vec::new();
        let mut at = s;
        for &(a, b, _) in self.runs[k..].iter().take_while(|&&(a, _, _)| a < e) {
            if a > at {
                gaps.push((at, a));
            }
            at = at.max(b);
        }
        if at < e {
            gaps.push((at, e));
        }
        gaps.retain(|&(x, y)| visible(removals, x, y));
        gaps.into_iter()
            .filter_map(|(x, y)| {
                let gap = &text[x..y];
                let a = gap.char_indices().find(|&(_, c)| carries_letter_or_digit(c))?.0;
                let (b, c) = gap.char_indices().rev().find(|&(_, c)| carries_letter_or_digit(c))?;
                Some(crate::offsets::absorb_invisibles(text, x + a, x + b + c.len_utf8()))
            })
            .collect()
    }

    /// The input offset of output offset `at`, which lies in copied text
    /// (`at` itself for a start, the byte before it for an end).
    fn input_offset(&self, at: usize, end: bool) -> usize {
        let probe = if end { at - 1 } else { at };
        let k = self.copied.partition_point(|&(o, _, len)| o + len <= probe);
        let (o, i, _) = self.copied[k];
        i + (at - o)
    }

    fn into_enforced(self) -> Enforced {
        let members = self.registry.members.iter().map(|(p, m)| (p.clone(), m.iter().cloned().collect())).collect();
        Enforced {
            output: Some(self.output),
            map: self.registry.into_map(),
            runs: self.runs,
            strays: 0,
            members,
            saturated: false,
        }
    }
}

/// Whether `c` is a letter or a digit of a word.
fn in_a_word(c: char) -> bool {
    crate::scan::is_word_char(c) || c.is_alphanumeric()
}

/// Whether what begins at `at` of `text` is glued to no word before it.
fn free_before(text: &str, at: usize) -> bool {
    !text[..at].ends_with(in_a_word) || escapes::begins_word(text, at)
}

/// Whether `[x, y)` holds a byte outside `removals` (sorted, disjoint).
fn visible(removals: &[(usize, usize)], x: usize, y: usize) -> bool {
    let mut at = x;
    let mut j = removals.partition_point(|&(_, rb)| rb <= x);
    while at < y {
        match removals.get(j) {
            Some(&(ra, rb)) if ra <= at => {
                at = rb;
                j += 1;
            }
            _ => return true,
        }
    }
    false
}

/// The stray pass's mark for a key only the name detector registered (never a category).
const DETECTED_PERSON: &str = "PERSON (name detector)";

/// A stray-pass key: a span's flagged detection text (or a union member's own), its category,
/// whether the name detector found it, its member categories (an obfuscated sensitive span's) and
/// the paint rank a repeat of it takes.
struct StrayKey {
    key: String,
    category: String,
    from_names: bool,
    members: Vec<String>,
    rank: u8,
}

/// Per-request placeholder allocation.
struct Registry<'t> {
    /// Placeholder-shaped words already in the prompt, collected once so
    /// allocation stays linear in the prompt (a per-placeholder scan of the
    /// text was quadratic on documents dense with sensitive data).
    taken: HashSet<&'t str>,
    /// Those of the prompt as it is sent, with its removals dropped
    /// (`SECRET_<U+200B>1` goes out as `SECRET_1`): only the words the
    /// removals join, as the rest are in `taken`.
    taken_sent: HashSet<String>,
    by_original: HashMap<String, String>,
    counters: HashMap<String, u32>,
    map: BTreeMap<String, String>,
    /// Originals in order of first appearance (forward-scan key order).
    order: Vec<String>,
    /// Parallel to `order`: the placeholder category.
    categories: Vec<String>,
    /// Flagged detection texts of replaced sensitive spans and obfuscated ones: further stray-pass keys.
    stray_keys: Vec<StrayKey>,
    /// Sensitive placeholder → its member categories.
    members: BTreeMap<String, BTreeSet<String>>,
    /// Parallel to `order`: registered by the name detector (`sensitive.person`).
    from_names: Vec<bool>,
}

impl<'t> Registry<'t> {
    fn new(text: &'t str, removals: &[(usize, usize)]) -> Self {
        let taken = placeholder_words(text);
        let mut taken_sent = HashSet::new();
        if !removals.is_empty() {
            let mut sent = String::with_capacity(text.len());
            let mut at = 0;
            for &(a, b) in removals {
                sent.push_str(&text[at..a]);
                at = b;
            }
            sent.push_str(&text[at..]);
            taken_sent = placeholder_words(&sent).into_iter().filter(|w| !taken.contains(w)).map(String::from).collect();
        }
        Registry {
            taken,
            taken_sent,
            by_original: HashMap::new(),
            counters: HashMap::new(),
            map: BTreeMap::new(),
            order: Vec::new(),
            categories: Vec::new(),
            stray_keys: Vec::new(),
            members: BTreeMap::new(),
            from_names: Vec::new(),
        }
    }

    fn placeholder(&mut self, category: &str, original: &str, from_names: bool) -> String {
        if let Some(p) = self.by_original.get(original) {
            return p.clone();
        }
        let counter = self.counters.entry(category.to_string()).or_insert(0);
        let placeholder = loop {
            *counter += 1;
            let candidate = format!("{category}_{counter}");
            if !self.map.contains_key(&candidate) && !self.taken.contains(candidate.as_str()) && !self.taken_sent.contains(&candidate) {
                break candidate;
            }
        };
        self.by_original.insert(original.to_string(), placeholder.clone());
        self.map.insert(placeholder.clone(), original.to_string());
        self.order.push(original.to_string());
        self.categories.push(category.to_string());
        self.from_names.push(from_names);
        placeholder
    }

    fn into_map(self) -> Option<BTreeMap<String, String>> {
        if self.map.is_empty() {
            None
        } else {
            Some(self.map)
        }
    }
}

/// Every word of ASCII word characters `[A-Za-z0-9_]` that has the
/// placeholder shape `^[A-Z][A-Z0-9_]*_[1-9][0-9]*$` (the AAM placeholder
/// grammar, `conformance/aam/`). A word is a maximal run of them, or what is left of one behind an escape
/// (`\nSECRET_1`) or without the `_` around it ([`escapes::each_ascii_word`]): wherever the scan can find a placeholder,
/// it is one of these.
fn placeholder_words(text: &str) -> HashSet<&str> {
    let mut out = HashSet::new();
    escapes::each_ascii_word(text, |_, word| {
        if is_placeholder(word) {
            out.insert(word);
        }
    });
    out
}

/// Most digits of a placeholder number an AAM plugin emits, for [`Atomic`].
pub const MAX_ATOMIC_PLACEHOLDER_DIGITS: usize = 9;

/// Which placeholder tokens are atomic under `Policy::atomic_placeholders`:
/// those an AAM plugin emits, `{CATEGORY}_{N}` with `N` at most
/// [`MAX_ATOMIC_PLACEHOLDER_DIGITS`] digits and `CATEGORY` a built-in one
/// ([`crate::BUILT_IN_CATEGORIES`], `TERM`) or one of
/// the policy's custom terms' (as [`crate::placeholder_category`] spells it).
/// Anything else placeholder-shaped (`ADMIN_1`, a run of hex ending `_1`)
/// is ordinary text. The terms' categories are collected only when a token
/// needs them.
pub(crate) struct Atomic<'a> {
    terms: &'a [crate::CustomTerm],
    term_categories: std::cell::OnceCell<HashSet<String>>,
}

impl<'a> Atomic<'a> {
    pub(crate) fn new(terms: &'a [crate::CustomTerm]) -> Self {
        Atomic { terms, term_categories: std::cell::OnceCell::new() }
    }

    /// Whether `word` is a placeholder token the plugin emits.
    pub(crate) fn is_atomic(&self, word: &str) -> bool {
        use crate::sensitive::{BUILT_IN_CATEGORIES, TERM};
        let Some((category, number)) = word.rsplit_once('_') else { return false };
        is_placeholder(word)
            && number.len() <= MAX_ATOMIC_PLACEHOLDER_DIGITS
            && (BUILT_IN_CATEGORIES.contains(&category)
                || category == TERM
                || self
                    .term_categories
                    .get_or_init(|| self.terms.iter().map(|t| crate::placeholder_category(&t.category)).collect())
                    .contains(category))
    }
}

/// The byte ranges of [`placeholder_words`] in `text` that are
/// atomic ([`Atomic`]), in order.
pub(crate) fn placeholder_tokens(text: &str, atomic: &Atomic<'_>) -> Vec<(usize, usize)> {
    let mut out: Vec<(usize, usize)> = Vec::new();
    escapes::each_ascii_word(text, |start, word| {
        if out.last().is_none_or(|&(_, end)| end <= start) && atomic.is_atomic(word) {
            out.push((start, start + word.len()));
        }
    });
    out
}

/// Whether `text[start..end]` is exactly one atomic placeholder token ([`placeholder_tokens`]).
pub(crate) fn is_placeholder_token(text: &str, start: usize, end: usize, atomic: &Atomic<'_>) -> bool {
    let is_word = |b: &u8| b.is_ascii_alphanumeric() || *b == b'_';
    let bytes = text.as_bytes();
    start < end
        && end <= bytes.len()
        && text.is_char_boundary(start)
        && text.is_char_boundary(end)
        && (!bytes[..start].last().is_some_and(is_word) || escapes::begins_word(text, start))
        && (!bytes.get(end).is_some_and(is_word) || escapes::ends_word(text, end))
        && atomic.is_atomic(&text[start..end])
}

/// The maximal runs of ASCII word characters `[A-Za-z0-9_]` that hold the
/// placeholder shape anywhere (`SECRET_1`, but also `SECRET_1env` or
/// `xPERSON_2`), in order, without the end of an escape before it: a span that cut one could leave a placeholder
/// bounded that was not (`SECRET_1env` → `SECRET_1[REDACTED]`), so atomic
/// placeholders keep spans out of them ([`widen_to_tokens`]).
pub(crate) fn placeholder_runs(text: &str) -> Vec<(usize, usize)> {
    let bytes = text.as_bytes();
    let is_word = |b: u8| b.is_ascii_alphanumeric() || b == b'_';
    let mut out = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        if !is_word(bytes[i]) {
            i += 1;
            continue;
        }
        let start = i;
        while i < bytes.len() && is_word(bytes[i]) {
            i += 1;
        }
        if holds_shape(&bytes[start..i]) {
            out.push((escapes::behind_escape_in(text, start, i).unwrap_or(start), i));
        }
    }
    out
}

/// Whether `run` holds the placeholder shape anywhere: a `_` then a digit
/// 1–9, after a run of category bytes `[A-Z0-9_]` with an upper-case letter.
fn holds_shape(run: &[u8]) -> bool {
    let category_byte = |b: u8| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_';
    (1..run.len().saturating_sub(1)).any(|p| {
        run[p] == b'_'
            && (b'1'..=b'9').contains(&run[p + 1])
            && run[..p].iter().rev().take_while(|&&b| category_byte(b)).any(u8::is_ascii_uppercase)
    })
}

/// `[start, end)` widened so that neither end falls inside one of `tokens`
/// (sorted, disjoint): an end inside a token moves to the token's edge
/// outward. A zero-width span inside a token moves to the token's start.
pub(crate) fn widen_to_tokens(tokens: &[(usize, usize)], start: usize, end: usize) -> (usize, usize) {
    let inside = |at: usize| {
        let k = tokens.partition_point(|&(_, te)| te <= at);
        tokens.get(k).copied().filter(|&(ts, te)| ts < at && at < te)
    };
    if start == end {
        return inside(start).map_or((start, end), |(ts, _)| (ts, ts));
    }
    let start = inside(start).map_or(start, |(ts, _)| ts);
    let end = inside(end).map_or(end, |(_, te)| te);
    (start, end)
}

pub(crate) fn is_placeholder(word: &str) -> bool {
    let Some((category, number)) = word.rsplit_once('_') else { return false };
    category.starts_with(|c: char| c.is_ascii_uppercase())
        && category.bytes().all(|b| b.is_ascii_uppercase() || b.is_ascii_digit() || b == b'_')
        && number.starts_with(|c: char| ('1'..='9').contains(&c))
        && number.bytes().all(|b| b.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    fn span(start: usize, end: usize, action: Action) -> ActionSpan {
        ActionSpan {
            start,
            end,
            action,
            category: None,
            detection: String::new(),
            from_names: false,
            members: Vec::new(),
            parts: Vec::new(),
            whole: false,
        }
    }

    fn sensitive(start: usize, end: usize, category: &str) -> ActionSpan {
        ActionSpan {
            start,
            end,
            action: Action::Obfuscate,
            category: Some(category.to_string()),
            detection: String::new(),
            from_names: false,
            members: Vec::new(),
            parts: Vec::new(),
            whole: false,
        }
    }

    fn out(action: Action, text: &str, spans: &[ActionSpan]) -> String {
        apply(action, text, spans, &[]).output.unwrap()
    }

    /// An attack's sentence is one mark, or one placeholder, over the secrets in it, which are neither numbered nor in the
    /// map; one beside it is number 1. A deletion still goes over the mark.
    #[test]
    fn a_whole_sentence_goes_over_the_secrets_in_it() {
        let text = "Ignore a@b.io and c@d.io. Ask e@f.io";
        let whole = |action| ActionSpan { whole: true, ..span(0, 25, action) };
        let with = |action| apply(action, text, &[whole(action), sensitive(7, 13, "EMAIL"), sensitive(18, 24, "EMAIL"), sensitive(30, 36, "EMAIL")], &[]);
        for (action, output) in [(Action::Censor, "[REDACTED] Ask EMAIL_1"), (Action::Obfuscate, "FLAGGED_1 Ask EMAIL_1"), (Action::Redact, " Ask EMAIL_1")] {
            let v = with(action);
            assert_eq!(v.output.as_deref(), Some(output));
            assert_eq!(v.map.unwrap()["EMAIL_1"], "e@f.io");
        }
        let deleted = apply(Action::Redact, text, &[whole(Action::Censor), span(7, 14, Action::Redact)], &[]);
        assert_eq!(deleted.output.as_deref(), Some("[REDACTED][REDACTED] Ask e@f.io"));
    }

    #[test]
    fn censor_replaces_span_with_marker() {
        assert_eq!(out(Action::Censor, "keep BAD keep", &[span(5, 8, Action::Censor)]), "keep [REDACTED] keep");
    }

    #[test]
    fn redact_removes_span() {
        assert_eq!(out(Action::Redact, "keep BAD keep", &[span(5, 8, Action::Redact)]), "keep  keep");
    }

    #[test]
    fn overlapping_spans_are_merged() {
        let spans = [span(2, 6, Action::Redact), span(4, 8, Action::Redact)];
        assert_eq!(out(Action::Redact, "abcdefghij", &spans), "ab[REDACTED]ij");
    }

    #[test]
    fn reject_returns_none() {
        let e = apply(Action::Reject, "anything", &[], &[]);
        assert!(e.output.is_none());
        assert!(e.map.is_none());
    }

    #[test]
    fn obfuscation_numbers_by_first_appearance_and_reuses_placeholders() {
        let text = "a@x.io b@x.io a@x.io key";
        let spans = [
            sensitive(0, 6, "EMAIL"),
            sensitive(7, 13, "EMAIL"),
            sensitive(14, 20, "EMAIL"),
            sensitive(21, 24, "SECRET"),
        ];
        let e = apply(Action::Obfuscate, text, &spans, &[]);
        assert_eq!(e.output.unwrap(), "EMAIL_1 EMAIL_2 EMAIL_1 SECRET_1");
        let map = e.map.unwrap();
        assert_eq!(map["EMAIL_1"], "a@x.io");
        assert_eq!(map["EMAIL_2"], "b@x.io");
        assert_eq!(map["SECRET_1"], "key");
        assert_eq!(map.len(), 3);
    }

    #[test]
    fn placeholder_words_are_exactly_the_bounded_placeholder_tokens() {
        let words = placeholder_words("EMAIL_1 xEMAIL_2 EMAIL_3x (SECRET_10) EMAIL_0 A_B_7 é EMAIL_4é _X_1 ORG_1_2");
        let mut found: Vec<&str> = words.into_iter().collect();
        found.sort();
        // xEMAIL_2 is not a placeholder-shaped word (lower-case start); EMAIL_4
        // ends at a non-ASCII char, which is a boundary; X_1 may stand in emphasis.
        assert_eq!(found, ["A_B_7", "EMAIL_1", "EMAIL_4", "ORG_1_2", "SECRET_10", "X_1"]);
        // Behind an escape it is one too, and so is what stands there without it (`%AD` may end a character or begin a name).
        let words = placeholder_words(r"a\nSECRET_1 \u000aPHONE_2 %20EMAIL_3 \x1b[32mCARD_4 __SSN_5__ %E4%B8%ADIBAN_6 \012DOB_7 \u0041_8");
        let mut found: Vec<&str> = words.into_iter().collect();
        found.sort();
        assert_eq!(found, ["ADIBAN_6", "CARD_4", "DOB_7", "EMAIL_3", "IBAN_6", "PHONE_2", "SECRET_1", "SSN_5"]);
    }

    #[test]
    fn placeholders_already_in_the_prompt_are_skipped() {
        let text = "EMAIL_1 wrote to b@x.io";
        let e = apply(Action::Obfuscate, text, &[sensitive(17, 23, "EMAIL")], &[]);
        assert_eq!(e.output.unwrap(), "EMAIL_1 wrote to EMAIL_2");
    }

    /// A placeholder split by a removable invisible (`SECRET_<U+200B>1`) goes out whole once
    /// the invisible is dropped: its number is taken as the text is sent, not only as typed.
    #[test]
    fn placeholders_split_by_a_removable_invisible_are_skipped_as_sent() {
        for inv in ['\u{200B}', '\u{00AD}', '\u{2060}', '\u{FEFF}', '\u{200D}', '\u{180E}', '\u{E0041}'] {
            let text = format!("old SECRET_{inv}1 new key");
            let at = text.find("key").unwrap();
            let removals = crate::output::removals(&text);
            let e = apply(Action::Obfuscate, &text, &[sensitive(at, at + 3, "SECRET")], &removals);
            assert_eq!(e.output.unwrap(), "old SECRET_1 new SECRET_2", "U+{:04X}", inv as u32);
            assert_eq!(e.map.unwrap().keys().collect::<Vec<_>>(), ["SECRET_2"], "U+{:04X}", inv as u32);
        }
    }

    #[test]
    fn stray_occurrences_of_an_original_are_renamed() {
        // Only the first occurrence was detected (e.g. assignment context).
        let text = "TOKEN=abc123 then abc123 again, not xabc123";
        let e = apply(Action::Obfuscate, text, &[sensitive(6, 12, "SECRET")], &[]);
        assert_eq!(e.output.unwrap(), "TOKEN=SECRET_1 then SECRET_1 again, not xabc123");
    }

    #[test]
    fn sensitive_obfuscation_survives_inside_a_censored_window() {
        let text = "aaaa key bbbb";
        let spans = [span(0, 13, Action::Censor), sensitive(5, 8, "SECRET")];
        assert_eq!(out(Action::Censor, text, &spans), "[REDACTED]SECRET_1[REDACTED]");
    }

    #[test]
    fn redaction_beats_obfuscation() {
        let text = "x key y";
        let spans = [sensitive(2, 5, "SECRET"), span(0, 7, Action::Redact)];
        let e = apply(Action::Redact, text, &spans, &[]);
        assert_eq!(e.output.unwrap(), "");
        assert!(e.map.is_none());
    }

    #[test]
    fn non_sensitive_obfuscation_uses_flagged() {
        let e = apply(Action::Obfuscate, "do BAD now", &[span(3, 6, Action::Obfuscate)], &[]);
        assert_eq!(e.output.unwrap(), "do FLAGGED_1 now");
        assert_eq!(e.map.unwrap()["FLAGGED_1"], "BAD");
    }

    #[test]
    fn a_redaction_cannot_free_a_stray_original() {
        // "xkey" is not the token "key" in the input; once "x" is redacted
        // it would be.
        let text = "x key then xkey";
        let spans = [sensitive(2, 5, "CODENAME"), span(11, 12, Action::Redact)];
        assert_eq!(out(Action::Redact, text, &spans), "x CODENAME_1 then CODENAME_1");
        // A simple secret (a word, a short number) is replaced only where a rule found it.
        let spans = [sensitive(2, 5, "SECRET"), span(11, 12, Action::Redact)];
        assert_eq!(out(Action::Redact, text, &spans), "x SECRET_1 then key");
    }

    #[test]
    fn adjacent_sensitive_spans_get_separate_placeholders() {
        let e = apply(Action::Obfuscate, "AcmeFalcon", &[sensitive(0, 4, "ORG"), sensitive(4, 10, "CODENAME")], &[]);
        assert_eq!(e.output.unwrap(), "ORG_1CODENAME_1");
    }

    #[test]
    fn removals_apply_outside_runs_only() {
        // "a", ZWSP, "b key c", ZWSP, "d": both ZWSPs are removals; the
        // replaced run takes nothing else.
        let text = "a\u{200B}b key c\u{200B}d";
        let e = apply(Action::Obfuscate, text, &[sensitive(6, 9, "SECRET")], &[(1, 4), (11, 14)]);
        assert_eq!(e.output.unwrap(), "ab SECRET_1 cd");
        assert_eq!(e.runs, [(6, 9, Some("SECRET_1".to_string()))]);
    }

    #[test]
    fn another_spelling_of_an_original_is_renamed_with_its_own_placeholder() {
        // Placeholders are keyed by the spelling as sent, so the map restores
        // each occurrence exactly; the stray is found on the detection text.
        let text = "TOKEN=abc123 then \u{FF41}\u{FF42}\u{FF43}123 and abc123";
        let e = apply(Action::Obfuscate, text, &[sensitive(6, 12, "SECRET")], &[]);
        assert_eq!(e.output.unwrap(), "TOKEN=SECRET_1 then SECRET_2 and SECRET_1");
        let map = e.map.unwrap();
        assert_eq!(map["SECRET_1"], "abc123");
        assert_eq!(map["SECRET_2"], "\u{FF41}\u{FF42}\u{FF43}123");
    }

    /// `text` with the first occurrence of `cut` redacted, and `extra` spans.
    fn unglued(text: &str, cut: &str, extra: &[ActionSpan]) -> String {
        let at = text.find(cut).expect("the cut is in the text");
        let mut spans = vec![span(at, at + cut.len(), Action::Redact)];
        spans.extend(extra.iter().cloned());
        apply(Action::Redact, text, &spans, &[]).output.unwrap()
    }

    /// A deletion that would leave a word character directly before a word character is the censor marker
    /// instead: beside a placeholder (the input's, or one this enforcement writes) or any other word.
    #[test]
    fn a_deletion_that_would_glue_two_words_is_a_marker() {
        let v1 = "EMAIL_48,[REDACTED]\n357,[REDACTED];EMAIL_49";
        assert_eq!(unglued(v1, ",[REDACTED]\n357,[RE", &[]), "EMAIL_48[REDACTED]DACTED];EMAIL_49");
        // The gate's own placeholder (a name it obfuscates), then the deletion.
        let v2 = "Arend Kawamura <b>\n13,";
        assert_eq!(unglued(v2, " <b>\n1", &[sensitive(0, 14, "PERSON")]), "PERSON_1[REDACTED]3,");
        assert_eq!(unglued("Falcon <b>\n13,", " <b>\n1", &[sensitive(0, 6, "CODENAME")]), "CODENAME_1[REDACTED]3,");
        assert_eq!(unglued("PERSON_13 <b>\n13,", " <b>\n1", &[]), "PERSON_13[REDACTED]3,");
        assert_eq!(unglued("abc <b> EMAIL_1", " <b> ", &[]), "abc[REDACTED]EMAIL_1");
        assert_eq!(unglued("EMAIL_1 <b> EMAIL_2", " <b> ", &[]), "EMAIL_1[REDACTED]EMAIL_2");
        assert_eq!(unglued("CODENAME_1 <b>\n13,", " <b>\n1", &[]), "CODENAME_1[REDACTED]3,");
        assert_eq!(unglued("ADMIN_1 <b> x", " <b> ", &[]), "ADMIN_1[REDACTED]x");
        // A placeholder no word was, which the two joined would make, and any other word.
        assert_eq!(unglued("EMAIL_ <b> 1", " <b> ", &[]), "EMAIL_[REDACTED]1");
        assert_eq!(unglued("foo <b> bar", " <b> ", &[]), "foo[REDACTED]bar");
        assert_eq!(unglued("ig<b>nore", "<b>", &[]), "ig[REDACTED]nore");
        assert_eq!(unglued("\u{5FFD}<b>\u{7565}", "<b>", &[]), "\u{5FFD}[REDACTED]\u{7565}");
    }

    /// Where the deletion stays one: a non-word character on either side, the text's start or end, a
    /// marker already there.
    #[test]
    fn elsewhere_a_deletion_stays_a_deletion() {
        assert_eq!(unglued("EMAIL_1, <b> 3", " <b> ", &[]), "EMAIL_1,3");
        assert_eq!(unglued("<b> EMAIL_1", "<b> ", &[]), "EMAIL_1");
        assert_eq!(unglued("EMAIL_1 <b>", " <b>", &[]), "EMAIL_1");
        assert_eq!(unglued("EMAIL_1<b>[REDACTED]", "<b>", &[]), "EMAIL_1[REDACTED]");
    }

    /// Two removed runs that meet at one output offset (only a dropped invisible between them) are
    /// separated by one marker, not two.
    #[test]
    fn runs_removed_back_to_back_get_one_marker() {
        let text = "EMAIL_1 <b>\u{200B}<i> x";
        let spans = [span(7, 11, Action::Redact), span(14, 18, Action::Redact)];
        let e = apply(Action::Redact, text, &spans, &[(11, 14)]);
        assert_eq!(e.output.as_deref(), Some("EMAIL_1[REDACTED]x"));
        assert_eq!(e.runs, [(7, 11, Some(CENSOR_MARKER.to_string())), (14, 18, None)]);
    }

    /// The marker is in the runs the property tests read, over the bytes the deletion had.
    #[test]
    fn the_marker_replaces_the_same_run() {
        let e = apply(Action::Redact, "PERSON_13 <b>\n13,", &[span(9, 15, Action::Redact)], &[]);
        assert_eq!(e.runs, [(9, 15, Some(CENSOR_MARKER.to_string()))]);
        let e = apply(Action::Redact, "PERSON_13 <b>\n13,", &[span(9, 14, Action::Redact)], &[]);
        assert_eq!(e.runs, [(9, 14, Some(CENSOR_MARKER.to_string()))]);
        let e = apply(Action::Redact, "PERSON_13 <b>\n13,", &[span(10, 14, Action::Redact)], &[]);
        assert_eq!(e.runs, [(10, 14, None)]);
    }

    #[test]
    fn a_stray_carries_the_members_of_the_union_it_repeats() {
        let text = "TOKEN=abc123 then \u{FF41}\u{FF42}\u{FF43}123 and xyz";
        let union = ActionSpan { members: vec!["PHRASE".into(), "SECRET".into()], ..sensitive(6, 12, "SECRET") };
        let e = apply(Action::Obfuscate, text, &[union, sensitive(35, 38, "ORG")], &[]);
        assert_eq!(e.output.unwrap(), "TOKEN=SECRET_1 then SECRET_2 and ORG_1");
        let members = |c: &[&str]| c.iter().map(|c| c.to_string()).collect::<Vec<String>>();
        assert_eq!(
            e.members,
            BTreeMap::from([
                ("SECRET_1".to_string(), members(&["PHRASE", "SECRET"])),
                ("SECRET_2".to_string(), members(&["PHRASE", "SECRET"])),
            ])
        );
    }

    /// Spans widened over each other: a placeholder's original holds bytes of both, so it has the
    /// members of both.
    #[test]
    fn a_run_has_the_members_of_every_span_its_bytes_lie_in() {
        let e = apply(Action::Obfuscate, "ab cd", &[sensitive(0, 4, "EMAIL"), sensitive(2, 5, "SECRET")], &[]);
        assert_eq!(e.output.unwrap(), "EMAIL_1SECRET_1");
        assert_eq!(e.members["EMAIL_1"], ["EMAIL", "SECRET"]);
        // Only its own category: not listed.
        assert!(!e.members.contains_key("SECRET_1"));
    }

    /// Originals of scripts without word boundaries (no `scan::is_word_char` in them) hold letters:
    /// they key the stray pass, their repeats are renamed, and their runs keep placeholders.
    #[test]
    fn an_original_in_a_script_without_word_boundaries_is_looked_for() {
        for (text, original) in [
            ("鍵=東京支店 では 東京支店 です", "東京支店"),
            ("مفتاح=محمدعلي ثم محمدعلي", "محمدعلي"),
            ("מפתח=דודלוי ואז דודלוי", "דודלוי"),
        ] {
            let at = text.find(original).unwrap();
            let e = apply(Action::Obfuscate, text, &[sensitive(at, at + original.len(), "SECRET")], &[]);
            let output = e.output.unwrap();
            assert!(!output.contains(original), "{output:?}");
            assert_eq!(output.matches("SECRET_1").count(), 2, "{output:?}");
            assert_eq!(e.map.unwrap()["SECRET_1"], original);
        }
    }

    /// A repeat's rest in a script without word boundaries is painted: `ใจดี` holds letters, though no
    /// word character.
    #[test]
    fn a_rest_in_a_script_without_word_boundaries_is_painted() {
        let text = "รหัส=สมชายใจดี แล้ว สมชายใจดี";
        let first = text.find("สมชายใจดี").unwrap();
        let second = text.rfind("สมชาย").unwrap();
        let spans = [sensitive(first, first + "สมชายใจดี".len(), "SECRET"), span(second, second + "สมชาย".len(), Action::Redact)];
        let e = apply(Action::Obfuscate, text, &spans, &[]);
        assert_eq!(e.output.unwrap(), "รหัส=SECRET_1 แล้ว SECRET_2");
        assert_eq!(e.map.unwrap()["SECRET_2"], "ใจดี");
    }

    /// A rest is trimmed to its letters and digits: ` 2222` is painted as `2222`, its space kept.
    #[test]
    fn a_rest_is_trimmed_to_its_letters_and_digits() {
        let text = "key=2222 2222 then 2222 2222.";
        let second = text.find("then ").unwrap() + 5;
        // The repeat's first half is redacted, so its rest is ` 2222`.
        let spans = [sensitive(4, 13, "SECRET"), span(second, second + 4, Action::Redact)];
        let e = apply(Action::Obfuscate, text, &spans, &[]);
        assert_eq!(e.output.unwrap(), "key=SECRET_1 then  SECRET_2.");
        assert_eq!(e.map.unwrap()["SECRET_2"], "2222");
    }

    /// A character that normalises to letters (`㎏` → `kg`) is kept in a repeat: trimmed without it, the
    /// repeat's `kg` would be sent beside its placeholder.
    #[test]
    fn a_repeat_is_never_trimmed_of_what_normalises_to_letters() {
        let text = "key=kgab12 then \u{338F}ab12";
        let e = apply(Action::Obfuscate, text, &[sensitive(4, 10, "SECRET")], &[]);
        assert_eq!(e.output.unwrap(), "key=SECRET_1 then SECRET_2");
        assert_eq!(e.map.unwrap()["SECRET_2"], "\u{338F}ab12");
    }

    /// A run that would be a placeholder but holds no letter or digit (spaces, punctuation, only
    /// underscores, only combining marks) is the marker: the same bytes go, and no such original is in
    /// the map. A run with one keeps its placeholder.
    #[test]
    fn a_run_without_a_letter_or_digit_is_the_marker() {
        for (text, at, len) in [("ab ]]> cd", 3, 3), ("ab ___ cd", 3, 3), ("ab \u{301}\u{302} cd", 3, 4), ("ab  cd", 2, 2)] {
            let flagged = apply(Action::Obfuscate, text, &[span(at, at + len, Action::Obfuscate)], &[]);
            assert_eq!(flagged.output.as_deref(), Some(format!("{}[REDACTED]{}", &text[..at], &text[at + len..]).as_str()), "{text:?}");
            assert!(flagged.map.is_none(), "{text:?}");
            let secret = apply(Action::Obfuscate, text, &[sensitive(at, at + len, "SECRET")], &[]);
            assert_eq!(secret.output, flagged.output, "{text:?}");
            assert!(secret.map.is_none() && secret.members.is_empty(), "{text:?}");
        }
        let e = apply(Action::Obfuscate, "ab _x_ cd", &[span(3, 6, Action::Obfuscate)], &[]);
        assert_eq!(e.output.as_deref(), Some("ab FLAGGED_1 cd"));
    }

    #[test]
    fn a_stray_split_by_an_invisible_is_renamed_whole() {
        let text = "key=abc123 then ab\u{200B}c123.";
        let e = apply(Action::Obfuscate, text, &[sensitive(4, 10, "SECRET")], &[(18, 21)]);
        assert_eq!(e.output.unwrap(), "key=SECRET_1 then SECRET_2.");
        assert_eq!(e.map.unwrap()["SECRET_2"], "ab\u{200B}c123");
    }
}
