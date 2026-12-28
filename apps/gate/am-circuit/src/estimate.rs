//! The latency estimate: what a lint-clean circuit adds to one segment's judgment at p50, over the
//! fixed pipeline, on the reference machine ([`REFERENCE_SHORT_P50`](super::REFERENCE_SHORT_P50)'s),
//! from its shape alone ([`Shape`]). Deterministic, so quis can check it on every start: it refuses
//! to start with a circuit (`circuit.mode` on or shadow) whose estimate is over
//! [`ADDED_P50_LIMIT`](super::ADDED_P50_LIMIT), and `quis circuit check` refuses the same circuits
//! before its dry run measures the rest.
//!
//! What it means in phase 1: **quis starts only the built-in shape, one judge step and no
//! condition** (nor a `dynamic` around it). That is a rule of its own, which quis checks first
//! (`config::over_the_estimate`), with this estimate behind it; the constants agree with it today,
//! and a recalibration can't change it. `quis circuit check --experiment` dry-runs anything
//! else the lint accepts. The built-in circuit's own run adds up to about 36 µs to a 10 KB segment
//! under load, and a condition about 16 µs more there, so a circuit with a condition would be
//! borderline. A second judge step judges the same segment again, a whole judgment (about 1.5 ms
//! at 10 KB), and is over the limit on its own (with `params` fixed to the segment, it would judge
//! the same anyway).
//!
//! **Calibration.** Each constant is what one unit of the shape adds, measured in an optimised
//! build in CPU time, scaled to the reference machine by the fixed pipeline's p50 on the
//! conformance prompts against [`REFERENCE_VECTORS_P50`](super::REFERENCE_VECTORS_P50), on two
//! classes: the prompts `quis circuit check` judges (the conformance vectors, as user text and as a
//! document) and the latency job's 10 KB class (the limit holds at every size up to 10 KB). Each
//! constant is **the larger of the two, rounded up by about a tenth**, so the estimate errs high:
//! on 10 KB the judgment leaves the caches cold and the state holds more signals, and the circuit's
//! own work costs up to half as much again. `tests/circuit_estimate.rs` (`circuit-checks.sh cost`)
//! prints each unit's two figures beside its constant, checks that the estimate and the
//! measurement agree on every circuit that is clearly under or over the limit, and that every
//! circuit the estimate admits measures under 0.8 of the limit (a tripwire, on the median of three).
//!
//! **To recalibrate** (a new electricity commit, another reference machine, a quiet machine's
//! figures): run
//! `cargo test --release -p aam-core --features circuit --test circuit_estimate -- --nocapture`,
//! set each constant to the larger printed figure rounded up by a tenth, and keep the agreement
//! test green. Figures from a quiet machine are lower, so they only ever narrow the margins.
//!
//! The estimate is the typical case, what the dry run and the latency job measure. The worst case,
//! a prompt that fills every judgment with 256 signal names, is the lint's caps' to bound
//! (`tests/circuit_condition_cost.rs`).

use std::time::Duration;

use super::lint::Shape;
use super::packcost;

// Measured 2026-10-19 on the reference machine (M2 Max, optimised build) at a 1-minute load of
// 21 to 46, 25 passes over the 10 KB class: the larger of the two classes' figures in each
// comment (conformance / 10 KB), before rounding up. A quiet machine measures less (the latency
// job gave the built-in circuit +15 µs on its 10 KB class at load 15), so these err high.

/// The built-in circuit's own run over the fixed pipeline: the context, the root container, the
/// one judge step's bookkeeping and the output, in µs: 12.1–12.5 / 22.2–35.8.
pub const RUN_US: f64 = 40.0;
/// Each judge step after the first: another judgment of the segment and its step's bookkeeping:
/// 15–18 / 1,445–1,501, a whole judgment of 10 KB. Kept well above it.
pub const JUDGE_US: f64 = 2_500.0;
/// Each `if`: its condition parsed twice, the state projected for it, its meta: 11.3–13.4 /
/// 13.2–15.8.
pub const CONDITION_US: f64 = 18.0;
/// Each `dynamic`: its scope and meta. Measured directly, the judge step in a dynamic against the
/// built-in circuit: 2.1–4.1 / up to 13.8 (the agreement test's tripwire caught the judge step in a
/// dynamic at 44.4 µs on 10 KB, the built-in circuit at 30.6, when this was 9.5).
pub const DYNAMIC_US: f64 = 16.0;
/// Each node of the conditions' trees (a comparison's operands): 1.8–2.4 / 1.8–2.6.
pub const NODE_US: f64 = 3.0;
/// Each node the parser reaches from the top of its grammar, on top of [`NODE_US`] (a list's items,
/// a map's keys and values, a named call's arguments): 2.8–4.6 / 2.2–5.1.
pub const DESCENT_US: f64 = 6.0;
/// Each `(`, and each `!` and `-` the parser folds away: no node of the tree, a descent of the
/// grammar each: 4.0–5.6 / 3.7–4.9.
pub const PAREN_US: f64 = 6.5;
/// Each state read: 3.9–11.4 / 3.9–11.4 (more on a prompt of many signals).
pub const READ_US: f64 = 13.0;
/// Each comprehension, beyond its nodes and its read: within the noise of 0 on these prompts
/// (−16.3 to −2.1 / −16.9 to −2.4: they hold few signals).
pub const COMPREHENSION_US: f64 = 5.0;
/// Each node a comprehension's body evaluates per element: −0.3–1.6 / −0.4–2.1.
pub const LOOP_NODE_US: f64 = 2.5;
/// Each byte of the conditions, all ASCII (the lint refuses any other character, which costs the
/// lexer several µs): 0.019–0.029 / 0.024–0.043.
pub const BYTE_US: f64 = 0.05;

/// What a circuit of `shape` adds per segment at p50 on the reference machine.
pub fn added(shape: &Shape) -> Duration {
    let c = &shape.cost;
    let us = RUN_US
        + shape.judges.saturating_sub(1) as f64 * JUDGE_US
        + shape.conditions as f64 * CONDITION_US
        + shape.dynamics as f64 * DYNAMIC_US
        + (c.nodes - c.parse_only) as f64 * NODE_US
        + c.descents as f64 * DESCENT_US
        + c.parse_only as f64 * PAREN_US
        + c.reads as f64 * READ_US
        + c.comprehensions as f64 * COMPREHENSION_US
        + c.loop_nodes as f64 * LOOP_NODE_US
        + c.bytes as f64 * BYTE_US;
    Duration::from_secs_f64(us / 1e6)
}

// --- the step-by-step circuit
//
// The limit (2026-10-27): **1 ms added per 10 KB segment, charged at the worst over
// realistic text kinds**, CPU p50 against the fixed pipeline, on the reference machine. The kinds
// are the calibration classes ([`CLASSES`]): prose, injections, a secrets-dense document and a
// name-dense one (and name-dense with names on, only where the policy turns names on), and prose
// and injections again with typographic punctuation (a curly apostrophe, an em dash, an ellipsis:
// real prose seldom is pure ASCII, and the other kinds but name-dense are), prose that never
// repeats a sentence, with the same punctuation (a repeated sentence leaves the matchers' caches
// warm), and fresh texts of each kind, smart-quoted prose among them. A path is charged on each
// class by what runs on it, and its estimate is its costliest class: the floor's steps over the
// fixed pipeline, each optional step's bookkeeping, each pack's own work by how it is matched
// ([`pack_charge`]: counts of its matchers' work on the class's texts, a Unicode word boundary's
// slowest matcher on every text with a non-ASCII byte), each term set by its terms, a stricter
// policy's decision, the floor's own enforcement joined where an addition finds something ([`PASS`]
// where it does on the class's texts, else [`ONCE`] for any set and any pack: one occurrence runs
// it), and each signal condition electricity evaluates. A model condition costs a run nothing: it
// is resolved when the circuit loads. Personal names (`am_names`) are the policy's own detection
// cost, not charged: a path that turns them on says so ([`PathEstimate::names`]); the floor's pass
// they trigger is charged. Each constant is its class's measured figure plus about a tenth, as
// `examples/circuit_steps_latency.rs` (aam-core) prints it; quis refuses to start with a circuit
// any of whose paths is over [`STEPS_LIMIT`].
//
// **Text full of a list's or a pack's own words is not charged** (decided 2026-10-27): what one
// costs there grows with its matches, which the prompt decides, so no static charge bounds it at a
// useful figure. The engine's caps bound it, as they do without circuits (a set's term search, a
// pack's 1,024 signals), and `quis circuit explain` prints, on its own line for each set and pack,
// what it adds at most there: [`dense_set_us`], [`dense_pack_us`].

/// The most a step-by-step circuit's path may add to one 10 KB segment's judgment, at its worst
/// over the calibration classes.
pub const STEPS_LIMIT: Duration = Duration::from_micros(1_000);

/// The size classes a path is charged on (the latency job's: the bench corpus's prompts).
pub const CLASSES: [&str; 17] = [
    "short",
    "10 KB clean",
    "10 KB injections",
    "10 KB sensitive",
    "10 KB name-dense",
    "10 KB name-dense, names on",
    "10 KB prose, typographic",
    "10 KB injections, typographic",
    "10 KB varied prose, typographic",
    "10 KB prose, fresh",
    "10 KB prose, typographic, fresh",
    "10 KB injections, fresh",
    "10 KB injections, typographic, fresh",
    "10 KB sensitive, fresh",
    "10 KB name-dense, fresh",
    "10 KB name-dense, names on, fresh",
    "10 KB prose, smart quotes, fresh",
];
/// The classes that count only where the policy turns personal names on.
const NAMES_ON: [usize; 2] = [5, 15];

// Measured 2026-10-27 on the reference machine (M2 Max, release with LTO, paired in process, 60
// rounds a class) in three runs at a 1-minute load of 10.9 → 8.6, 5.5 → 4.9 and 5.8 → 6.4 (the
// last the median of three): each comment gives the largest of the runs' medians by class (short / clean / injections / sensitive / name-dense
// / name-dense with names on), before the tenth. The joined pass is a set that matches against one
// that doesn't. The two typographic classes came later on 2026-10-27, from seven runs at loads
// 4.6–12.7 (the second-largest median plus a tenth), each never charged below its ASCII kind
// (clean prose, injections): the comments give them last, as "typographic".
// The varied typographic prose (prose that never repeats a sentence) came after them, the same day,
// from seven runs at loads 2.8–4.8, by the same method, never below clean prose: the comments give
// it last, as "varied".

// The refit of 2026-10-28, every unit on the seven fresh-text columns too: seven runs at loads 4.4
// to 15.6, each below 16 throughout (an eighth, whose load passed 19, discarded), each figure the second-largest median plus a tenth, never below
// the figure before it, and a fresh column never below its repeated kind's. The figures before the
// tenth, short to the last fresh column: the floor 54.2 / 79.8 / 73.8 / 87.0 / 79.1 / 105.2 / 75.2 /
// 76.4 / 98.2 / 106.5 / 105.8 / 95.1 / 101.6 / 113.4 / 120.3 / 130.7; the joined pass 19.7 / 90.0 /
// 90.0 / 235.1 / 334.2 / 632.6 / 283.7 / 281.2 / 274.8 / 80.2 / 307.0 / 81.0 / 273.5 / 359.2 /
// 401.3 / 804.3; names 14.5 / 98.7 / 105.8 / 174.4 / 1,257.0 / 1,233.9 / 135.1 / 128.3 / 288.7 /
// 253.0 / 281.5 / 252.6 / 291.2 / 296.2 / 1,766.3 / 1,750.3; a stricter policy (with its step) 6.6
// / 12.7 / −17.2 / 42.9 / 22.4 / 110.0 / 7.3 / −21.3 / 32.0 / 26.3 / 12.7 / −37.5 / −27.1 / 41.5 /
// 22.3 / 115.2; a set of 50 terms and of 1,000 (with its step) at most 33.3 and 31.8.

// The second refit of 2026-10-28: seven runs of the latency job at 1-minute loads of 3.8 to 12.8, each
// below 16 throughout (five more, whose loads passed 16 or which overlapped, discarded), by the same
// method. The seventeenth kind, smart-quoted fresh prose, measured the floor 88.7, a stricter policy
// 6.4 (with its step), the joined pass 274.5 and names 283.8 before the tenth: each charged as fresh
// typographic prose, which is more. The single-occurrence pass (ONCE) and the pass where a pack
// fires (PACK_FIRED) were fitted; their figures before the tenth are in their comments.

/// v2's seven floor steps over the fixed pipeline: 49.8 / 73.0 / 69.7 / 81.7 / 82.3 / 111.6;
/// typographic, at most 58.8 / 52.1 (charged as clean prose and injections); varied 61.0 (charged as
/// clean prose).
pub const FLOOR: [f64; 17] = [60.0, 88.0, 82.0, 96.0, 91.0, 123.0, 83.0, 85.0, 109.0, 118.0, 117.0, 105.0, 112.0, 125.0, 133.0, 144.0, 117.0];
// A pack's own work, by how it is matched: each constant fitted on the pack zoo's counts
// (`packcost::pack_work`) and figures in seven runs of the latency job at 1-minute loads of 4.4 to
// 15.6, each below 16 throughout (2026-10-28): the smallest constants, by a linear program, for
// which no realistic zoo pack on any of the sixteen kinds is charged below its second-largest
// median of the seven (counted past its cap, a pack is refused and left out), then plus a tenth.
// The figures before the tenth are in each comment.

/// A pack's own work with nothing to match, by class: its step's call, `detect` over the text and
/// its folded copies, before what its matchers read (below). Before the tenth, 0.4 / 23.5 / 26.9 /
/// 70.0 / 17.0 / 88.9 / 9.9 / 25.9 / 37.3 / 33.8 / 25.1 / 33.7 / 34.4 / 43.4 / 47.0 / 107.8; smart
/// quotes as fresh typographic prose (the second refit's runs need no more of it on any kind).
pub const PACK_BASE: [f64; 17] = [1.0, 26.0, 30.0, 77.0, 19.0, 98.0, 11.0, 29.0, 42.0, 38.0, 28.0, 38.0, 38.0, 48.0, 52.0, 119.0, 28.0];
/// The joined pass on a path where a pack's rules fire on the class's texts (and no stricter
/// policy may change their action, which is [`PASS`]): the floor's enforcement joined to the
/// verdict's, with the pack's spans and signals, once a path. Fitted on the zoo's figures where
/// their rules fire, over what each pack's own charge is there: before the tenth 0 / 0 / 31.0 /
/// 100.7 / 0 / 0 / 0 / 30.1 / 0 / 0 / 0 / 0 / 0 / 241.0 / 164.4 / 475.3 / 0 (0 where none fires),
/// each below a tenth more than [`ONCE`], which it is never below: so it is `ONCE` on every kind
/// today, kept apart because the zoo where rules fire is what holds it.
pub const PACK_FIRED: [f64; 17] = [16.0, 25.0, 38.0, 192.0, 266.0, 563.0, 254.0, 261.0, 268.0, 49.0, 261.0, 52.0, 246.0, 299.0, 307.0, 750.0, 291.0];
/// Each byte a pack's regex set's search reads ([`packcost::Work::bytes`]): with a fast literal
/// prefilter (memchr, memmem, Teddy: it skips to candidates), a slow one (Aho-Corasick, a byte set:
/// about a lazy DFA's speed), and none (the lazy DFA reads every byte): 0.00033, 0.0031 and 0.0027;
/// and each candidate the prefilter finds (0: the bytes carry it).
pub const FAST_PREFILTER_BYTE_US: f64 = 0.000368;
pub const SLOW_PREFILTER_BYTE_US: f64 = 0.003443;
pub const DFA_BYTE_US: f64 = 0.002986;
pub const CANDIDATE_US: f64 = 0.000000;
/// Each state the set's lazy DFA builds on fresh text, and each byte of the NFA states they hold
/// ([`packcost::Work::states`], [`packcost::Work::state_bytes`]): 0.065 and 0.0017.
pub const STATE_US: f64 = 0.071548;
pub const STATE_BYTE_US: f64 = 0.001892;
/// Each byte the fired rules' own lazy DFAs' caches grow by ([`packcost::Work::rule_built`]): 0.0014.
pub const RULE_BUILT_US: f64 = 0.001504;
/// Each NFA state the PikeVM steps where the set's lazy DFA gives up ([`packcost::Work::pike`]), and
/// each one a fired rule's own search's fallback steps ([`packcost::Work::rule_pike`]): 0.0096 and
/// 0.0066 (the zoo's shapes measure 4.3 to 9.9 ns a step of the set's).
pub const PIKE_STEP_US: f64 = 0.010590;
pub const RULE_PIKE_STEP_US: f64 = 0.007255;
/// Each rule that fires on a text ([`packcost::Work::fired`]), its own search: 6.1.
pub const FIRED_RULE_US: f64 = 6.721627;
/// Each byte a pack's literal rules' automaton reads, and its charset rules' scan: 0.00030 and
/// 0.0043.
pub const LITERAL_BYTE_US: f64 = 0.000335;
pub const CHARSET_BYTE_US: f64 = 0.004702;
/// A stricter policy's decision (its joins over every span; nothing changed, so no joined pass),
/// with its step: the first figures 10.9 / 14.1 / 5.4 / 43.1 / 13.9 / 93.4; seven later runs
/// (2026-10-27), the second largest, 8.7 / 14.2 / −19.5 / 48.7 / 46.4 / 108.5 (a quiet run measured
/// 25.4 on name-dense text against the first charge, 15 with the step's 8); typographic 6.3 /
/// −27.3 (charged as clean prose and injections); varied 26.1.
pub const STRICTER: [f64; 17] = [12.0, 16.0, 6.0, 54.0, 52.0, 120.0, 16.0, 6.0, 29.0, 29.0, 29.0, 6.0, 6.0, 54.0, 52.0, 120.0, 29.0];
/// The floor's own enforcement joined, its replaced runs joined to the verdict's, and the added
/// matches' union and placeholders (a set that matches, against one that doesn't): 17.2 / 91.1 /
/// 97.1 / 244.5 / 367.3 / 630.3 (seven later runs, the second largest: 21.9 short, 94.0 clean and
/// 633.3 names on, which raise those three); typographic, from their seven runs, the second
/// largest, 292.6 / 267.4; varied, from its own, 263.2.
pub const PASS: [f64; 17] = [25.0, 104.0, 107.0, 269.0, 404.0, 697.0, 322.0, 310.0, 303.0, 303.0, 338.0, 107.0, 310.0, 396.0, 442.0, 885.0, 338.0];
/// The joined pass where an addition finds one thing (a set's term once, or a pack's rule firing
/// once, in a text whose calibration counterpart holds none): the floor's own enforcement joined to
/// the verdict's, and the one occurrence's span, placeholder and its rule's own search. Charged for
/// any set and any pack with rules on every kind where [`PASS`] or [`PACK_FIRED`] isn't (one
/// occurrence is realistic text; only text full of the words is the dense lines'). Fitted on the
/// latency job's single-occurrence units (v2 with a 50-term set whose term occurs once, and with
/// the `(?-u:\b)` secret-scanner and codename packs one of whose rules fires once, each against v2
/// on the same texts), over what their own charge is: before the tenth 14.3 / 21.8 / 34.0 / 174.2
/// / 241.4 / 511.4 / 230.7 / 236.6 / 242.9 / 44.1 / 237.2 / 46.7 / 223.1 / 271.3 / 279.0 / 681.2 /
/// 264.2 (with no keyed span to join, clean prose and injections run no pass: what they measure
/// there is one occurrence's span and its rule's own search).
pub const ONCE: [f64; 17] = [16.0, 25.0, 38.0, 192.0, 266.0, 563.0, 254.0, 261.0, 268.0, 49.0, 261.0, 52.0, 246.0, 299.0, 307.0, 750.0, 291.0];
/// `am_names` over the fixed pipeline with names off, by class, beyond v2: the policy's own detection
/// cost (by design), not charged against the limit, printed on its own line: 17.0 / 111.2
/// / 149.2 / 183.3 / 1,342.1 / 1,342.1. (Against the pipeline with names on in the policy, `am_names` costs
/// +690 µs more on name-dense text: the floor's pass and the union over every name.) Typographic,
/// the second largest of seven runs: 132.4 / 124.2; varied 267.3 (its capitalised sentence starts
/// and possessives are name candidates).
pub const NAMES: [f64; 17] = [19.0, 122.0, 164.0, 202.0, 1476.0, 1476.0, 149.0, 164.0, 318.0, 318.0, 318.0, 278.0, 321.0, 326.0, 1943.0, 1926.0, 318.0];
/// Each optional step's own bookkeeping (`am_names`, `am_terms`, `am_pack`, `am_tighten`).
pub const STEP_US: f64 = 8.0;
/// A term set's two scans, beside its terms (a set of 50 that matches nothing: at most +47.0 with
/// its step; of 1,000: +24.5).
pub const SET_US: f64 = 35.0;
/// Each term of a set.
pub const TERM_US: f64 = 0.02;
/// Each signal a pack yields on its busiest calibration text (`RulePack::calibrated_matches`).
pub const PACK_MATCH_US: f64 = 0.1;
/// Each rule a cap cut on a calibration text (`RulePack::calibrated_cut_rules`).
pub const PACK_CUT_US: f64 = 20.0;
/// A signal condition evaluated by electricity on every run, beside phase 1's per-node figures.
pub const SIGNAL_CONDITION_US: f64 = 40.0;
/// The segment the limit and the dense lines are figured on, in bytes.
pub const SEGMENT_BYTES: usize = 10 * 1024;
/// On text full of a set's own terms: each occurrence's enforcement (its span in the union rule,
/// its placeholder, the stray pass keyed on it, the floor's runs joined), beyond the set's charge on
/// the classes. Measured (the latency job's dense rows, both built-ins): 1,000 distinct words each
/// once, +1,806–1,842 µs over the fixed pipeline, about 1.28 µs an occurrence beyond the set's
/// 558 on the classes (a build with LTO off, +2,113: 1.56); one 2-letter term repeated
/// 3,413 times, +1,752 (0.36); ten repeated, +751.
pub const DENSE_TERM_US: f64 = 1.75;
/// On text full of a pack's own words: each signal's (its span decided and painted, the floor's
/// runs joined), beyond the pack's charge on the classes. Measured: 1,000 literal rules, one word
/// each, +1,102–1,163 µs, about 0.46 µs a signal beyond the pack's 705 on the classes (a build with
/// LTO off, +1,335: 0.66); 16 rules flooding the 1,024-signal cap, +444.
pub const DENSE_SIGNAL_US: f64 = 1.0;
/// The most signals a pack yields on one text read (gate-core's `MAX_SIGNALS_PER_PACK`).
pub const PACK_SIGNAL_CAP: usize = 1_024;

/// What one path of a step-by-step circuit adds.
#[derive(Debug, Clone, PartialEq)]
pub struct PathEstimate {
    /// The path's label (`1--`, …; empty for a circuit without model conditions).
    pub label: String,
    /// What it adds per segment at its worst, on the reference machine: its costliest class.
    pub added: Duration,
    /// That class ([`CLASSES`]).
    pub class: &'static str,
    /// It turns personal names on (`am_names`): their detection is the policy's own cost.
    pub names: bool,
}

/// One set's or pack's dense line: what v2 with it alone adds, at most, on a 10 KB segment full of
/// its own words ([`dense_set_us`], [`dense_pack_us`]).
#[derive(Debug, Clone, PartialEq)]
pub struct DenseLine {
    /// A term set (else a rule pack).
    pub set: bool,
    /// Its configured name.
    pub name: String,
    pub added: Duration,
}

/// What a pack's charge reads of it: its rules by kind, its calibrated counts, whether a regex rule
/// holds a Unicode word boundary, and its matching work on each class ([`packcost::pack_work`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct PackSize {
    pub calibrated_matches: usize,
    pub calibrated_cut_rules: usize,
    pub regex_rules: usize,
    pub literal_rules: usize,
    pub charset_rules: usize,
    pub unicode_word_boundary: bool,
    /// Whether its regex rules share a literal prefilter, and a fast one.
    pub prefilter: bool,
    pub prefilter_fast: bool,
    /// The bytes it reads on each class, per text (the text and its folded copies).
    pub bytes: [u64; CLASS_COUNT],
    /// Its regex set's work on each class, per text.
    pub work: [packcost::Work; CLASS_COUNT],
}

impl PackSize {
    /// Whether the pack finds something on class `c`'s texts: a regex rule fires there (the
    /// replay's count), or it has literal or charset rules that match a calibration text (not
    /// replayed: counted as finding something on every class).
    pub fn fires(&self, c: usize) -> bool {
        self.work[c].fired > 0 || (self.literal_rules + self.charset_rules > 0 && self.calibrated_matches > 0)
    }
}

/// What a term set's charge reads of it: its terms, and on which classes one of them may occur
/// (a term a substring of a class's text, cases folded: what the set's search could find).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SetSize {
    pub terms: usize,
    pub matches: [bool; CLASS_COUNT],
}

/// What a set's charge reads of `terms` (off the request path: once per set, when a circuit naming
/// it loads).
pub fn set_size(terms: &[gate_core::CustomTerm]) -> SetSize {
    let values: Vec<String> = terms.iter().map(|t| t.value.to_lowercase()).filter(|v| !v.is_empty()).collect();
    SetSize {
        terms: terms.len(),
        matches: std::array::from_fn(|c| {
            let (texts, _) = crate::calibration::class_texts(c);
            texts.iter().any(|t| {
                let t = t.to_lowercase();
                values.iter().any(|v| t.contains(v.as_str()))
            })
        }),
    }
}

/// How many classes a path is charged on ([`CLASSES`]).
pub const CLASS_COUNT: usize = CLASSES.len();

/// What a path is charged on each class (`None`: a name-dense class with names on, where the policy
/// leaves them off): [`path_by_class`], `Circuit::estimates_by_class`.
pub type ClassCharges = [Option<f64>; CLASS_COUNT];

/// What a pack whose count stopped at a cap is charged at least, µs: four times the limit.
pub const CAPPED_US: f64 = 4_000.0;
/// The PikeVM's steps a class's count stops at (over its texts, at most six: worth [`CAPPED_US`] a
/// text at least), and the bytes the set's lazy DFA may build on a class's texts before its count
/// stops: 1 MiB, three times what the zoo's largest realistic pack builds (1,000 rules, 344 KB on
/// three fresh 10 KB texts of injections). Past it the fast matcher builds a state at nearly every
/// byte (the zoo's pathological pack builds 1.4 MB a text and costs 4–5 ms). A capped pack is
/// charged at least [`CAPPED_US`]: refused.
pub const PIKE_CAP: u64 = (4.0 * CAPPED_US / RULE_PIKE_STEP_US) as u64;
pub const BUILT_CAP: u64 = 1 << 20;

/// What a pack's charge reads of `pack`: its counts on every class (milliseconds, off the request
/// path). The counts depend on its regex rules alone, so they are remembered for the last few sets
/// of patterns: the gate's log line, each circuit naming the pack and `quis circuit explain` count
/// a pack once, and packs of the same rules under other ids too.
pub fn pack_size(pack: &gate_core::RulePack) -> PackSize {
    use sha2::{Digest, Sha256};
    static COUNTED: std::sync::Mutex<Vec<([u8; 32], std::sync::Arc<packcost::PackWork>)>> = std::sync::Mutex::new(Vec::new());
    let mut hash = Sha256::new();
    for p in pack.regex_patterns() {
        hash.update(p.as_bytes());
        hash.update([0]);
    }
    let key: [u8; 32] = hash.finalize().into();
    let known = COUNTED.lock().unwrap_or_else(|e| e.into_inner()).iter().find(|(k, _)| *k == key).map(|(_, w)| w.clone());
    let counted = known.unwrap_or_else(|| {
        let work = std::sync::Arc::new(packcost::pack_work(pack, CLASS_COUNT, PIKE_CAP, BUILT_CAP));
        let mut all = COUNTED.lock().unwrap_or_else(|e| e.into_inner());
        if all.len() >= 64 {
            all.remove(0);
        }
        all.push((key, work.clone()));
        work
    });
    let (literal_rules, charset_rules) = pack.literal_and_charset_rule_counts();
    PackSize {
        calibrated_matches: pack.calibrated_matches(),
        calibrated_cut_rules: pack.calibrated_cut_rules(),
        regex_rules: pack.regex_rule_count(),
        literal_rules,
        charset_rules,
        unicode_word_boundary: pack.unicode_word_boundary(),
        prefilter: counted.prefilter,
        prefilter_fast: counted.prefilter_fast,
        bytes: std::array::from_fn(|c| counted.bytes[c]),
        work: std::array::from_fn(|c| counted.regex[c]),
    }
}

/// A pack's charge on one class, by what it does there: µs, each part.
#[derive(Debug, Clone, Copy, PartialEq, Default)]
pub struct PackCharge {
    /// Its plumbing ([`PACK_BASE`]).
    pub base: f64,
    /// What its matchers read: the regex set's search, the literal automaton, the charset scan.
    pub scan: f64,
    /// The lazy DFA's states built on fresh text.
    pub built: f64,
    /// The PikeVM, where the lazy DFA gives up or may (a Unicode word boundary on a text with a
    /// non-ASCII byte), and the fired rules' own searches' fallback, one occurrence's included.
    pub pike: f64,
    /// The fired rules' own searches (the joined pass with their spans is the path's: `PACK_FIRED`).
    pub fired: f64,
    /// Its signals and cut rules ([`PACK_MATCH_US`], [`PACK_CUT_US`]).
    pub signals: f64,
    /// What a count stopped at its cap adds, to [`CAPPED_US`] at least.
    pub capped: f64,
}

impl PackCharge {
    pub fn total(&self) -> f64 {
        self.base + self.scan + self.built + self.pike + self.fired + self.signals + self.capped
    }
}

/// A pack's charge on class `c`, part by part.
pub fn pack_charge(c: usize, size: &PackSize) -> PackCharge {
    let w = &size.work[c];
    let bytes = size.bytes[c] as f64;
    let kinds = |n: usize, us: f64| if n > 0 { us * bytes } else { 0.0 };
    let set_byte = match (size.prefilter, size.prefilter_fast) {
        (false, _) => DFA_BYTE_US,
        (true, true) => FAST_PREFILTER_BYTE_US,
        (true, false) => SLOW_PREFILTER_BYTE_US,
    };
    let mut charge = PackCharge {
        base: PACK_BASE[c],
        scan: set_byte * w.bytes as f64 + CANDIDATE_US * w.candidates as f64 + kinds(size.literal_rules, LITERAL_BYTE_US) + kinds(size.charset_rules, CHARSET_BYTE_US),
        built: STATE_US * w.states as f64 + STATE_BYTE_US * w.state_bytes as f64 + RULE_BUILT_US * w.rule_built as f64,
        pike: PIKE_STEP_US * w.pike as f64 + RULE_PIKE_STEP_US * (w.rule_pike + w.once_pike) as f64,
        fired: FIRED_RULE_US * w.fired as f64,
        signals: PACK_MATCH_US * size.calibrated_matches as f64 + PACK_CUT_US * size.calibrated_cut_rules as f64,
        capped: 0.0,
    };
    // A count that stopped at its cap: at least four times the limit.
    if w.capped {
        charge.capped = (CAPPED_US - charge.total()).max(0.0);
    }
    charge
}

/// A pack's charge on class `c`.
pub fn pack_us(c: usize, size: PackSize) -> f64 {
    pack_charge(c, &size).total()
}

/// The class a pack is charged most on (the name-dense ones with names on only when `names_on`).
pub fn costliest_pack_class(size: &PackSize, names_on: bool) -> usize {
    (0..CLASS_COUNT).filter(|&c| names_on || !NAMES_ON.contains(&c)).max_by(|&a, &b| pack_us(a, *size).total_cmp(&pack_us(b, *size))).unwrap_or(0)
}

/// A term set's charge.
pub fn set_us(terms: usize) -> f64 {
    SET_US + TERM_US * terms as f64
}

/// The worst class a dense line starts from (the name-dense one with names on counts only where
/// the policy turns names on).
fn worst_class(f: impl Fn(usize) -> f64, names_on: bool) -> f64 {
    (0..CLASSES.len()).filter(|&c| names_on || !NAMES_ON.contains(&c)).map(f).fold(f64::MIN, f64::max)
}

/// What v2 with this one set adds, at most, on a 10 KB segment full of its terms: its charge on
/// the classes, and each occurrence's enforcement, as many as fit (every word one of its terms,
/// the shortest, `shortest` bytes, each with a byte between).
pub fn dense_set_us(terms: usize, shortest: usize, names_on: bool) -> f64 {
    let occurrences = SEGMENT_BYTES / (shortest.max(1) + 1);
    worst_class(|c| FLOOR[c] + STEP_US + set_us(terms) + PASS[c], names_on) + DENSE_TERM_US * occurrences as f64
}

/// What v2 with this one pack adds, at most, on a 10 KB segment full of its words: its charge on
/// the classes, and each signal's enforcement, up to the pack's cap.
pub fn dense_pack_us(size: PackSize, names_on: bool) -> f64 {
    worst_class(|c| FLOOR[c] + STEP_US + pack_us(c, size) + PASS[c], names_on) + DENSE_SIGNAL_US * PACK_SIGNAL_CAP as f64
}

/// What a path whose steps are `steps` (provider, data name) and whose shape is `shape` adds on
/// each class, with `pack(name)` the pack's size and `set(name)` the set's terms; the name-dense
/// class with names on only when `names_on`. `Ok((µs, class, names))` at its costliest class;
/// `Err`: a name that isn't there.
pub(crate) fn path_added(
    steps: &[(&str, Option<String>)],
    shape: &Shape,
    pack: impl Fn(&str) -> Option<PackSize>,
    set: impl Fn(&str) -> Option<SetSize>,
    names_on: bool,
) -> Result<(f64, usize, bool), String> {
    let (by_class, names) = path_by_class(steps, shape, pack, set, names_on)?;
    let (c, us) = by_class.iter().enumerate().filter_map(|(c, us)| us.map(|us| (c, us))).fold(None, |w: Option<(usize, f64)>, (c, us)| if w.is_none_or(|(_, w)| us > w) { Some((c, us)) } else { w }).expect("a class is charged");
    Ok((us, c, names))
}

/// [`path_added`] on every class: what the path is charged on each (`None`: a name-dense class
/// with names on, where the policy leaves them off), and whether it turns names on. The latency
/// job holds each class's measurement to it.
pub(crate) fn path_by_class(
    steps: &[(&str, Option<String>)],
    shape: &Shape,
    pack: impl Fn(&str) -> Option<PackSize>,
    set: impl Fn(&str) -> Option<SetSize>,
    names_on: bool,
) -> Result<(ClassCharges, bool), String> {
    use crate::floor;
    let mut by_class = [None; CLASS_COUNT];
    let mut names = false;
    for c in 0..CLASSES.len() {
        if NAMES_ON.contains(&c) && !names_on {
            continue;
        }
        let mut us = FLOOR[c];
        // The joined pass runs where an addition finds something whose spans the floor's
        // enforcement must join, once a path. Fully (PASS) for personal names, a set's terms where
        // one may occur in the class's texts, and a pack's signals where its rules fire there and a
        // stricter policy may change their action (a stricter policy's charge carries what
        // changing the floor's own actions costs); with a pack's spans and signals where its rules
        // fire there (PACK_FIRED); else, for any set and any pack with rules, as one occurrence
        // runs it (ONCE): a single occurrence of a set's term or a pack's word is realistic text.
        let (mut pass, mut once, mut fired, mut stricter) = (false, false, false, false);
        for (provider, name) in steps {
            let named = || name.as_deref().ok_or_else(|| format!("{provider} names no data"));
            match *provider {
                floor::NAMES => {
                    us += STEP_US;
                    names = true;
                    pass = true;
                }
                floor::TERMS => {
                    let name = named()?;
                    let size = set(name).ok_or_else(|| format!("no term set {name}"))?;
                    us += STEP_US + set_us(size.terms);
                    pass |= size.matches[c];
                    once = true;
                }
                floor::PACK => {
                    let name = named()?;
                    let size = pack(name).ok_or_else(|| format!("no rule pack {name}"))?;
                    us += STEP_US + pack_us(c, size);
                    fired |= size.fires(c);
                    once |= size.regex_rules + size.literal_rules + size.charset_rules > 0;
                }
                floor::TIGHTEN => {
                    us += STEP_US + STRICTER[c];
                    stricter = true;
                }
                // The decision's own stricter policy: no step of its own.
                floor::DECIDE if name.is_some() => {
                    us += STRICTER[c];
                    stricter = true;
                }
                _ => {}
            }
        }
        if pass || (fired && stricter) {
            us += PASS[c];
        } else if fired {
            us += PACK_FIRED[c];
        } else if once {
            us += ONCE[c];
        }
        // Signal conditions (and dynamics): phase 1's per-unit figures, a condition at 40 µs.
        let k = &shape.cost;
        us += shape.conditions as f64 * SIGNAL_CONDITION_US
            + shape.dynamics as f64 * DYNAMIC_US
            + (k.nodes - k.parse_only) as f64 * NODE_US
            + k.descents as f64 * DESCENT_US
            + k.parse_only as f64 * PAREN_US
            + k.reads as f64 * READ_US
            + k.comprehensions as f64 * COMPREHENSION_US
            + k.loop_nodes as f64 * LOOP_NODE_US
            + k.bytes as f64 * BYTE_US;
        by_class[c] = Some(us);
    }
    Ok((by_class, names))
}
