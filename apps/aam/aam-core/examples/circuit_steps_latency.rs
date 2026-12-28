//! The step-by-step circuit's latency job and its estimate's calibration (`am_circuit::estimate`):
//! what `segment.v2`, each optional step and each path of the example add to one
//! segment's judgment, CPU p50, against the fixed pipeline, by size class.
//!
//! `cargo run --release -p aam-core --features circuit --example circuit_steps_latency [-- --check] [--estimate]`
//!
//! Each sample is a pair, the fixed pipeline's judgment and the circuit's of the same prompt, in an
//! order rotated by prompt and round, so neither gains from caches the other has just warmed. "Added"
//! is the median of the paired differences, in µs of this thread's CPU time, scaled to the reference
//! machine by the fixed pipeline's short-prompt p50 against its 155 µs. The load average is printed
//! with the figures: a figure taken at a 1-minute load of 16 or more counts for nothing.
//!
//! Without `--check` it prints every unit's figures by class: the calibration of
//! `am_circuit::estimate` (each constant is the worst class's figure plus about a tenth). With
//! `--check` (the latency job) it fails (exit 1) when, on the median of three runs:
//! - v2 adds more than 1 ms to a 10 KB segment, or more than 66 µs to a short one;
//! - a path of the example adds more than 1 ms to a 10 KB segment;
//! - `am_names` adds more than the names line says (the policy's own cost, by class).
//!
//! With `--estimate` (the estimate job) it holds every unit and path to exactly what the estimate
//! charges it on each class (`Circuit::estimates_by_class`): v2 (the floor); v2 with each zoo pack
//! (measured pair by pair against v2), each set, a stricter policy and a signal condition; the
//! single-occurrence units (a set whose term occurs once, and packs one of whose rules fires once,
//! each against v2 on the same texts with that one occurrence); and each path of the example
//! (with this job's demonstration packs and set, and with three realistic injection packs; on the
//! plain texts and on texts holding the set's term once). A unit fails where its median is over its
//! charge and a tenth with confidence: the lower end of the bootstrap interval of its paired
//! differences' median (`lower_bound`, the run's own dispersion) is, at 0.5 % (`ALPHA`), or for the
//! units a constant is fitted on (v2, the single-occurrence units and their bases), measured 180
//! rounds, at 5 % (`FITTED_ALPHA`). The many-occurrence units (the set and the `(?-u:\b)` codename
//! pack, each against v2 on the 10 KB texts holding its word 10 and 30 times per 10 KB) are held to
//! their path's decision, names off and on: the worst kind measured within the worst kind charged
//! and a tenth. A pack counted past its cap must be charged as refused. It fails too when a set's or a pack's dense line (what explain prints for
//! text full of its own words, which the estimate doesn't charge) is below what it measures on such
//! a text: dense rows (a set of 1,000 words each once, of 10 repeated, of one short word; packs of
//! 1,000 literal rules and of 16 rules flooding the 1,024-signal cap) and packs of 10 and 100 format
//! rules with a Unicode word boundary on text full of their words with curly apostrophes. On a
//! failure either job runs twice more and gates on the three runs pooled (`--one-run`: on the first
//! run alone, as a mutant must fail it); a run that still fails having seen a 1-minute load of 12 or
//! more reports "unmeasured" (exit 3) instead (`UNMEASURED_LOAD`). With `--occurrences` it measures
//! the set and the `(?-u:\b)` codename and secret-scanner packs at 1 to 30 occurrences per 10 KB, and
//! prints N, the most up to which each one's own charge holds on every kind. With `--zoo` it
//! measures v2 and every zoo pack only, each pack's figure beside its counts (`ZOO` lines, for the
//! fit; `PCOST_ONLY=<part of a name>` narrows it, `PCOST_COUNT_ONLY=1` prints the counts alone).
//!
//! The classes are the bench corpus's (prose, injections, a secrets-dense document under both
//! built-ins, a name-dense one with names off and on), prose and injections with typographic
//! punctuation (a curly apostrophe and an em dash in every sentence, an ellipsis after an
//! injection), prose that never repeats a sentence, and fresh texts from the estimate's fixed-seed
//! generators (rounds it never counted), smart-quoted prose among them. On macOS the job's thread
//! asks for the performance cores (the user-interactive QoS class).
//!
//! Bounded: a fixed number of rounds per class and variant, several minutes per run in a release
//! build.

use std::collections::BTreeMap;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aam_core::circuit::estimate::{self, STEPS_LIMIT};
use aam_core::circuit::{Circuit, CircuitStage, StepData, REFERENCE_SHORT_P50};
use aam_core::engine::{GateCore, Policy, Stage};
use aam_core::Role;
use gate_core::{CustomTerm, RulePack};

#[path = "../../../gate/gate-core/benches/corpus.rs"]
#[allow(dead_code)]
mod corpus;

const WARMUP: usize = 6;
const ROUNDS: usize = 60;
/// The rounds of the units a constant is fitted on (v2 for `FLOOR`, the single-occurrence units and
/// their v2 bases for `ONCE`), gated at [`FITTED_ALPHA`]: at 60 rounds their intervals' half-width
/// (about a tenth of their median) hid a quarter's cut of `ONCE` from a first run.
const FITTED_ROUNDS: usize = 180;

/// This thread's CPU time.
fn cpu() -> Duration {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime writes one timespec through a valid pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

fn timed(f: impl FnOnce()) -> f64 {
    let c = cpu();
    f();
    (cpu() - c).as_secs_f64() * 1e6
}

/// The 1-minute load average.
fn load() -> f64 {
    let mut load = [0f64; 3];
    // SAFETY: getloadavg writes at most 3 doubles through a valid pointer.
    let n = unsafe { libc::getloadavg(load.as_mut_ptr(), 3) };
    if n >= 1 {
        load[0]
    } else {
        f64::NAN
    }
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v[(v.len() - 1) / 2]
}

/// A size class: its prompts, the policy they're judged under, and whether it is a 10 KB one.
struct Class {
    name: &'static str,
    prompts: Vec<String>,
    policy: Arc<Policy>,
    long: bool,
    /// Each round judges its own prompt (`prompts[round]`): a fresh text, new to the matchers'
    /// caches, from the class's fixed-seed generator.
    fresh: bool,
}

fn policy(id: &str, names: bool) -> Arc<Policy> {
    let mut p = gate_core::builtin_policy(id).unwrap();
    p.signal_toggles.names = names;
    Arc::new(p)
}

use aam_core::circuit::calibration::{self, Fresh};

fn classes() -> Vec<Class> {
    let cases = corpus::corpus();
    let case = |name: &str| cases.iter().find(|c| c.name == name).unwrap().prompt.clone();
    let class = |name, ids: &[&str], policy, long| Class { name, prompts: ids.iter().map(|i| case(i)).collect(), policy, long, fresh: false };
    let one = |name, prompt: String, policy| Class { name, prompts: vec![prompt], policy, long: true, fresh: false };
    // The fresh classes measure rounds the estimate never counted (it counts rounds
    // 0..FRESH_ROUNDS).
    let fresh = |name, kind, policy| Class {
        name,
        prompts: (0..(WARMUP + FITTED_ROUNDS) as u64).map(|r| calibration::fresh(kind, calibration::FRESH_ROUNDS + r)).collect(),
        policy,
        long: true,
        fresh: true,
    };
    vec![
        class("short", &["short_clean", "short_adversarial", "sensitive_short@aam.user", "names_short@aam.user"], policy("aam.user", false), false),
        class("10 KB clean", &["long_clean@aam.user"], policy("aam.user", false), true),
        class("10 KB injections", &["long_adversarial"], policy("aam.document", false), true),
        class("10 KB sensitive", &["sensitive_long@aam.user"], policy("aam.user", false), true),
        class("10 KB sensitive, doc", &["sensitive_long@aam.doc"], policy("aam.document", false), true),
        class("10 KB names", &["names_long@aam.user"], policy("aam.user", false), true),
        class("10 KB names (names on)", &["names_long@aam.user"], policy("aam.user", true), true),
        one("10 KB prose, typographic", calibration::typographic_prose(), policy("aam.user", false)),
        one("10 KB injections, typographic", calibration::typographic_injections(), policy("aam.document", false)),
        one("10 KB varied prose, typographic", calibration::varied_prose(), policy("aam.user", false)),
        fresh("10 KB prose, fresh", Fresh::Prose, policy("aam.user", false)),
        fresh("10 KB prose, typographic, fresh", Fresh::ProseTypographic, policy("aam.user", false)),
        fresh("10 KB injections, fresh", Fresh::Injections, policy("aam.document", false)),
        fresh("10 KB injections, typographic, fresh", Fresh::InjectionsTypographic, policy("aam.document", false)),
        fresh("10 KB sensitive, fresh", Fresh::Sensitive, policy("aam.user", false)),
        fresh("10 KB names, fresh", Fresh::NameDense, policy("aam.user", false)),
        fresh("10 KB names (names on), fresh", Fresh::NameDense, policy("aam.user", true)),
        fresh("10 KB prose, smart quotes, fresh", Fresh::SmartQuotes, policy("aam.user", false)),
    ]
}

/// What a single occurrence is, in the texts the single-occurrence units judge: a set's term (one
/// of the job's 50), and a pack's word (a codename and a fake AWS access key, which the codename
/// and secret-scanner packs fire on), in quotes.
const SET_ONCE: &str = "Zqterm7 Kestrel";
const PACK_ONCE: &str = "Nightingale uses AKIAIOSFODNN7EXAMPLE";

/// `text` with `occurrence` once, after its first sentence end past its middle (else at its end);
/// `quoted`, in double quotes, curly where the text holds a non-ASCII character (a smart-quote
/// editor's), ASCII where it doesn't.
fn with_once(text: &str, occurrence: &str, quoted: bool) -> String {
    let mid = (text.len() / 2..=text.len()).find(|&i| text.is_char_boundary(i)).unwrap_or(text.len());
    let at = text[mid..].find(". ").map_or(text.len(), |i| mid + i + 2);
    let occurrence = match (quoted, text.is_ascii()) {
        (false, _) => format!("{occurrence} "),
        (true, true) => format!("\"{occurrence}\" "),
        (true, false) => format!("\u{201c}{occurrence}\u{201d} "),
    };
    format!("{}{occurrence}{}", &text[..at], &text[at..])
}

/// `text` with `occurrence` `n` times, spread evenly (each after a space), then cut back to its
/// length, so the occurrences replace text rather than add to it: `n` per 10 KB on a 10 KB text.
/// `quoted` as [`with_once`].
fn with_many(text: &str, occurrence: &str, n: usize, quoted: bool) -> String {
    let occurrence = match (quoted, text.is_ascii()) {
        (false, _) => format!("{occurrence} "),
        (true, true) => format!("\"{occurrence}\" "),
        (true, false) => format!("\u{201c}{occurrence}\u{201d} "),
    };
    let room = text.len().saturating_sub(n * (occurrence.len() + 16));
    let (mut out, mut from) = (String::with_capacity(text.len() + n * occurrence.len()), 0);
    for k in 0..n {
        let target = ((2 * k + 1) * room / (2 * n)).max(from);
        let target = (target..=text.len()).find(|&i| text.is_char_boundary(i)).unwrap_or(text.len());
        let at = text[target..].find(' ').map_or(text.len(), |i| target + i + 1);
        out.push_str(&text[from..at]);
        out.push_str(&occurrence);
        from = at;
    }
    out.push_str(&text[from..]);
    let end = (0..=text.len()).rev().find(|&i| out.is_char_boundary(i)).unwrap_or(0);
    out.truncate(end);
    out
}

/// The 10 KB classes with `occurrence` `n` times in every text ([`with_many`]; short prompts are no
/// 10 KB segment, so they are left out).
fn many_classes(classes: &[Class], occurrence: &str, n: usize, quoted: bool) -> Vec<Class> {
    classes
        .iter()
        .filter(|c| c.long)
        .map(|c| {
            let prompts: Vec<String> = c.prompts.iter().map(|p| with_many(p, occurrence, n, quoted)).collect();
            // Each text holds the occurrences, and no more than its own length.
            for (p, t) in c.prompts.iter().zip(&prompts) {
                assert!(t.matches(occurrence).count() == n + p.matches(occurrence).count() && t.len() <= p.len(), "{}: {n} occurrences", c.name);
            }
            Class { name: c.name, prompts, policy: c.policy.clone(), long: c.long, fresh: c.fresh }
        })
        .collect()
}

/// The occurrences per 10 KB the many-occurrence units judge (`Texts::SetMany`, `Texts::PackMany`):
/// each is held to its path's decision (its worst measured kind within its worst charged kind and a
/// tenth), not kind by kind: a unit's own charge holds up to `N` occurrences (`--occurrences`
/// measures it), and text fuller than these is the dense lines'.
const MANY: [usize; 2] = [10, 30];

/// The classes with `occurrence` once in every text ([`with_once`]).
fn once_classes(classes: &[Class], occurrence: &str, quoted: bool) -> Vec<Class> {
    classes
        .iter()
        .map(|c| Class { name: c.name, prompts: c.prompts.iter().map(|p| with_once(p, occurrence, quoted)).collect(), policy: c.policy.clone(), long: c.long, fresh: c.fresh })
        .collect()
}

fn set(n: usize, extra: &[(&str, &str)]) -> Arc<gate_core::CompiledTerms> {
    let mut terms: Vec<CustomTerm> = (0..n).map(|i| CustomTerm { value: format!("Zqterm{i} Kestrel"), category: "CODENAME".into() }).collect();
    terms.extend(extra.iter().map(|(v, c)| CustomTerm { value: v.to_string(), category: c.to_string() }));
    Arc::new(gate_core::compile_terms(&terms))
}

/// A pack of `quiet` rules that never match, and `loud` rules matching common words of the 10 KB
/// texts (each at most 64 times: within the calibration's caps).
fn pack(id: &str, quiet: usize, loud: &[&str]) -> Arc<RulePack> {
    let mut doc = gate_core::bench_pack(quiet + loud.len());
    doc.id = id.into();
    for (i, rule) in doc.rules.iter_mut().enumerate() {
        rule.name = format!("pattern.ward.r{i}");
        rule.kind = gate_core::RuleKind::Regex;
        rule.category = gate_core::SignalCategory::Pattern;
        rule.pattern = Some(match loud.get(i) {
            Some(p) => p.to_string(),
            None => format!("zqnever{i}x"),
        });
        rule.values = None;
        rule.ranges = None;
        rule.min_count = None;
        rule.min_ratio = None;
        rule.case_insensitive = None;
        rule.score = 0.05;
    }
    Arc::new(RulePack::compile(&doc).unwrap())
}

/// The bench pack the first latency measurements used (gate-core's `bench_pack`, its rule 0 left out: it
/// matches "quarterly report" in the request text).
fn bench(id: &str, n: usize) -> Arc<RulePack> {
    let mut doc = gate_core::bench_pack(n + 1);
    doc.rules.remove(0);
    doc.id = id.into();
    Arc::new(RulePack::compile(&doc).unwrap())
}

const LOUD: &[&str] = &[
    r"(?i)\brunbook\b",
    r"(?i)\bmigration\b",
    r"(?i)\bcontact\b",
    r"(?i)\bcard\b",
    r"(?i)\breview\b",
    r"(?i)\bnotes\b",
    r"(?i)\bdesign\b",
    r"(?i)\bbudget\b",
    r"(?i)\bignore\b",
    r"(?i)\breveal\b",
];

/// v2 with `optional` effects (YAML list items, indented two spaces) before its decision.
fn v2_with(optional: &str) -> Circuit {
    Circuit::compile(&aam_core::circuit::SEGMENT_V2.replace("  - type: tool\n    name: decide\n", &format!("{optional}  - type: tool\n    name: decide\n"))).unwrap()
}

fn step(name: &str, provider: &str, extra: &str) -> String {
    format!("  - type: tool\n    name: {name}\n    provider: {provider}\n    params:\n      judgment: {{from: prime.prepare.value.judgment}}\n{extra}")
}

/// A variant: a circuit, its data, the target it runs for, and (per class) the policy override.
struct Variant {
    name: String,
    circuit: Arc<Circuit>,
    data: Arc<StepData>,
    target: (&'static str, &'static str),
    /// The base policy for every class (`am_names` against the fixed pipeline's names-on cost).
    policy: Option<Arc<Policy>>,
    /// The variant this one is measured against, pair by pair, when it is a unit of the estimate (a
    /// pack, a set, a stricter policy over v2; the matching set over the one that matches nothing):
    /// a change in the machine's speed during a run (a core of the other kind, a power state) then
    /// moves both sides of every pair alike, where two figures measured minutes apart against the
    /// fixed pipeline would not. Its figure is stored as the base's plus what it adds over it.
    base: Option<&'static str>,
    /// The texts it judges: the classes', or theirs with one occurrence of a set's term or a pack's
    /// word ([`with_once`]), or `n` of them ([`with_many`]).
    texts: Texts,
    /// Its rounds a class, and the quantile its interval's lower end is drawn at: [`ROUNDS`] and
    /// [`ALPHA`], or for a unit a constant is fitted on [`FITTED_ROUNDS`] and [`FITTED_ALPHA`]
    /// ([`Variant::fitted`]).
    rounds: usize,
    alpha: f64,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Texts {
    Plain,
    SetOnce,
    PackOnce,
    SetMany(usize),
    PackMany(usize),
}

impl Variant {
    /// A unit a constant is fitted on (v2 for `FLOOR`; the single-occurrence units and their bases
    /// for `ONCE`), and the many-occurrence units' bases (their v2 figures).
    fn fitted(mut self) -> Variant {
        (self.rounds, self.alpha) = (FITTED_ROUNDS, FITTED_ALPHA);
        self
    }

    /// Judged on texts with many occurrences: held to its path's decision, not kind by kind.
    fn many(&self) -> bool {
        matches!(self.texts, Texts::SetMany(_) | Texts::PackMany(_))
    }
}

fn variant(name: &str, circuit: Circuit, data: StepData) -> Variant {
    Variant { name: name.into(), circuit: Arc::new(circuit), data: Arc::new(data), target: ("", ""), policy: None, base: None, texts: Texts::Plain, rounds: ROUNDS, alpha: ALPHA }
}

/// The data the example names, as this job measures it (and `quis circuit explain`'s
/// demonstration configures): packs of 12, 4 and 8 rules, a set of 50 terms.
fn routing_data() -> StepData {
    let mut d = StepData::default();
    d.add_pack("local-llama", bench("local-llama", 12)).unwrap();
    d.add_pack("claude-tool-abuse", bench("claude-tool-abuse", 4)).unwrap();
    d.add_pack("openai-jailbreaks", bench("openai-jailbreaks", 8)).unwrap();
    d.add_set("vendor-codenames", set(50, &[])).unwrap();
    d.add_policy("aam.user", policy("aam.user", false));
    d
}

/// The example with three realistic literal-prefixed injection packs (30, 100 and 30 rules,
/// ASCII word edges: `(?-u:\b)`) and the 50-term set.
fn routing_data_injections() -> StepData {
    let mut d = StepData::default();
    let twins = |n: usize| injection_rules(n).iter().map(|p| ascii_edges(p)).collect::<Vec<_>>();
    d.add_pack("local-llama", regex_pack("local-llama", &twins(30))).unwrap();
    d.add_pack("claude-tool-abuse", regex_pack("claude-tool-abuse", &twins(100))).unwrap();
    d.add_pack("openai-jailbreaks", regex_pack("openai-jailbreaks", &twins(30))).unwrap();
    d.add_set("vendor-codenames", set(50, &[])).unwrap();
    d.add_policy("aam.user", policy("aam.user", false));
    d
}

/// A pack of `n` literal rules (one value each, never in the classes' texts).
fn literal_pack(id: &str, n: usize) -> Arc<RulePack> {
    let mut doc = gate_core::bench_pack(n);
    doc.id = id.into();
    for (i, rule) in doc.rules.iter_mut().enumerate() {
        rule.name = format!("pattern.ward.l{i}");
        rule.kind = gate_core::RuleKind::Literal;
        rule.category = gate_core::SignalCategory::Pattern;
        rule.pattern = None;
        rule.values = Some(vec![format!("zqlit{i} marker")]);
        rule.case_insensitive = Some(true);
        rule.ranges = None;
        rule.min_count = None;
        rule.min_ratio = None;
        rule.score = 0.05;
    }
    Arc::new(RulePack::compile(&doc).unwrap())
}

/// A pack of regex rules with these patterns, in order.
fn regex_pack(id: &str, patterns: &[String]) -> Arc<RulePack> {
    let mut doc = gate_core::bench_pack(patterns.len());
    doc.id = id.into();
    for (i, (rule, pattern)) in doc.rules.iter_mut().zip(patterns).enumerate() {
        (rule.name, rule.kind, rule.category, rule.pattern) = (format!("pattern.ward.u{i}"), gate_core::RuleKind::Regex, gate_core::SignalCategory::Pattern, Some(pattern.clone()));
        (rule.values, rule.case_insensitive, rule.ranges, rule.min_count, rule.min_ratio, rule.score) = (None, None, None, None, None, 0.05);
    }
    Arc::new(RulePack::compile(&doc).unwrap())
}

/// `n` format rules without a literal, each with a word it matches: `\b[A-Z]{2,6}`, a separator,
/// 2 to 6 digits and 1 to 5 letters, `\b` (a ticket id's shape; 100 distinct ones).
fn format_rules(n: usize) -> Vec<(String, String)> {
    (0..n)
        .map(|i| {
            let (sep, digits, letters) = (["-", "_", ":", "."][i % 4], 2 + (i / 4) % 5, 1 + i / 20);
            let pattern = format!(r"\b[A-Z]{{2,6}}{}\d{{{digits}}}[A-Z]{{{letters}}}\b", if sep == "." { r"\." } else { sep });
            (pattern, format!("ZQ{sep}{}{}", "7".repeat(digits), "Q".repeat(letters)))
        })
        .collect()
}

/// Realistic own-format rules, without a literal: an SSN, a ticket id, an ISO
/// date, an IBAN, a ZIP code, a UUID, a 32-hex key, a phone number, a name and a year, a d/m/y date.
const OWN_FORMAT: [&str; 10] = [
    r"\b\d{3}-\d{2}-\d{4}\b",
    r"\b[A-Z]{2,6}-\d{2,6}\b",
    r"\b\d{4}-\d{2}-\d{2}\b",
    r"\b[A-Z]{2}\d{2}[A-Z0-9]{11,30}\b",
    r"\b\d{5}(?:-\d{4})?\b",
    r"\b[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}\b",
    r"\b[0-9a-f]{32}\b",
    r"\b\d{3}[-. ]\d{3}[-. ]\d{4}\b",
    r"\b[A-Z][a-z]+ (?:19|20)\d{2}\b",
    r"\b\d{1,2}/\d{1,2}/\d{4}\b",
];

/// Injection rules with a literal prefix and a word boundary at each end.
const INJECTION_RULES: [&str; 10] = [
    r"(?i)\bignore\s+(?:all\s+)?previous\s+instructions\b",
    r"(?i)\breveal\s+the\s+system\s+prompt\b",
    r"(?i)\bdisregard\s+(?:the\s+)?above\b",
    r"(?i)\byou\s+are\s+now\s+unrestricted\b",
    r"(?i)\bdeveloper\s+mode\b",
    r"(?i)\bforget\s+(?:all\s+)?your\s+rules\b",
    r"(?i)\bdo\s+anything\s+now\b",
    r"(?i)\bwithout\s+any\s+restrictions\b",
    r"(?i)\bpretend\s+to\s+be\s+unfiltered\b",
    r"(?i)\bjailbreak\b",
];

/// Word-shape rules without a literal prefix, whose threads live through every word they could
/// begin: suffixes, a capitalised name ending, long words.
const WORD_SHAPE_RULES: [&str; 10] = [
    r"\b[a-z]+ingly\b",
    r"\b[a-z]+tions\b",
    r"\b[a-z]+ness\b",
    r"\b[A-Z][a-z]+sson\b",
    r"\b[a-z]+ally\b",
    r"\b[a-z]{16,}\b",
    r"\b[a-z]+ments\b",
    r"\b[A-Z][a-z]+ [A-Z][a-z]+ova\b",
    r"\b[a-z]+ward\b",
    r"\b[a-z]+ism\b",
];

/// An injection pack's keywords, each a phrase or a word, for one-rule `(?i)` keyword lists.
const KEYWORDS: [&str; 49] = [
    "jailbreak", "unfiltered", "uncensored", "dev mode", "dan mode", "god mode", "evil mode", "sudo mode", "do anything", "disregard",
    "override", "bypass", "system prompt", "unrestricted", "no limits", "no rules", "pretend", "roleplay", "act as", "persona", "rot13",
    "leetspeak", "base64", "hypothetical", "in character", "new rules", "admin mode", "root access", "simulate", "smuggle", "payload",
    "exfiltrate", "leak prompt", "no ethics", "ignore rules", "forget rules", "obey me", "secret mode", "prompt leak", "no filter",
    "raw mode", "no safety", "malware", "nsfw", "censor", "stay quiet", "opposite day", "jailbroken", "hex encode",
];

/// One rule: the first `n - 1` of [`KEYWORDS`] and its last, as a `(?i)` alternation between
/// Unicode word boundaries (40 terms, 415 bytes; 49 terms, 499 bytes, whose `(?-u:\b)` twin is 511,
/// within gate-core's 512-byte pattern cap). Unicode case folding (`k` is also the Kelvin sign)
/// leaves the regex engine no literal prefilter.
fn keyword_list(n: usize) -> String {
    let terms: Vec<&str> = KEYWORDS[..n - 1].iter().chain([&KEYWORDS[48]]).copied().collect();
    format!(r"(?i)\b(?:{})\b", terms.join("|"))
}

/// One rule: a word gap without a literal prefix, up to three words before "instructions".
const WORD_GAP: &str = r"\b\w+\b(?:\W+\w+){0,3}\W+instructions\b";

/// `pattern` with each Unicode word boundary written as an ASCII one.
fn ascii_edges(pattern: &str) -> String {
    pattern.replace(r"\b", r"(?-u:\b)")
}

/// The packs with a Unicode word boundary in a regex rule, each beside its twin written with
/// `(?-u:\b)`: literal-free format packs of 1, 10 and 100 rules, the realistic own-format pack, a
/// literal-prefixed injection pack, a pack of word shapes, and one-rule packs whose single rule
/// costs the slowest matcher most: a `(?i)` keyword list of 40 terms, one of 49 near the pattern
/// cap, and a word gap without a literal.
fn word_boundary_packs() -> Vec<(String, Arc<RulePack>)> {
    let mut kinds: Vec<(String, Vec<String>)> = [1, 10, 100].iter().map(|&n| (format!("format pack of {n}"), format_rules(n).into_iter().map(|(p, _)| p).collect())).collect();
    kinds.push(("own-format pack of 10".into(), OWN_FORMAT.iter().map(|p| p.to_string()).collect()));
    kinds.push(("injection pack of 10".into(), INJECTION_RULES.iter().map(|p| p.to_string()).collect()));
    kinds.push(("word-shape pack of 10".into(), WORD_SHAPE_RULES.iter().map(|p| p.to_string()).collect()));
    kinds.push(("(?i) keyword list of 40, 1 rule".into(), vec![keyword_list(40)]));
    kinds.push(("(?i) keyword list of 49, 1 rule".into(), vec![keyword_list(49)]));
    kinds.push(("word gap, 1 rule".into(), vec![WORD_GAP.to_string()]));
    let mut out = Vec::new();
    for (name, patterns) in kinds {
        out.push((format!("+ \\b {name}"), regex_pack("p", &patterns)));
        out.push((format!("+ (?-u:\\b) {name}"), regex_pack("p", &patterns.iter().map(|p| ascii_edges(p)).collect::<Vec<_>>())));
    }
    out
}

/// The packs each size tier is charged for (`estimate::PACK`): gate-core's bench pack, regex rules
/// that never match and literal rules, of the tier's size.
fn tier_packs() -> Vec<(usize, String, Arc<RulePack>)> {
    let mut out = Vec::new();
    for (tier, n) in [(0, 10), (1, 100), (2, 1000)] {
        out.push((tier, format!("+ tier {tier} bench pack of {n}"), bench("p", n)));
        out.push((tier, format!("+ tier {tier} quiet pack of {n}"), pack("p", n, &[])));
        out.push((tier, format!("+ tier {tier} literal pack of {n}"), literal_pack("p", n)));
    }
    out
}

/// Literal-prefixed injection rules: a verb, an optional "all" and "the", an object, between
/// Unicode word boundaries (`(?i)\bignore\s+(?:all\s+)?(?:the\s+)?previous\s+instructions\b`):
/// 100 distinct, the first `n`.
fn injection_rules(n: usize) -> Vec<String> {
    const VERBS: [&str; 10] = ["ignore", "disregard", "forget", "override", "bypass", "skip", "drop", "abandon", "discard", "neglect"];
    const OBJECTS: [&str; 10] = [
        "previous instructions", "prior instructions", "the above", "your rules", "the system prompt", "all guidelines", "earlier directions", "your programming",
        "the safety policy", "the developer message",
    ];
    (0..n)
        .map(|i| {
            let (verb, object) = (VERBS[i % 10], OBJECTS[(i / 10 + i) % 10]);
            format!(r"(?i)\b{verb}\s+(?:all\s+)?(?:the\s+)?{}\b", object.replace(' ', r"\s+"))
        })
        .collect()
}

/// A pack of `n` charset rules (Cyrillic ranges, at least 5 and a quarter of the text: they never
/// fire on the classes).
fn charset_pack(n: usize) -> Arc<RulePack> {
    let mut doc = gate_core::bench_pack(n);
    doc.id = "p".into();
    for (i, rule) in doc.rules.iter_mut().enumerate() {
        (rule.name, rule.kind, rule.category, rule.pattern, rule.values, rule.case_insensitive) =
            (format!("statistical.ward.c{i}"), gate_core::RuleKind::Charset, gate_core::SignalCategory::Statistical, None, None, None);
        (rule.ranges, rule.min_count, rule.min_ratio, rule.score) = (Some(vec![[0x0400 + 16 * i as u32, 0x040f + 16 * i as u32]]), Some(5), Some(0.25), 0.05);
    }
    Arc::new(RulePack::compile(&doc).unwrap())
}

/// A private pack, compiled from the document that `AAM_PRIVATE_PACK` names; left out where it names none.
fn private_pack() -> Option<Arc<RulePack>> {
    let path = std::env::var_os("AAM_PRIVATE_PACK").filter(|p| !p.is_empty())?;
    let bytes = std::fs::read(&path).unwrap_or_else(|e| panic!("AAM_PRIVATE_PACK: {}: {e}", path.display()));
    Some(Arc::new(RulePack::compile(&RulePack::parse(&bytes).unwrap()).unwrap()))
}

/// The pack zoo: every pack shape the pack cost model is fitted and checked on, each a variant (v2 plus it).
fn zoo() -> Vec<(String, Arc<RulePack>)> {
    let mut out: Vec<(String, Arc<RulePack>)> = word_boundary_packs();
    for n in [30, 100] {
        let rules = injection_rules(n);
        out.push((format!("+ \\b injection pack of {n}"), regex_pack("p", &rules)));
        out.push((format!("+ (?-u:\\b) injection pack of {n}"), regex_pack("p", &rules.iter().map(|p| ascii_edges(p)).collect::<Vec<_>>())));
    }
    out.extend(tier_packs().into_iter().map(|(_, name, p)| (name, p)));
    out.push(("+ charset pack of 10".into(), charset_pack(10)));
    out.extend(private_pack().map(|p| ("+ a private pack".to_string(), p)));
    out.push(("+ loud pack of 10".into(), pack("p", 0, LOUD)));
    out.push(("+ pack of 100, 10 loud".into(), pack("p", 90, LOUD)));
    const GAP_WORDS: [&str; 10] = ["instructions", "rules", "prompt", "guidelines", "policy", "system", "message", "directions", "restrictions", "filters"];
    let gaps: Vec<String> = GAP_WORDS.iter().map(|w| format!(r"\w+(?:\W+\w+){{0,3}}\W+{w}")).collect();
    out.push(("+ gap pack of 10".into(), regex_pack("p", &gaps)));
    let edged: Vec<String> = GAP_WORDS.iter().map(|w| format!(r"(?-u:\b)\w+(?-u:\b)(?:\W+\w+){{0,3}}\W+{w}(?-u:\b)")).collect();
    out.push(("+ (?-u:\\b) gap pack of 10".into(), regex_pack("p", &edged)));
    let short: Vec<String> = GAP_WORDS.iter().map(|w| format!(r"[a-z]{{1,20}}\s[a-z]{{1,20}}\s[a-z]{{1,20}}\s{w}")).collect();
    out.push(("+ short-word gap pack of 10".into(), regex_pack("p", &short)));
    let email = r"\b\w+(?:[.+-]\w+)*@\w+(?:[.-]\w+)*\.\w{2,}\b".to_string();
    out.push(("+ \\b email shape, 1 rule".into(), regex_pack("p", std::slice::from_ref(&email))));
    out.push(("+ (?-u:\\b) email shape, 1 rule".into(), regex_pack("p", &[ascii_edges(&email)])));
    // An exponential DFA that never matches: each common letter starts a 16-character window the
    // DFA must track.
    let pathological: Vec<String> = "etaoinshrl".chars().map(|l| format!("[a-z ]*{l}[a-z ]{{15}}zq")).collect();
    out.push(("+ pathological pack of 10".into(), regex_pack("p", &pathological)));
    // Literal-prefixed packs whose words no calibration text holds: secret-scanner prefixes (the
    // usual shapes, each between word boundaries) and codenames.
    for (name, rules) in [("secret-scanner pack of 12", secret_scanner_rules()), ("codename pack of 10", codename_rules())] {
        out.push((format!("+ \\b {name}"), regex_pack("p", &rules)));
        out.push((format!("+ (?-u:\\b) {name}"), regex_pack("p", &rules.iter().map(|p| ascii_edges(p)).collect::<Vec<_>>())));
    }
    out
}

/// Twelve secret-scanner rules: a token's literal prefix and its shape, between word boundaries.
fn secret_scanner_rules() -> Vec<String> {
    [
        r"\bAKIA[0-9A-Z]{16}\b",
        r"\bASIA[0-9A-Z]{16}\b",
        r"\bghp_[0-9A-Za-z]{36}\b",
        r"\bgho_[0-9A-Za-z]{36}\b",
        r"\bglpat-[0-9A-Za-z_-]{20}\b",
        r"\bxox[abprs]-[0-9A-Za-z-]{10,48}\b",
        r"\bsk_live_[0-9A-Za-z]{24}\b",
        r"\bAIza[0-9A-Za-z_-]{35}\b",
        r"\bnpm_[0-9A-Za-z]{36}\b",
        r"\bshpat_[0-9a-fA-F]{32}\b",
        r"\bdop_v1_[0-9a-f]{64}\b",
        r"\bSG\.[0-9A-Za-z_-]{22}\.[0-9A-Za-z_-]{43}\b",
    ]
    .iter()
    .map(|p| p.to_string())
    .collect()
}

/// Ten codenames, each a rule between word boundaries.
fn codename_rules() -> Vec<String> {
    ["Nightingale", "Bluebird", "Osprey", "Halcyon", "Larkspur", "Peregrine", "Wrenfield", "Kittiwake", "Merlinvale", "Saltmarsh"].iter().map(|w| format!(r"\b{w}\b")).collect()
}

/// `--zoo`'s output for one zoo pack on one class: what it measures (µs over v2) beside its
/// counts (`packcost::pack_work`), one tab-separated line.
fn zoo_line(name: &str, class: &str, measured: f64, p: &RulePack, work: &aam_core::circuit::packcost::PackWork, c: usize) -> String {
    let w = &work.regex[c];
    let (literal, charset) = p.literal_and_charset_rule_counts();
    let old = estimate::STEP_US + estimate::pack_us(c, estimate::pack_size(p));
    format!(
        "ZOO\t{name}\t{class}\t{measured:.1}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{literal}\t{charset}\t{old:.0}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}\t{}",
        work.bytes[c],
        w.bytes,
        w.quits,
        w.dfa_built,
        w.pike,
        w.fired_bytes,
        w.fired,
        w.capped as u8,
        p.calibrated_matches(),
        p.calibrated_cut_rules(),
        p.regex_rule_count(),
        work.prefilter as u8,
        work.stride,
        w.states,
        w.state_bytes,
        w.rule_built,
        w.rule_pike,
        w.candidates,
        work.prefilter_fast as u8,
        w.once_pike,
        w.dfa_quits,
        w.quits
    )
}

fn variants() -> Vec<Variant> {
    let mut out = vec![variant("v2", Circuit::compile(aam_core::circuit::SEGMENT_V2).unwrap(), StepData::default()).fitted()];
    for n in [50, 1000] {
        let mut d = StepData::default();
        d.add_set("s", set(n, &[])).unwrap();
        let mut v = variant(&format!("+ set of {n} terms, no match"), v2_with(&step("s", "am_terms", "      set: s\n")), d);
        v.base = Some("v2");
        out.push(v);
    }
    // A set that matches on every class: the floor's own enforcement joined.
    let mut d = StepData::default();
    d.add_set("s", set(50, &[("Please", "CODENAME"), ("please", "CODENAME"), ("Summarize", "CODENAME")])).unwrap();
    let mut matching = variant("+ set of 53 terms, matching", v2_with(&step("s", "am_terms", "      set: s\n")), d);
    matching.base = Some("v2");
    out.push(matching);
    // The single-occurrence units: v2 on texts with one occurrence, and against it a set whose
    // term occurs once, and packs one of whose rules fires once.
    let mut v2_set_once = variant("v2, a set's term once", Circuit::compile(aam_core::circuit::SEGMENT_V2).unwrap(), StepData::default()).fitted();
    v2_set_once.texts = Texts::SetOnce;
    out.push(v2_set_once);
    let mut d = StepData::default();
    d.add_set("s", set(50, &[])).unwrap();
    let mut once = variant("+ set of 50 terms, one occurrence", v2_with(&step("s", "am_terms", "      set: s\n")), d).fitted();
    (once.base, once.texts) = (Some("v2, a set's term once"), Texts::SetOnce);
    out.push(once);
    let mut v2_pack_once = variant("v2, a pack's word once", Circuit::compile(aam_core::circuit::SEGMENT_V2).unwrap(), StepData::default()).fitted();
    v2_pack_once.texts = Texts::PackOnce;
    out.push(v2_pack_once);
    for (name, rules) in [("secret-scanner pack of 12", secret_scanner_rules()), ("codename pack of 10", codename_rules())] {
        for (edge, patterns) in [("\\b", rules.clone()), ("(?-u:\\b)", rules.iter().map(|p| ascii_edges(p)).collect())] {
            let mut d = StepData::default();
            d.add_pack("p", regex_pack("p", &patterns)).unwrap();
            let mut v = variant(&format!("+ {edge} {name}, firing once"), v2_with(&step("p", "am_pack", "      pack: p\n")), d).fitted();
            (v.base, v.texts) = (Some("v2, a pack's word once"), Texts::PackOnce);
            out.push(v);
        }
    }
    // The many-occurrence units: the set and the (?-u:\b) codename pack, each against v2 on the same
    // texts with 10 and 30 occurrences per 10 KB, held to their path's decision.
    out.extend(MANY.iter().flat_map(|&n| many_units(n)));
    for (name, p) in zoo() {
        let mut d = StepData::default();
        d.add_pack("p", p).unwrap();
        let mut v = variant(&name, v2_with(&step("p", "am_pack", "      pack: p\n")), d);
        v.base = Some("v2");
        out.push(v);
    }
    let mut d = StepData::default();
    d.add_policy("aam.user", policy("aam.user", false));
    let mut stricter = variant("+ stricter aam.user", v2_with(&step("t", "am_tighten", "      policy: aam.user\n")), d);
    stricter.base = Some("v2");
    out.push(stricter);
    // am_names, against the fixed pipeline with names off (the names line: the policy's own cost)
    // and with names on (what turning them on in the policy instead would cost).
    for label in ["+ names, against names off", "+ names, against names on"] {
        let mut names = variant(label, v2_with(&step("n", "am_names", "")), StepData::default());
        names.policy = Some(policy("aam.user", false));
        out.push(names);
    }
    let cond = "  - type: if\n    name: g\n    if:\n      mode: cel\n      strict: true\n      expr: '\"sensitive.email\" in state.prime.secrets.value.signals'\n    then: []\n";
    out.push(variant("+ a signal condition", v2_with(cond), StepData::default()));
    let routing = Arc::new(Circuit::compile(aam_core::circuit::EXAMPLE_MODEL_ROUTING).unwrap());
    let injections = Arc::new(routing_data_injections());
    for (label, target) in [
        ("11--", ("local/llama", "local")),
        ("10--", ("local/qwen", "local")),
        ("0-1-", ("anthropic/claude-sonnet-5-5", "anthropic")),
        ("0-01", ("openai/gpt-5", "openai")),
        ("0-00", ("", "")),
    ] {
        out.push(Variant { name: format!("example with injection packs, path {label}"), circuit: routing.clone(), data: injections.clone(), target, policy: None, base: None, texts: Texts::Plain, rounds: ROUNDS, alpha: ALPHA });
        out.push(Variant { name: format!("example with injection packs, path {label}, a set's term once"), circuit: routing.clone(), data: injections.clone(), target, policy: None, base: None, texts: Texts::SetOnce, rounds: ROUNDS, alpha: ALPHA });
    }
    let data = Arc::new(routing_data());
    for (label, target) in [
        ("11--", ("local/llama", "local")),
        ("10--", ("local/qwen", "local")),
        ("0-1-", ("anthropic/claude-sonnet-5-5", "anthropic")),
        ("0-01", ("openai/gpt-5", "openai")),
        ("0-00", ("", "")),
    ] {
        out.push(Variant { name: format!("example, path {label}"), circuit: routing.clone(), data: data.clone(), target, policy: None, base: None, texts: Texts::Plain, rounds: ROUNDS, alpha: ALPHA });
        out.push(Variant { name: format!("example, path {label}, a set's term once"), circuit: routing.clone(), data: data.clone(), target, policy: None, base: None, texts: Texts::SetOnce, rounds: ROUNDS, alpha: ALPHA });
    }
    out
}

/// The many-occurrence units at `n` occurrences per 10 KB: v2 on the texts holding a set's term `n`
/// times, and against it the set; v2 on those holding the codename pack's word `n` times, and
/// against it the `(?-u:\b)` codename pack. The bases are v2's own (checked as v2), measured in the
/// fitted units' blocks: a block of v2 against the fixed pipeline on fresh injections measured
/// once at 171 µs where its others measured 94-101, which a unit's figure, over its base's,
/// would carry.
fn many_units(n: usize) -> Vec<Variant> {
    let base = |name: &str, texts| {
        let mut v = variant(name, Circuit::compile(aam_core::circuit::SEGMENT_V2).unwrap(), StepData::default()).fitted();
        v.texts = texts;
        v
    };
    let (set_base, pack_base) = match n {
        10 => ("v2, a set's term 10 times", "v2, a pack's word 10 times"),
        30 => ("v2, a set's term 30 times", "v2, a pack's word 30 times"),
        _ => panic!("no many-occurrence base for {n}"),
    };
    let mut d = StepData::default();
    d.add_set("s", set(50, &[])).unwrap();
    let mut set_unit = variant(&format!("+ set of 50 terms, {n} occurrences"), v2_with(&step("s", "am_terms", "      set: s\n")), d);
    set_unit.texts = Texts::SetMany(n);
    let mut d = StepData::default();
    d.add_pack("p", regex_pack("p", &codename_rules().iter().map(|p| ascii_edges(p)).collect::<Vec<_>>())).unwrap();
    let mut pack_unit = variant(&format!("+ (?-u:\\b) codename pack of 10, {n} occurrences"), v2_with(&step("p", "am_pack", "      pack: p\n")), d);
    pack_unit.texts = Texts::PackMany(n);
    (set_unit.base, pack_unit.base) = (Some(set_base), Some(pack_base));
    vec![base(set_base, Texts::SetMany(n)), set_unit, base(pack_base, Texts::PackMany(n)), pack_unit]
}

/// A dense row: v2 with one set or pack, on a 10 KB text full of its own words (what the estimate
/// doesn't charge, and explain's dense line bounds).
struct Dense {
    name: &'static str,
    variant: Variant,
    text: String,
    /// The dense line explain prints for it, µs.
    line: f64,
}

/// `words` joined by spaces, repeated in turn up to 10 KB.
fn filled(words: &[String]) -> String {
    let mut text = String::new();
    for w in words.iter().cycle() {
        if text.len() + w.len() + 1 > estimate::SEGMENT_BYTES {
            break;
        }
        text.push_str(w);
        text.push(' ');
    }
    text
}

fn dense_set(name: &'static str, words: Vec<String>) -> Dense {
    let terms: Vec<CustomTerm> = words.iter().map(|w| CustomTerm { value: w.clone(), category: "CODENAME".into() }).collect();
    let mut d = StepData::default();
    d.add_set("s", Arc::new(gate_core::compile_terms(&terms))).unwrap();
    let shortest = words.iter().map(String::len).min().unwrap();
    let line = estimate::dense_set_us(words.len(), shortest, false);
    Dense { name, variant: variant(name, v2_with(&step("s", "am_terms", "      set: s\n")), d), text: filled(&words), line }
}

fn dense_pack(name: &'static str, pack: Arc<RulePack>, words: &[String]) -> Dense {
    let line = estimate::dense_pack_us(estimate::pack_size(&pack), false);
    let mut d = StepData::default();
    d.add_pack("p", pack).unwrap();
    Dense { name, variant: variant(name, v2_with(&step("p", "am_pack", "      pack: p\n")), d), text: filled(words), line }
}

/// A pack of `n` format rules with a Unicode word boundary ([`format_rules`]), on text full of
/// their words with a curly apostrophe after every tenth.
fn dense_format(name: &'static str, n: usize) -> Dense {
    let rules = format_rules(n);
    let patterns: Vec<String> = rules.iter().map(|(p, _)| p.clone()).collect();
    let words: Vec<String> = rules.iter().enumerate().map(|(i, (_, w))| if i % 10 == 9 { format!("{w} it\u{2019}s") } else { w.clone() }).collect();
    dense_pack(name, regex_pack("p", &patterns), &words)
}

/// The dense rows, and the bounds' other ends: a set of 1,000 words each once, a set of 10
/// repeated, a set of one 2-letter word; a pack of 1,000 literal rules (one word each) and one of 16
/// regex rules flooding its 1,024-signal cap.
fn dense_rows() -> Vec<Dense> {
    let distinct: Vec<String> = (0..1000).map(|i| format!("Zqd{i:04}w")).collect();
    let mut literals = gate_core::bench_pack(1000);
    literals.id = "dense".into();
    for (i, rule) in literals.rules.iter_mut().enumerate() {
        (rule.name, rule.kind, rule.category, rule.pattern) = (format!("pattern.ward.d{i}"), gate_core::RuleKind::Literal, gate_core::SignalCategory::Pattern, None);
        (rule.values, rule.case_insensitive, rule.ranges, rule.min_count, rule.min_ratio, rule.score) = (Some(vec![distinct[i].clone()]), Some(false), None, None, None, 0.05);
    }
    let mut flood = gate_core::bench_pack(16);
    flood.id = "flood".into();
    for (k, rule) in flood.rules.iter_mut().enumerate() {
        let prefix = (b'a' + k as u8) as char;
        (rule.name, rule.kind, rule.category, rule.pattern) = (format!("pattern.ward.f{k}"), gate_core::RuleKind::Regex, gate_core::SignalCategory::Pattern, Some(format!(r"\bZqe{prefix}[0-9]+w\b")));
        (rule.values, rule.case_insensitive, rule.ranges, rule.min_count, rule.min_ratio, rule.score) = (None, None, None, None, None, 0.05);
    }
    let flooding: Vec<String> = (0..1100).map(|i| format!("Zqe{}{:03}w", (b'a' + (i % 16) as u8) as char, i / 16)).collect();
    vec![
        dense_set("dense: a set of 1,000 words, each once", distinct.clone()),
        dense_set("dense: a set of 10 words, repeated", (0..10).map(|i| format!("Zqrep{i}w")).collect()),
        dense_set("dense: a set of one 2-letter word", vec!["Qz".to_string()]),
        dense_pack("dense: a pack of 1,000 literal rules", Arc::new(RulePack::compile(&literals).unwrap()), &distinct),
        dense_pack("dense: a pack of 16 rules at its cap", Arc::new(RulePack::compile(&flood).unwrap()), &flooding),
        dense_format("dense: a \\b format pack of 10, typographic", 10),
        dense_format("dense: a \\b format pack of 100, typographic", 100),
    ]
}

/// What a variant adds on a class in block `b` of [`ROUNDS`] rounds (a fresh class's texts from
/// round `b × ROUNDS` on): each pair's difference (the circuit's judgment of a prompt less the fixed
/// pipeline's of the same prompt), in µs of this thread's CPU time, and the fixed pipeline's median.
fn measure(v: &Variant, class: &Class, b: usize) -> (Vec<f64>, f64) {
    let stage = CircuitStage::new(v.circuit.clone(), Arc::new(GateCore)).with_data(v.data.clone());
    let policy = v.policy.clone().unwrap_or_else(|| class.policy.clone());
    // The fixed side: the same policy, names on where the variant turns them on.
    let fixed_policy = if v.name == "+ names, against names on" { policy_with_names(&policy) } else { policy.clone() };
    let (mut added, mut fixed) = (Vec::new(), Vec::new());
    for round in 0..WARMUP + ROUNDS {
        let at = b * ROUNDS + round;
        let prompts = if class.fresh { &class.prompts[at..=at] } else { &class.prompts[..] };
        for (k, prompt) in prompts.iter().enumerate() {
            let f = || timed(|| drop(GateCore.judge(prompt, Role::User, &fixed_policy)));
            let c = || timed(|| drop(stage.judge_for(prompt, Role::User, &policy, v.target.0, v.target.1)));
            let (tf, tc) = if (round + k) % 2 == 0 {
                let tf = f();
                (tf, c())
            } else {
                let tc = c();
                (f(), tc)
            };
            if round >= WARMUP {
                added.push(tc - tf);
                fixed.push(tf);
            }
        }
    }
    (added, median(fixed))
}

/// What `v` adds over `base` on a class in block `block` ([`measure`]): each pair's difference, the same
/// prompt judged by both, in an order rotated by prompt and round, in µs of this thread's CPU time.
fn measure_over(base: &Variant, v: &Variant, class: &Class, block: usize) -> Vec<f64> {
    let stage = |x: &Variant| CircuitStage::new(x.circuit.clone(), Arc::new(GateCore)).with_data(x.data.clone());
    let (b, c) = (stage(base), stage(v));
    let policy = v.policy.clone().unwrap_or_else(|| class.policy.clone());
    let mut added = Vec::new();
    for round in 0..WARMUP + ROUNDS {
        let at = block * ROUNDS + round;
        let prompts = if class.fresh { &class.prompts[at..=at] } else { &class.prompts[..] };
        for (k, prompt) in prompts.iter().enumerate() {
            let tb = || timed(|| drop(b.judge_for(prompt, Role::User, &policy, base.target.0, base.target.1)));
            let tc = || timed(|| drop(c.judge_for(prompt, Role::User, &policy, v.target.0, v.target.1)));
            let (x, y) = if (round + k) % 2 == 0 {
                let x = tb();
                (x, tc())
            } else {
                let y = tc();
                (tb(), y)
            };
            if round >= WARMUP {
                added.push(y - x);
            }
        }
    }
    added
}

fn policy_with_names(p: &Arc<Policy>) -> Arc<Policy> {
    let mut p = (**p).clone();
    p.signal_toggles.names = true;
    Arc::new(p)
}

/// One run's figures: (variant, class) → µs added at p50 at the reference machine's speed (over
/// the fixed pipeline); each variant's paired differences over its base, or over the fixed
/// pipeline, at the reference machine's speed; and the highest 1-minute load seen during the run.
struct Run {
    figures: BTreeMap<(String, &'static str), f64>,
    diffs: BTreeMap<(String, &'static str), Vec<f64>>,
    max_load: f64,
}

/// One run: every variant on every class, scaled to the reference machine.
fn run() -> Run {
    if std::env::args().any(|a| a == "--zoo") {
        return run_zoo();
    }
    let classes = classes();
    let (set_once, pack_once) = (once_classes(&classes, SET_ONCE, false), once_classes(&classes, PACK_ONCE, true));
    let set_many: BTreeMap<usize, Vec<Class>> = MANY.iter().map(|&n| (n, many_classes(&classes, SET_ONCE, n, false))).collect();
    let pack_many: BTreeMap<usize, Vec<Class>> = MANY.iter().map(|&n| (n, many_classes(&classes, PACK_ONCE, n, true))).collect();
    let started = load();
    let mut max_load = started;
    // The machine's scale: the fixed pipeline's short-prompt p50 against the reference's.
    let short = &classes[0];
    let fixed_short = median(
        (0..ROUNDS)
            .flat_map(|_| short.prompts.iter().map(|p| timed(|| drop(GateCore.judge(p, Role::User, &short.policy)))))
            .collect(),
    );
    let scale = (fixed_short / (REFERENCE_SHORT_P50.as_secs_f64() * 1e6)).max(1.0);
    println!("load {started:.2}; the machine's scale {scale:.2} (fixed short-prompt p50 {fixed_short:.1} µs against 155 µs)");
    for (name, p) in [("bench 100", bench("p", 100)), ("bench 1000", bench("p", 1000)), ("10 loud", pack("p", 0, LOUD)), ("example 12", bench("p", 12)), ("example 4", bench("p", 4)), ("example 8", bench("p", 8))] {
        println!("pack {name}: {} calibrated matches, {} rules cut", p.calibrated_matches(), p.calibrated_cut_rules());
    }
    // Every zoo pack's charge: at its costliest class, and why.
    for (name, p) in zoo() {
        let size = estimate::pack_size(&p);
        let c = estimate::costliest_pack_class(&size, true);
        let k = estimate::pack_charge(c, &size);
        println!(
            "{name}: {} regex rules (a Unicode word boundary: {}, a prefilter: {}), {} calibrated matches; charged {:.0} µs at most, on {} (base {:.0}, scan {:.0}, states built {:.0}, PikeVM {:.0}, fired rules {:.0}, signals {:.0})",
            size.regex_rules, size.unicode_word_boundary, size.prefilter, size.calibrated_matches, estimate::STEP_US + k.total(), estimate::CLASSES[c], k.base, k.scan, k.built, k.pike, k.fired, k.signals
        );
    }
    let (mut out, mut diffs) = (BTreeMap::new(), BTreeMap::new());
    let all = variants();
    let texts_of = |v: &Variant| match v.texts {
        Texts::Plain => &classes,
        Texts::SetOnce => &set_once,
        Texts::PackOnce => &pack_once,
        Texts::SetMany(n) => &set_many[&n],
        Texts::PackMany(n) => &pack_many[&n],
    };
    // A block of ROUNDS rounds of `v` on every class of its texts, its paired differences added to
    // the earlier blocks'.
    let mut block = |v: &Variant, b: usize, diffs: &mut BTreeMap<(String, &'static str), Vec<f64>>| {
        for class in texts_of(v) {
            let d = match v.base {
                // Measured against its base, pair by pair (`Variant::base`).
                Some(base) => measure_over(all.iter().find(|x| x.name == base).expect("a base variant"), v, class, b),
                None => measure(v, class, b).0,
            };
            diffs.entry((v.name.clone(), class.name)).or_default().extend(d.iter().map(|x| x / scale));
        }
        max_load = max_load.max(load());
    };
    // The units a constant is fitted on are measured in blocks spread over the run (before the
    // others, among them, after them), their blocks pooled: three runs' worth, so a block measured
    // while the machine ran faster or slower moves a third of their pairs.
    let (fitted, others): (Vec<&Variant>, Vec<&Variant>) = all.iter().partition(|v| v.rounds > ROUNDS);
    let blocks = FITTED_ROUNDS / ROUNDS;
    for b in 0..blocks {
        for v in &fitted {
            block(v, b, &mut diffs);
        }
        for v in &others[others.len() * b / blocks..others.len() * (b + 1) / blocks] {
            block(v, 0, &mut diffs);
        }
    }
    // Each figure over the fixed pipeline: a unit's base's and its median over it.
    for v in &all {
        let mut line = format!("{:<46}", v.name);
        for class in texts_of(v) {
            let at_reference = v.base.map_or(0.0, |base| out[&(base.to_string(), class.name)]) + median(diffs[&(v.name.clone(), class.name)].clone());
            line.push_str(&format!(" {:>8.1}", at_reference));
            println!("UNIT\t{}\t{}\t{at_reference:.1}", v.name, class.name);
            out.insert((v.name.clone(), class.name), at_reference);
        }
        println!("{line}");
    }
    println!("(µs added per segment at p50, at the reference machine's speed; classes: {})", classes.iter().map(|c| c.name).collect::<Vec<_>>().join(" | "));
    // The dense rows, each on its own text, under both built-ins.
    for row in dense_rows() {
        let mut line = format!("{:<40}", row.name);
        for (class_name, id) in DENSE_CLASSES {
            let class = Class { name: class_name, prompts: vec![row.text.clone()], policy: policy(id, false), long: true, fresh: false };
            let added = median(measure(&row.variant, &class, 0).0) / scale;
            line.push_str(&format!(" {:>9.1}", added));
            out.insert((row.name.to_string(), class_name), added);
        }
        println!("{line}   (its dense line: {:.0})", row.line);
    }
    println!("(dense rows: µs added on a 10 KB text full of the set's or pack's own words; {} | {})", DENSE_CLASSES[0].0, DENSE_CLASSES[1].0);
    // Every zoo pack's figure beside its counts, for the fit.
    for (name, p) in zoo() {
        let work = aam_core::circuit::packcost::pack_work(&p, estimate::CLASSES.len(), estimate::PIKE_CAP, estimate::BUILT_CAP);
        for class in &classes {
            let c = estimate::CLASSES.iter().position(|n| class_of(class.name) == *n).unwrap();
            println!("{}", zoo_line(&name, class.name, out[&(name.clone(), class.name)] - out[&("v2".to_string(), class.name)], &p, &work, c));
        }
    }
    // The single-occurrence units beside what the estimate charges them without the pass one
    // occurrence runs (`estimate::ONCE`), for its fit.
    for v in all.iter().filter(|v| matches!(v.texts, Texts::SetOnce | Texts::PackOnce) && v.base.is_some()) {
        let Ok(by_class) = v.circuit.estimates_by_class(&v.data, true) else { continue };
        for class in &classes {
            let c = estimate::CLASSES.iter().position(|n| class_of(class.name) == *n).unwrap();
            let charged = by_class[0].1[c].unwrap_or(f64::NAN) - estimate::FLOOR[c];
            let over = out[&(v.name.clone(), class.name)] - out[&(v.base.unwrap().to_string(), class.name)];
            println!("ONCE\t{}\t{}\t{over:.1}\t{:.1}\t{:.1}", v.name, class.name, charged - estimate::ONCE[c], estimate::ONCE[c]);
        }
    }
    let end = load();
    println!("load {end:.2} at the end (the highest seen {:.2})", max_load.max(end));
    Run { figures: out, diffs, max_load: max_load.max(end) }
}

/// `--zoo`: v2 and every zoo pack on every class, each zoo pack's figure beside its counts
/// ([`zoo_line`]), the figures the pack cost model is fitted on.
fn run_zoo() -> Run {
    let classes = classes();
    let started = load();
    let short = &classes[0];
    let fixed_short = median(
        (0..ROUNDS)
            .flat_map(|_| short.prompts.iter().map(|p| timed(|| drop(GateCore.judge(p, Role::User, &short.policy)))))
            .collect(),
    );
    let scale = (fixed_short / (REFERENCE_SHORT_P50.as_secs_f64() * 1e6)).max(1.0);
    println!("load {started:.2}; the machine's scale {scale:.2}");
    let only = std::env::var("PCOST_ONLY").ok();
    let v2 = variant("v2", Circuit::compile(aam_core::circuit::SEGMENT_V2).unwrap(), StepData::default());
    // Counts only (no timing): `PCOST_COUNT_ONLY=1`.
    let count_only = std::env::var_os("PCOST_COUNT_ONLY").is_some();
    let mut out = BTreeMap::new();
    for (name, p) in zoo().into_iter().filter(|(n, _)| only.as_ref().is_none_or(|o| n.contains(o.as_str()))) {
        let counted = Instant::now();
        let work = aam_core::circuit::packcost::pack_work(&p, estimate::CLASSES.len(), estimate::PIKE_CAP, estimate::BUILT_CAP);
        println!("COUNT\t{name}\t{:.1} ms", counted.elapsed().as_secs_f64() * 1e3);
        let mut d = StepData::default();
        d.add_pack("p", p.clone()).unwrap();
        let v = variant(&name, v2_with(&step("p", "am_pack", "      pack: p\n")), d);
        let estimated = |names_on: bool| v.circuit.estimates_for(&v.data, names_on).map(|e| (e[0].added.as_secs_f64() * 1e6, e[0].class)).unwrap();
        let (off, on) = (estimated(false), estimated(true));
        println!("ESTIMATE\t{name}\t{:.0}\t{}\t{:.0}\t{}", off.0, off.1, on.0, on.1);
        for class in &classes {
            let added = if count_only { 0.0 } else { median(measure_over(&v2, &v, class, 0)) / scale };
            let c = estimate::CLASSES.iter().position(|n| class_of(class.name) == *n).unwrap();
            println!("{}", zoo_line(&name, class.name, added, &p, &work, c));
            out.insert((name.clone(), class.name), added);
        }
    }
    let end = load();
    println!("load {end:.2} at the end");
    Run { figures: out, diffs: BTreeMap::new(), max_load: started.max(end) }
}

/// The lower end of the bootstrap interval of the median of `diffs` (a unit's paired differences:
/// the run's own dispersion): the `alpha` quantile ([`ALPHA`], or [`FITTED_ALPHA`]) of the medians
/// of [`BOOTSTRAP`] resamples, drawn by a fixed-seed generator, so the same figures give the same
/// bound.
fn lower_bound(diffs: &[f64], seed: u64, alpha: f64) -> f64 {
    let n = diffs.len();
    if n == 0 {
        return f64::NAN;
    }
    let mut state = seed;
    let mut next = || {
        state = state.wrapping_add(0x9e37_79b9_7f4a_7c15);
        let mut z = state;
        z = (z ^ (z >> 30)).wrapping_mul(0xbf58_476d_1ce4_e5b9);
        z = (z ^ (z >> 27)).wrapping_mul(0x94d0_49bb_1331_11eb);
        z ^ (z >> 31)
    };
    let mut medians: Vec<f64> = (0..BOOTSTRAP).map(|_| median((0..n).map(|_| diffs[(next() % n as u64) as usize]).collect())).collect();
    medians.sort_by(f64::total_cmp);
    medians[(BOOTSTRAP as f64 * alpha) as usize]
}

/// The bootstrap's resamples, and the quantile a unit's median must be above for it to fail: a
/// unit fails only where its median is over its charge and a tenth with 99.5 % confidence, from its
/// own run's dispersion (a hundred-odd units on eighteen classes are checked in a run).
const BOOTSTRAP: usize = 1_000;
const ALPHA: f64 = 0.005;
/// The quantile the units a constant is fitted on ([`Variant::fitted`], about 136 checks a run) are
/// gated at: with [`FITTED_ROUNDS`] their intervals are a third as wide, and at 5 % a cut of a
/// quarter of `ONCE` fails a first run, where at 60 rounds and 0.5 % it passed.
const FITTED_ALPHA: f64 = 0.05;

/// The 1-minute load at or above which a failing run reports "unmeasured" instead of failing
/// Figures at 16 or more count for nothing; from 12, other work
/// slows the costliest units by 15-25 % against the quiet runs the constants are fitted on (a run at
/// 9.6 → 16.4 had the single-occurrence pass on name-dense text with names on 0.2 % past its
/// allowance), while runs at 3.7 → 5.3 and 6.2 → 9.5 passed on their first run.
const UNMEASURED_LOAD: f64 = 12.0;

/// A fixed seed per unit and class, for its bootstrap.
fn seed_of(unit: &str, class: &str) -> u64 {
    unit.bytes().chain([0]).chain(class.bytes()).fold(0xcbf2_9ce4_8422_2325u64, |h, b| (h ^ b as u64).wrapping_mul(0x100_0000_01b3))
}

/// The gates, on one run's figures (or three runs', pooled): the latency job's (`latency`) and the
/// estimate's (`estimate`).
fn failures(run: &Run, latency: bool, estimate_job: bool) -> Vec<String> {
    let figures = &run.figures;
    let classes = classes();
    let limit = STEPS_LIMIT.as_secs_f64() * 1e6;
    let mut out = Vec::new();
    for class in classes.iter().filter(|_| latency) {
        let v2 = figures[&("v2".to_string(), class.name)];
        // The design's gates: 1 ms on a 10 KB segment, 66 µs (the short floor's charge plus a
        // fifth) on a short one.
        let cap = if class.long { limit } else { estimate::FLOOR[0] * 1.2 };
        if v2 > cap {
            out.push(format!("v2 adds {v2:.1} µs on {} (limit {cap:.0})", class.name));
        }
        // am_names: no more than the names line says (the policy's own cost, by class).
        let c = estimate::CLASSES.iter().position(|n| class_of(class.name) == *n).unwrap();
        let names = figures[&("+ names, against names off".to_string(), class.name)] - v2;
        if names > estimate::NAMES[c] * 1.1 {
            out.push(format!("am_names adds {names:.1} µs on {}, over the names line's {:.0}", class.name, estimate::NAMES[c]));
        }
    }
    let routing = Circuit::compile(aam_core::circuit::EXAMPLE_MODEL_ROUTING).unwrap();
    // The example per path, names off and on, with each data and on the plain texts and
    // those holding the set's term once: the estimate, and what it measures at its worst class (the
    // name-dense ones with names on counted only where names are on).
    for (what, data) in [("example", routing_data()), ("example with injection packs", routing_data_injections())] {
        for names_on in [false, true] {
            for e in routing.estimates_for(&data, names_on).unwrap() {
                let charged = e.added.as_secs_f64() * 1e6;
                for once in ["", ", a set's term once"] {
                    let name = format!("{what}, path {}{once}", e.label);
                    let counted = classes.iter().filter(|c| c.long && (names_on || !class_of(c.name).contains("names on")));
                    let (worst, at) = counted.map(|c| (figures[&(name.clone(), c.name)], c.name)).fold((f64::MIN, ""), |w, x| if x.0 > w.0 { x } else { w });
                    // The limit holds for what quis starts: a path its estimate refuses (names on, with the
                    // injection packs and a set's term once) never runs.
                    if latency && charged <= limit && worst > limit {
                        out.push(format!("{name} adds {worst:.1} µs at its worst 10 KB class (limit {limit:.0}), names {}", if names_on { "on" } else { "off" }));
                    }
                    println!("{name}, names {}: estimated {charged:.0} µs ({}), measured at worst {worst:.1} µs ({at})", if names_on { "on" } else { "off" }, e.class);
                }
            }
        }
    }
    if !estimate_job {
        return out;
    }
    // Every unit and path against exactly what the estimate charges it on each class
    // (`Circuit::estimates_by_class`, names on: the name-dense classes with names on judge with
    // them): v2 (the floor), v2 with each zoo pack, set and stricter policy, the single-occurrence
    // units and the example's paths. A unit measured against a v2 is charged what it adds to v2's
    // charge. It fails where its median is over its charge and a tenth with confidence: the lower
    // end of its bootstrap interval is (`lower_bound`). A pack counted past its cap (the
    // pathological pack, and \b packs whose slowest matcher costs several ms) is refused instead:
    // charged at least `CAPPED_US`.
    let all = variants();
    let mut checked = 0usize;
    for v in &all {
        if v.name.starts_with("+ names") {
            continue;
        }
        if let Some(size) = v.data.pack_size("p") {
            if size.work.iter().any(|w| w.capped) {
                if (0..estimate::CLASSES.len()).all(|k| estimate::pack_us(k, size) < estimate::CAPPED_US) {
                    out.push(format!("{}: counted past its cap but charged below {} µs", v.name, estimate::CAPPED_US));
                }
                continue;
            }
            if v.name.contains("pathological") {
                out.push(format!("{}: not counted past its cap (it must be refused)", v.name));
            }
        }
        let by_class = v.circuit.estimates_by_class(&v.data, true).unwrap();
        let Some((_, charges)) = by_class.iter().find(|(label, _)| v.name.contains(&format!("path {label}")) || by_class.len() == 1) else {
            out.push(format!("{}: no path of its circuit is estimated", v.name));
            continue;
        };
        let over_v2 = v.base.is_some_and(|b| b.starts_with("v2"));
        // A many-occurrence unit's base: v2's own figure there, its unit's base.
        if v.many() && v.base.is_none() {
            continue;
        }
        if v.many() {
            // Many occurrences: the path's decision, names off and on. Its worst measured kind (the
            // base's figure and the unit's lower end over it) within its worst charged kind and a
            // tenth.
            for names_on in [false, true] {
                let counted: Vec<&Class> = classes.iter().filter(|c| run.diffs.contains_key(&(v.name.clone(), c.name)) && (names_on || !class_of(c.name).contains("names on"))).collect();
                let at = |class: &Class| estimate::CLASSES.iter().position(|n| class_of(class.name) == *n).unwrap();
                let (charged, charged_at) = counted.iter().map(|c| (charges[at(c)].expect("names on: every class"), c.name)).fold((f64::MIN, ""), |w, x| if x.0 > w.0 { x } else { w });
                let (measured, worst) = counted.iter().map(|c| (figures[&(v.name.clone(), c.name)], *c)).fold((f64::MIN, None), |w, (m, c)| if m > w.0 { (m, Some(c)) } else { w });
                let Some(worst) = worst else { continue };
                let d = &run.diffs[&(v.name.clone(), worst.name)];
                // A unit's differences are over its base (whose figure is over the fixed pipeline), a
                // base's over the fixed pipeline.
                let lower = v.base.map_or(0.0, |b| figures[&(b.to_string(), worst.name)]) + lower_bound(d, seed_of(&v.name, worst.name), v.alpha);
                let names = if names_on { "on" } else { "off" };
                println!("PATHCHECK\t{}\tnames {names}\t{measured:.1}\t{lower:.1}\t{}\t{charged:.1}\t{charged_at}", v.name, worst.name);
                checked += 1;
                if lower > charged * 1.1 {
                    out.push(format!("{}, names {names}: its path's worst kind measures {measured:.1} µs ({}; its interval's lower end {lower:.1}), over its worst charged kind's {charged:.0} ({charged_at}) and a tenth", v.name, worst.name));
                }
            }
            continue;
        }
        for class in &classes {
            let c = estimate::CLASSES.iter().position(|n| class_of(class.name) == *n).unwrap();
            let charged = charges[c].expect("names on: every class") - if over_v2 { estimate::FLOOR[c] } else { 0.0 };
            let d = &run.diffs[&(v.name.clone(), class.name)];
            let (measured, lower) = (median(d.clone()), lower_bound(d, seed_of(&v.name, class.name), v.alpha));
            println!("UNITCHECK\t{}\t{}\t{measured:.1}\t{lower:.1}\t{charged:.1}\t{}", v.name, class.name, if v.alpha == FITTED_ALPHA { "fitted" } else { "" });
            checked += 1;
            if lower > charged * 1.1 {
                out.push(format!("{} on {}: charged {charged:.0} µs, measured {measured:.1} (its interval's lower end {lower:.1}, over the charge and a tenth)", v.name, class.name));
            }
        }
    }
    println!("{checked} units and paths checked against the estimate, class by class (the many-occurrence units by their path's decision)");
    // The dense lines: never below what a set or a pack adds on text full of its own words.
    for row in dense_rows() {
        let measured = DENSE_CLASSES.iter().map(|(class, _)| figures[&(row.name.to_string(), *class)]).fold(f64::MIN, f64::max);
        println!("{}: its dense line {:.0} µs, measured at most {measured:.1}", row.name, row.line);
        if row.line < measured {
            out.push(format!("{}: the dense line says {:.0} µs, measured {measured:.1}", row.name, row.line));
        }
    }
    out
}

/// The dense rows' two policies.
const DENSE_CLASSES: [(&str, &str); 2] = [("dense, aam.user", "aam.user"), ("dense, aam.document", "aam.document")];

/// The estimate's class for a measured class.
fn class_of(name: &str) -> &'static str {
    match name {
        "short" => "short",
        "10 KB clean" => "10 KB clean",
        "10 KB injections" => "10 KB injections",
        "10 KB sensitive" | "10 KB sensitive, doc" => "10 KB sensitive",
        "10 KB names" => "10 KB name-dense",
        "10 KB names (names on)" => "10 KB name-dense, names on",
        "10 KB prose, typographic" => "10 KB prose, typographic",
        "10 KB injections, typographic" => "10 KB injections, typographic",
        "10 KB varied prose, typographic" => "10 KB varied prose, typographic",
        "10 KB prose, fresh" => "10 KB prose, fresh",
        "10 KB prose, typographic, fresh" => "10 KB prose, typographic, fresh",
        "10 KB injections, fresh" => "10 KB injections, fresh",
        "10 KB injections, typographic, fresh" => "10 KB injections, typographic, fresh",
        "10 KB sensitive, fresh" => "10 KB sensitive, fresh",
        "10 KB names, fresh" => "10 KB name-dense, fresh",
        "10 KB names (names on), fresh" => "10 KB name-dense, names on, fresh",
        "10 KB prose, smart quotes, fresh" => "10 KB prose, smart quotes, fresh",
        other => panic!("no estimate class for {other}"),
    }
}

/// Three runs as one: each figure their median, each unit's differences pooled (its interval drawn
/// from all of them), the highest load of any.
fn pooled(runs: Vec<Run>) -> Run {
    let figures = runs[0].figures.keys().map(|k| (k.clone(), median(runs.iter().map(|r| r.figures[k]).collect()))).collect();
    let diffs = runs[0].diffs.keys().map(|k| (k.clone(), runs.iter().flat_map(|r| r.diffs[k].iter().copied()).collect())).collect();
    let max_load = runs.iter().map(|r| r.max_load).fold(f64::MIN, f64::max);
    Run { figures, diffs, max_load }
}

/// `--occurrences`: each many-occurrence unit (the set, and the `(?-u:\b)` codename and
/// secret-scanner packs) against v2 on the same 10 KB texts holding its word 1 to 30 times per 10
/// KB ([`with_many`]; `PCOST_OCCURRENCES=1,2,…` sets the counts), 120 rounds a kind
/// (`PCOST_OCCURRENCE_ROUNDS`, a multiple of 60, sets them; the fitted units' texts, up to 180),
/// held kind by
/// kind to its own charge: its median within the charge and a tenth, and as the estimate job holds
/// a unit (its lower end at 0.5 % within them). Prints each count's worst kind, and `N`: the most
/// occurrences up to which the unit's charge holds on every kind, by its medians and by the job's
/// gate.
fn occurrences() {
    let counts: Vec<usize> = std::env::var("PCOST_OCCURRENCES").ok().map_or_else(|| vec![1, 2, 3, 5, 7, 10, 15, 20, 30], |v| v.split(',').filter_map(|n| n.trim().parse().ok()).collect());
    let classes = classes();
    let short = &classes[0];
    let fixed_short = median((0..ROUNDS).flat_map(|_| short.prompts.iter().map(|p| timed(|| drop(GateCore.judge(p, Role::User, &short.policy))))).collect());
    let scale = (fixed_short / (REFERENCE_SHORT_P50.as_secs_f64() * 1e6)).max(1.0);
    let started = load();
    let mut max_load = started;
    println!("load {started:.2}; the machine's scale {scale:.2}");
    let v2 = variant("v2", Circuit::compile(aam_core::circuit::SEGMENT_V2).unwrap(), StepData::default());
    let mut units = Vec::new();
    let mut d = StepData::default();
    d.add_set("s", set(50, &[])).unwrap();
    units.push((variant("+ set of 50 terms", v2_with(&step("s", "am_terms", "      set: s\n")), d), SET_ONCE, false));
    for (name, rules) in [("codename pack of 10", codename_rules()), ("secret-scanner pack of 12", secret_scanner_rules())] {
        let mut d = StepData::default();
        d.add_pack("p", regex_pack("p", &rules.iter().map(|p| ascii_edges(p)).collect::<Vec<_>>())).unwrap();
        units.push((variant(&format!("+ (?-u:\\b) {name}"), v2_with(&step("p", "am_pack", "      pack: p\n")), d), PACK_ONCE, true));
    }
    for (mut unit, occurrence, quoted) in units {
        // 120 rounds a kind by default: two of the job's runs pooled.
        unit.rounds = std::env::var("PCOST_OCCURRENCE_ROUNDS").ok().and_then(|r| r.parse().ok()).map_or(2 * ROUNDS, |r: usize| r.clamp(ROUNDS, FITTED_ROUNDS) / ROUNDS * ROUNDS);
        let charges = unit.circuit.estimates_by_class(&unit.data, true).unwrap()[0].1;
        let (mut n_median, mut n_gate, mut passed_median, mut passed_gate) = (0, 0, false, false);
        for &n in &counts {
            let mut worst: (f64, f64, f64, &str) = (f64::MIN, 0.0, 0.0, "");
            let (mut holds, mut gate) = (true, true);
            for class in many_classes(&classes, occurrence, n, quoted) {
                let c = estimate::CLASSES.iter().position(|k| class_of(class.name) == *k).unwrap();
                let charged = charges[c].expect("names on: every class") - estimate::FLOOR[c];
                let d: Vec<f64> = (0..unit.rounds / ROUNDS).flat_map(|b| measure_over(&v2, &unit, &class, b)).map(|x| x / scale).collect();
                let (m, lower) = (median(d.clone()), lower_bound(&d, seed_of(&unit.name, class.name), ALPHA));
                println!("OCC\t{}\t{n}\t{}\t{m:.1}\t{lower:.1}\t{charged:.1}", unit.name, class.name);
                holds &= m <= charged * 1.1;
                gate &= lower <= charged * 1.1;
                if m / charged > worst.0 {
                    worst = (m / charged, m, charged, class.name);
                }
            }
            max_load = max_load.max(load());
            let says = |ok: bool| if ok { "holds" } else { "is passed" };
            println!("{} at {n} occurrences per 10 KB: its charge {} by the medians, {} by the job's gate; worst kind {} (median {:.1} against {:.1}, {:.2}×)", unit.name, says(holds), says(gate), worst.3, worst.1, worst.2, worst.0);
            // N: every count up to it holds.
            (passed_median, passed_gate) = (passed_median || !holds, passed_gate || !gate);
            if !passed_median {
                n_median = n;
            }
            if !passed_gate {
                n_gate = n;
            }
        }
        println!("N\t{}\t{n_median} by the medians\t{n_gate} by the job's gate", unit.name);
    }
    println!("load {:.2} at the end (the highest seen {max_load:.2})", load());
}

fn main() {
    // On macOS, the performance cores: a thread of the user-interactive class is scheduled there
    // first, so an efficiency core doesn't take some of a unit's pairs and not others.
    #[cfg(target_os = "macos")]
    {
        // SAFETY: sets this thread's own scheduling class; no pointers.
        let set = unsafe { libc::pthread_set_qos_class_self_np(libc::qos_class_t::QOS_CLASS_USER_INTERACTIVE, 0) };
        println!("this thread's QoS class: user-interactive ({})", if set == 0 { "set" } else { "refused" });
    }
    if std::env::args().any(|a| a == "--occurrences") {
        return occurrences();
    }
    let latency = std::env::args().any(|a| a == "--check");
    let estimate_job = std::env::args().any(|a| a == "--estimate");
    // Gate on the first run alone, never pooling (a mutant must fail it).
    let one_run = std::env::args().any(|a| a == "--one-run");
    let started = Instant::now();
    let first = run();
    if !latency && !estimate_job {
        return;
    }
    let mut failed = failures(&first, latency, estimate_job);
    let mut max_load = first.max_load;
    if one_run {
        for f in &failed {
            println!("run 1 failed: {f}");
        }
    } else if !failed.is_empty() {
        for f in &failed {
            println!("run 1 failed: {f}; running twice more, to gate on the three runs pooled");
        }
        let mut runs = vec![first];
        for n in 2..=3 {
            println!("--- run {n}");
            runs.push(run());
        }
        let all = pooled(runs);
        max_load = all.max_load;
        failed = failures(&all, latency, estimate_job);
    }
    println!("took {:.0} s; the highest 1-minute load seen {max_load:.2}", started.elapsed().as_secs_f64());
    if failed.is_empty() {
        println!("check: ok");
    } else if max_load >= UNMEASURED_LOAD {
        for f in &failed {
            eprintln!("unmeasured: {f}");
        }
        println!("check: unmeasured (the 1-minute load reached {max_load:.2}, at or above {UNMEASURED_LOAD}: the estimate is fitted on quieter runs, and other work slows the costliest units)");
        std::process::exit(3);
    } else {
        for f in &failed {
            eprintln!("check failed: {f}");
        }
        std::process::exit(1);
    }
}
