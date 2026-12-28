//! `quis circuit check <file>`: what an author runs while iterating on a circuit
//! (docs/aam-plugin.md §7, §8.1). The profile and the caps, then the start-up rule, then a dry
//! run: every prompt of the conformance vectors (and `--corpus`), as user text and as a document,
//! judged by the fixed pipeline and by the circuit, compared judgment for judgment. It prints
//! counts, kinds, step names and timings, never a prompt. The timings go by size class: the
//! conformance prompts (short), then the corpus's by the latency job's classes (up to 1 KB,
//! 1-12 KB, over 12 KB not gated), and the latency estimate as the 10 KB class's figure.
//!
//! The configuration is read as quis's start reads it, the global options (`--config`,
//! `--names`, `--fail-mode`, …) and the environment included; the file stands in for the
//! configuration's own circuit, which is never read. A configuration the start refuses refuses
//! any circuit here too.
//!
//! **The start-up rule:** a whole-judgment circuit only in the built-in shape (one judge step, no
//! condition, no `dynamic`), its estimate ([`Circuit::added_estimate`]) within 50 µs a segment
//! (`config::over_the_estimate`); a step-by-step circuit with every pack, set and stricter policy
//! it names configured, and every path's estimate within 1 ms per 10 KB on its costliest text
//! kind (`config::over_the_limit`).
//!
//! Exit 0: the circuit is valid, the start-up rule admits it, its judgments pass (every one the
//! fixed pipeline's; for a circuit with optional steps, which may change a judgment, none failed
//! and none less severe than the fixed pipeline's), and it adds no more time per segment, at the
//! median in any gated class, than its limit (50 µs for a whole-judgment circuit, 1 ms for a
//! step-by-step one, [`aam_core::circuit::scaled`] by the conformance prompts' speed against
//! [`REFERENCE_VECTORS_P50`]; a debug build prints its timings without gating them). 1: it is
//! valid, but a judgment differed, failed or was less severe, or it adds too much time. 11: it is
//! not valid (each problem names its place in the document), or the start-up rule refuses it:
//! quis refuses to start with it.
//!
//! **`--experiment`:** the same dry run for a circuit the start-up rule refuses, as long as the
//! lint accepts it (its caps bound what each run can cost, and each run has the circuit's
//! deadline). It reports the differences by kind and step and the added time by size class, then
//! concludes: the failures first, the latency at the worst class (the 10 KB estimate among them),
//! and whether the start-up rule admits the circuit. It serves nothing, and exits 0 when it
//! completes; 1 when every judgment failed (with circuit.mode on, every prompt would fail closed);
//! 11 still for a circuit that is not valid. Experiments are dry runs; the hosted gate's
//! `shadow` mode runs a circuit on real traffic.

use std::collections::BTreeSet;
use std::path::PathBuf;
use std::sync::Arc;
use std::time::Instant;

use aam_core::circuit::{
    Circuit, CircuitStage, ShadowCounts, ShadowStage, ADDED_P50_LIMIT, MAX_DEPTH, MAX_DOCUMENT_BYTES,
    MAX_EFFECTS, REFERENCE_VECTORS_P50,
};
use aam_core::engine::{GateCore, Stage};
use aam_core::{EngineConfig, Role};

use crate::cli::GlobalArgs;

#[derive(Debug, clap::Args)]
pub struct Args {
    #[command(subcommand)]
    pub command: CircuitCommand,
}

#[derive(Debug, clap::Subcommand)]
pub enum CircuitCommand {
    /// Check a circuit: the cleaning profile and its caps, the start-up rule with the configuration
    /// as quis's start reads it (--config, --names and the other global options included), then a
    /// dry run against the fixed pipeline over the conformance prompts (counts only).
    Check {
        /// The circuit document (YAML).
        file: PathBuf,
        /// More prompts for the dry run: one per line, or JSON lines with a "text" field (at most
        /// 10,000).
        #[arg(long, value_name = "FILE")]
        corpus: Option<PathBuf>,
        /// An experiment: dry-run a circuit the start-up rule refuses (the lint must still accept
        /// it), and report what it would change and cost. Nothing is served; exit 0 when the dry
        /// run completes, 1 when every judgment failed.
        #[arg(long)]
        experiment: bool,
    },
    /// Explain a circuit in plain language: what each step checks, which are the floor, which run
    /// for which model and endpoint, and what each path costs (never a term or a rule's pattern),
    /// with the configuration as quis's start reads it (--config, --names and the other global
    /// options included).
    Explain {
        /// The circuit document (YAML).
        file: PathBuf,
        /// The model a request names (`vendor/model`; a bare model names no provider and is
        /// unknown): print the path it takes.
        #[arg(long, value_name = "MODEL")]
        model: Option<String>,
        /// Where a request goes (`anthropic`, `openai`, or a configured label such as `local`): the
        /// first-party hosts are their provider whatever a label says; the hook, the sidecar and
        /// `quis pipe` wrapping `claude` are `anthropic`.
        #[arg(long, value_name = "LABEL")]
        endpoint: Option<String>,
        /// The same as JSON, for an AI or a script.
        #[arg(long)]
        json: bool,
    },
}

/// The fewest timings a size class's figures are taken from: a class of fewer judgments is timed
/// again until it holds as many.
const MIN_TIMINGS: usize = 25;

/// The most prompts `--corpus` adds: the dry run stays short.
const MAX_CORPUS_PROMPTS: usize = 10_000;

/// The conformance vectors whose texts the dry run judges (built in, so the check needs no
/// checkout).
const VECTORS: [&str; 3] = [
    include_str!("../../../../../conformance/aam/requests.json"),
    include_str!("../../../../../conformance/aam/names.json"),
    include_str!("../../../../../conformance/aam/hybrid.json"),
];

/// Every `raw` and `prompt` string in the vectors, once each.
fn vector_prompts() -> Vec<String> {
    fn walk(v: &serde_json::Value, out: &mut BTreeSet<String>) {
        match v {
            serde_json::Value::Object(m) => {
                for (k, v) in m {
                    match (k.as_str(), v) {
                        ("raw" | "prompt", serde_json::Value::String(s)) => {
                            out.insert(s.clone());
                        }
                        _ => walk(v, out),
                    }
                }
            }
            serde_json::Value::Array(a) => a.iter().for_each(|v| walk(v, out)),
            _ => {}
        }
    }
    let mut out = BTreeSet::new();
    for text in VECTORS {
        if let Ok(v) = serde_json::from_str(text) {
            walk(&v, &mut out);
        }
    }
    out.into_iter().collect()
}

/// The prompts of a `--corpus` file.
fn corpus_prompts(path: &std::path::Path) -> std::io::Result<Vec<String>> {
    let text = std::fs::read_to_string(path)?;
    Ok(text
        .lines()
        .filter(|l| !l.trim().is_empty())
        .map(|l| match serde_json::from_str::<serde_json::Value>(l) {
            Ok(serde_json::Value::Object(m)) => m.get("text").and_then(|t| t.as_str()).unwrap_or(l).to_string(),
            _ => l.to_string(),
        })
        .take(MAX_CORPUS_PROMPTS)
        .collect())
}

pub fn exec(args: Args, global: &GlobalArgs) -> i32 {
    if global.color.is_some() {
        eprintln!("quis: --color is for login, judge and restore");
        return super::EXIT_USAGE;
    }
    // The configuration as quis's start reads it, the global options (`--config`, `--names`,
    // `--fail-mode`, …) included, so a circuit is checked against what would start.
    let overrides = match global.overrides() {
        Ok(o) => o,
        Err(e) => {
            eprintln!("quis: {e}");
            return super::EXIT_CONFIG;
        }
    };
    let (file, corpus, experiment) = match args.command {
        CircuitCommand::Check { file, corpus, experiment } => (file, corpus, experiment),
        CircuitCommand::Explain { file, model, endpoint, json } => {
            return super::explain::exec(&file, model.as_deref(), endpoint.as_deref(), json, &overrides)
        }
    };
    // An experiment skips only the start-up rule (the shape and the estimate), never the lint.
    let load = if experiment { crate::config::compile_circuit } else { crate::config::load_circuit };
    let circuit = match load(&file) {
        Ok(c) => Arc::new(c),
        Err(problems) => {
            let n = problems.len();
            eprintln!("quis: the circuit is invalid ({n} {}); quis would refuse to start with it:", if n == 1 { "problem" } else { "problems" });
            for p in problems {
                eprintln!("  - {p}");
            }
            return super::EXIT_USAGE;
        }
    };
    let (effects, depth, bytes) = circuit.size();
    println!("circuit {}", circuit.identity());
    println!(
        "profile: ok ({effects} effects of at most {MAX_EFFECTS}, {depth} deep of at most {MAX_DEPTH}, {bytes} bytes of at most {MAX_DOCUMENT_BYTES})"
    );
    // A step-by-step circuit: the data it names from the configuration, the start-up rule (every
    // name configured, every path within 1 ms per 10 KB on its costliest text kind), each path's estimate.
    let steps = circuit.kind() == aam_core::circuit::Kind::Steps;
    let mut data = Arc::new(aam_core::circuit::StepData::default());
    let mut estimate = circuit.added_estimate();
    // The configuration, for either kind: one quis's start refuses, refuses any circuit.
    let facts = super::explain::facts(&circuit, &overrides);
    if !steps && !facts.problems.is_empty() && !experiment {
        refuse(facts.problems);
        return super::EXIT_USAGE;
    }
    let mut refused = facts.problems.first().cloned().or_else(|| crate::config::over_the_estimate(&circuit));
    if steps {
        let mut problems = facts.problems;
        let estimates = circuit.estimates_for(&facts.data, facts.names_on);
        if problems.is_empty() {
            problems.extend(crate::config::over_the_limit(&circuit, &facts.data, facts.names_on).into_iter().map(|why| format!("circuit.path: {why}")));
        }
        if !problems.is_empty() && !experiment {
            refuse(problems);
            return super::EXIT_USAGE;
        }
        refused = problems.first().cloned();
        for e in estimates.iter().flatten() {
            let path = if e.label.is_empty() { "the circuit".to_string() } else { format!("the path {}", e.label) };
            println!(
                "estimate: {path} adds +{:.0} µs per 10 KB segment on its costliest text kind, {} the limit of {} µs",
                e.added.as_secs_f64() * 1e6,
                if e.added > aam_core::circuit::estimate::STEPS_LIMIT { "over" } else { "within" },
                aam_core::circuit::estimate::STEPS_LIMIT.as_micros()
            );
        }
        if let Some(w) = circuit.unknown_path_warning() {
            println!("warning: {w}");
        }
        estimate = estimates.ok().and_then(|e| e.into_iter().map(|e| e.added).max()).unwrap_or_default();
        data = Arc::new(facts.data);
    } else {
        println!(
            "estimate: {:.0} µs added per segment of up to 10 KB, {} the latency limit of {} µs (from the circuit's shape, on the reference machine)",
            estimate.as_secs_f64() * 1e6,
            if estimate > ADDED_P50_LIMIT { "over" } else { "within" },
            ADDED_P50_LIMIT.as_micros()
        );
    }
    if experiment {
        println!("experiment: a dry run only; nothing is served");
    }
    let mut prompts = vector_prompts();
    let from_vectors = prompts.len();
    let mut source = format!("{from_vectors} prompts from the conformance vectors");
    if let Some(path) = corpus {
        match corpus_prompts(&path) {
            Ok(more) => {
                source.push_str(&format!(" + {} from the corpus file", more.len()));
                prompts.extend(more);
            }
            Err(e) => {
                eprintln!("quis: the corpus file cannot be read ({})", e.kind());
                return super::EXIT_USAGE;
            }
        }
    }
    let Some(outcome) = dry_run(&circuit, &data, &prompts, from_vectors, &source) else {
        return super::EXIT_INTERNAL;
    };
    if !experiment {
        return outcome.exit();
    }
    let limit = if steps { aam_core::circuit::estimate::STEPS_LIMIT } else { ADDED_P50_LIMIT };
    for line in conclusion(&outcome, estimate, limit, steps, refused.as_deref()) {
        println!("{line}");
    }
    // Every judgment failed: with circuit.mode on, every prompt would fail closed.
    if outcome.compared > 0 && outcome.failed == outcome.compared {
        super::EXIT_REJECT
    } else {
        super::EXIT_ALLOW
    }
}

/// The problems quis's start would refuse a circuit with, on stderr.
fn refuse(problems: Vec<String>) {
    let n = problems.len();
    eprintln!("quis: the circuit is invalid ({n} {}); quis would refuse to start with it:", if n == 1 { "problem" } else { "problems" });
    for p in problems {
        eprintln!("  - {}", crate::config::shown_problem(&p));
    }
}

/// An experiment's conclusion, in this order: the failures (with circuit.mode on, each fails
/// closed), the latency by the worst size class, and whether the start-up rule admits the circuit.
fn conclusion(outcome: &Outcome, estimate: std::time::Duration, limit: std::time::Duration, steps: bool, refused: Option<&str>) -> Vec<String> {
    let mut lines = Vec::new();
    let Outcome { compared, failed, differed, .. } = *outcome;
    if failed > 0 {
        lines.push(format!(
            "failures: {failed} of {compared} judgments failed (by kind above): with circuit.mode on, each would fail closed"
        ));
    }
    if differed > failed {
        lines.push(format!("differences: {} of {compared} judgments differed from the fixed pipeline's (by kind above)", differed - failed));
    }
    // The 10 KB class: the estimate (a step-by-step circuit's costliest path), and what the
    // corpus's prompts of 1-12 KB measured.
    let limit = limit.as_secs_f64() * 1e6;
    let estimated = estimate.as_secs_f64() * 1e6;
    let ten_kb = outcome.classes.iter().find(|c| c.size == Size::TenKb && outcome.gated);
    let ten_kb_figure = estimated.max(ten_kb.map_or(0.0, |c| c.median));
    let ten_kb_over = estimated > limit || ten_kb.is_some_and(|c| c.median > outcome.limit);
    let measured_at = |c: &ClassFigures| format!("{:.0} µs median on {}", c.median, c.size.of_the_corpus());
    // The worst class: the one furthest over its limit, or the closest to it.
    let mut worst: Option<(f64, String, bool)> = None;
    let mut consider = |ratio: f64, what: String, over: bool| {
        if worst.as_ref().is_none_or(|(r, _, _)| ratio > *r) {
            worst = Some((ratio, what, over));
        }
    };
    let ten_kb_what = match ten_kb {
        Some(c) => format!("10 KB (estimate {estimated:.0} µs; measured {})", measured_at(c)),
        None => format!("10 KB (estimate {estimated:.0} µs)"),
    };
    consider(ten_kb_figure / limit.max(f64::EPSILON), ten_kb_what, ten_kb_over);
    if outcome.gated {
        for c in outcome.classes.iter().filter(|c| c.size.gated() && c.size != Size::TenKb) {
            consider(c.median / outcome.limit.max(f64::EPSILON), format!("{} (measured {:.0} µs median)", c.size.label(), c.median), c.median > outcome.limit);
        }
    }
    if let Some((_, what, over)) = worst {
        lines.push(if over {
            format!("latency: over the limit at {what}")
        } else {
            format!("latency: within the limit in every size class; the closest, {what}")
        });
    }
    let weaker = outcome.weaker;
    lines.push(match refused {
        Some(why) => format!(
            "quis won't start with this circuit (circuit.mode on or shadow): {why}. Experiments are dry runs; the hosted \
             gate's shadow mode runs a circuit on real traffic."
        ),
        // A step-by-step circuit's judgments may differ (its steps add): none may be less severe.
        None if steps && failed > 0 => format!("the start-up rule admits this circuit, but it failed {failed} of {compared} judgments"),
        None if steps && weaker > 0 => format!("the start-up rule admits this circuit, but {weaker} of {compared} judgments were less severe than the fixed pipeline's"),
        None if steps => "quis would start with this circuit: the start-up rule admits it (every name it uses configured, every path within \
                          the limit on its costliest text kind), and no judgment was less severe than the fixed pipeline's"
            .to_string(),
        None if failed > 0 => format!("phase 1's rule admits this circuit, but it failed {failed} of {compared} judgments"),
        None if differed > 0 => format!("phase 1's rule admits this circuit, but {differed} of {compared} judgments differed from the fixed pipeline's"),
        None => "quis would start with this circuit: phase 1's rule admits it (the built-in shape, its estimate within the latency limit)".to_string(),
    });
    lines
}

/// The dry run's size classes: the conformance prompts, then the corpus's by the latency job's
/// classes (`examples/circuit_latency.rs`): up to 1 KB, 1-12 KB (its 10 KB class), and over 12 KB
/// (not gated).
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord)]
enum Size {
    Vectors,
    Short,
    TenKb,
    Long,
}

impl Size {
    fn of(index: usize, from_vectors: usize, bytes: usize) -> Size {
        match bytes {
            _ if index < from_vectors => Size::Vectors,
            0..=1_000 => Size::Short,
            1_001..=12_000 => Size::TenKb,
            _ => Size::Long,
        }
    }

    fn label(self) -> &'static str {
        match self {
            Size::Vectors => "short prompts",
            Size::Short => "up to 1 KB",
            Size::TenKb => "1-12 KB",
            Size::Long => "over 12 KB",
        }
    }

    fn of_the_corpus(self) -> String {
        format!("the corpus's prompts of {}", self.label())
    }

    /// The latency job gates every size up to 12 KB.
    fn gated(self) -> bool {
        self != Size::Long
    }
}

/// What one size class measured: the time the circuit adds per judgment, and the prompts' size.
struct ClassFigures {
    size: Size,
    judgments: usize,
    /// The timings its figures are taken from: at least [`MIN_TIMINGS`].
    timings: usize,
    median_bytes: usize,
    median: f64,
    p99: f64,
}

/// What a dry run found.
struct Outcome {
    /// Judgments compared with the fixed pipeline's.
    compared: u64,
    /// Judgments the circuit failed (a run error: each fails closed with circuit.mode on).
    failed: u64,
    /// Judgments that differed from the fixed pipeline's, the failed ones among them.
    differed: u64,
    /// Differences by kind (a judgment can differ in more than one).
    differences: u64,
    /// The added time by size class.
    classes: Vec<ClassFigures>,
    /// The latency limit scaled to this machine, in µs.
    limit: f64,
    /// Timings are gated (an optimised build).
    gated: bool,
    /// A gated class added more time per segment than the latency limit.
    slow: bool,
    /// The circuit adds optional steps (a step-by-step circuit with packs, sets, names or a stricter
    /// policy): its judgments may differ from the fixed pipeline's, never with a less severe action.
    additive: bool,
    /// Judgments whose action was less severe than the fixed pipeline's (never, by the floor).
    weaker: u64,
}

impl Outcome {
    /// `quis circuit check`'s exit: 0 when it judged as the fixed pipeline does (a circuit that adds
    /// steps: when no judgment failed or was less severe), in time; else 1.
    fn exit(&self) -> i32 {
        let judged = match self.additive {
            true => self.failed == 0 && self.weaker == 0,
            false => self.differences == 0,
        };
        if judged && !self.slow {
            super::EXIT_ALLOW
        } else {
            super::EXIT_REJECT
        }
    }
}

/// An action's severity as the decision joins actions (Obfuscate and Redact rank equal).
fn severity(a: aam_core::engine::Action) -> u8 {
    use aam_core::engine::Action;
    match a {
        Action::Allow => 0,
        Action::Censor => 1,
        Action::Obfuscate | Action::Redact => 2,
        Action::Reject => 3,
    }
}

/// Judge every prompt as user text and as a document with the fixed pipeline and with the
/// circuit; print the comparison and the time the circuit adds by size class, against the latency
/// limit. `None`: the built-in policies did not load.
fn dry_run(circuit: &Arc<Circuit>, data: &Arc<aam_core::circuit::StepData>, prompts: &[String], from_vectors: usize, source: &str) -> Option<Outcome> {
    let Ok(engine) = aam_core::Engine::new(&EngineConfig::default()) else {
        eprintln!("quis: the built-in policies did not load");
        return None;
    };
    let policies = engine.policies();
    let counts = Arc::new(ShadowCounts::default());
    let stage = || CircuitStage::new(circuit.clone(), Arc::new(GateCore)).with_data(data.clone());
    let shadow = ShadowStage::new(Arc::new(GateCore), stage(), counts.clone());
    let timed = stage();
    let mut added: std::collections::BTreeMap<Size, Vec<(f64, usize)>> = Default::default();
    let mut judged: std::collections::BTreeMap<Size, Vec<(usize, Role)>> = Default::default();
    let mut fixed_vectors = Vec::new();
    let (mut failed, mut differed, mut weaker) = (0, 0, 0);
    let additive = circuit.paths().iter().any(|p| {
        p.steps().iter().any(|(provider, name)| {
            aam_core::circuit::floor::OPTIONAL.contains(provider) || (*provider == aam_core::circuit::floor::DECIDE && name.is_some())
        })
    });
    let tally = |counts: &ShadowCounts| {
        let report = counts.report();
        let failed: u64 = report.differences.iter().filter(|((kind, _), _)| kind.starts_with("error.")).map(|(_, n)| n).sum();
        (failed, report.differences.values().sum::<u64>())
    };
    // The fixed pipeline's time and the circuit's on one judgment, timed apart from the
    // comparison, in alternating order (the fixed stage first for even (pass + prompt + role),
    // the circuit first for odd), so neither gains from caches the other has just warmed.
    let time_pair = |pass: usize, i: usize, r: usize, role: Role| {
        let (prompt, policy) = (&prompts[i], policies.policy(role));
        let time = |judge: &dyn Fn()| {
            let started = Instant::now();
            judge();
            started.elapsed()
        };
        let fixed_once = || drop(GateCore.judge(prompt, role, policy));
        let circuit_once = || drop(timed.judge(prompt, role, policy));
        if (pass + i + r).is_multiple_of(2) {
            let fixed = time(&fixed_once);
            (fixed, time(&circuit_once))
        } else {
            let with = time(&circuit_once);
            (time(&fixed_once), with)
        }
    };
    let added_us = |(fixed, with): (std::time::Duration, std::time::Duration)| with.as_secs_f64() * 1e6 - fixed.as_secs_f64() * 1e6;
    for (i, prompt) in prompts.iter().enumerate() {
        for (r, role) in [Role::User, Role::Document].into_iter().enumerate() {
            let before = tally(&counts);
            let _ = shadow.judge(prompt, role, policies.policy(role));
            let after = tally(&counts);
            // One failure counts once (a run error); a completed judgment may differ in more than
            // one kind.
            failed += after.0 - before.0;
            differed += u64::from(after.1 > before.1);
            // The floor: a circuit's action is never less severe than the fixed pipeline's.
            if let (Ok(f), Ok(c)) = (GateCore.judge(prompt, role, policies.policy(role)), timed.judge(prompt, role, policies.policy(role))) {
                weaker += u64::from(severity(c.action) < severity(f.action));
            }
            let pair = time_pair(0, i, r, role);
            let size = Size::of(i, from_vectors, prompt.len());
            added.entry(size).or_default().push((added_us(pair), prompt.len()));
            judged.entry(size).or_default().push((i, role));
            if size == Size::Vectors {
                fixed_vectors.push(pair.0);
            }
        }
    }
    // A class of a few judgments (a corpus of a few long prompts) is timed again, pass by pass,
    // until it holds MIN_TIMINGS: one preempted judgment is not its median.
    for (size, pairs) in &judged {
        let passes = MIN_TIMINGS.div_ceil(pairs.len());
        for pass in 1..passes {
            for &(i, role) in pairs {
                let r = usize::from(role == Role::Document);
                added.entry(*size).or_default().push((added_us(time_pair(pass, i, r, role)), prompts[i].len()));
            }
        }
    }
    let report = counts.report();
    let total: u64 = report.differences.values().sum();
    println!(
        "dry run: {} judgments compared with the fixed pipeline: {}",
        report.compared,
        if total == 0 { "no differences".to_string() } else { format!("{total} differences") }
    );
    println!("  ({source}, each as user text and as a document)");
    if additive {
        println!(
            "  the circuit adds steps, so its judgments may differ: {}",
            if weaker == 0 { "none less severe than the fixed pipeline's".to_string() } else { format!("{weaker} less severe than the fixed pipeline's") }
        );
    }
    for ((kind, step), n) in &report.differences {
        println!("  {kind} at {step} {n}");
    }
    fixed_vectors.sort();
    let fixed_p50 = fixed_vectors.get(fixed_vectors.len().saturating_sub(1) / 2).copied().unwrap_or_default();
    // A step-by-step circuit's limit is 1 ms per 10 KB; phase 1's shape keeps 50 µs.
    let base = if circuit.kind() == aam_core::circuit::Kind::Steps { aam_core::circuit::estimate::STEPS_LIMIT } else { ADDED_P50_LIMIT };
    let limit = aam_core::circuit::scaled(base, fixed_p50, REFERENCE_VECTORS_P50).as_secs_f64() * 1e6;
    // Timings of an unoptimised build say nothing about the shipped one: not gated.
    let gated = !cfg!(debug_assertions);
    println!("added per segment, by size class (the circuit's time less the fixed pipeline's, judgment by judgment):");
    let mut classes = Vec::new();
    for (size, mut figures) in added {
        let judgments = judged.get(&size).map_or(0, Vec::len);
        figures.sort_by(|a, b| a.0.total_cmp(&b.0));
        let at = |q: f64| figures.get(((figures.len() as f64 - 1.0) * q).round() as usize).map_or(0.0, |f| f.0);
        let mut bytes: Vec<usize> = figures.iter().map(|f| f.1).collect();
        bytes.sort_unstable();
        let class = ClassFigures { size, judgments, timings: figures.len(), median_bytes: bytes[bytes.len() / 2], median: at(0.5), p99: at(0.99) };
        let whose = if size == Size::Vectors { "the conformance vectors" } else { "the corpus" };
        let verdict = if !size.gated() {
            "not gated (as in the latency job)".to_string()
        } else if !gated {
            format!("not gated against the latency limit of {limit:.0} µs (a debug build)")
        } else if class.median > limit {
            format!("over the latency limit of {limit:.0} µs")
        } else {
            format!("within the latency limit of {limit:.0} µs")
        };
        let timings = if class.timings > class.judgments { format!(", timed {} times", class.timings) } else { String::new() };
        println!(
            "  {} ({whose}: {} judgments, median {} bytes{timings}): {:.0} µs median, {:.0} µs p99, {verdict}",
            size.label(),
            class.judgments,
            class.median_bytes,
            class.median,
            class.p99
        );
        classes.push(class);
    }
    if circuit.kind() == aam_core::circuit::Kind::Steps {
        println!("  10 KB: each path's estimate, above, against the limit of {} µs on its costliest text kind", base.as_micros());
    } else {
        let estimate = circuit.added_estimate();
        println!(
            "  10 KB, the estimate (from the circuit's shape): {:.0} µs, {} the latency limit of {} µs",
            estimate.as_secs_f64() * 1e6,
            if estimate > ADDED_P50_LIMIT { "over" } else { "within" },
            ADDED_P50_LIMIT.as_micros()
        );
    }
    println!(
        "  (measured against {} µs scaled by this machine: the fixed pipeline's p50 on the conformance prompts, {:.1} µs, against {} µs)",
        base.as_micros(),
        fixed_p50.as_secs_f64() * 1e6,
        REFERENCE_VECTORS_P50.as_micros()
    );
    let slow = gated && classes.iter().any(|c| c.size.gated() && c.median > limit);
    Some(Outcome { compared: report.compared, failed, differed, differences: total, classes, limit, gated, slow, additive, weaker })
}

#[cfg(test)]
mod tests {
    use super::*;

    /// Phase 1's whole-judgment circuit: its limit, its rule.
    fn conclusion_v1(outcome: &Outcome, estimate: std::time::Duration, refused: Option<&str>) -> Vec<String> {
        conclusion(outcome, estimate, ADDED_P50_LIMIT, false, refused)
    }

    #[test]
    fn a_step_by_step_experiments_conclusion_follows_the_start_up_rule() {
        let class = |median| ClassFigures { size: Size::Vectors, judgments: 2, timings: 26, median_bytes: 10, median, p99: median };
        let outcome = |differed, weaker| Outcome { compared: 110, failed: 0, differed, differences: differed, classes: vec![class(120.0)], limit: 1_000.0, gated: true, slow: false, additive: true, weaker };
        let limit = aam_core::circuit::estimate::STEPS_LIMIT;
        let us = std::time::Duration::from_micros;
        // Its judgments differ (its steps add), none less severe: it would start, its estimate within 1 ms.
        let lines = conclusion(&outcome(4, 0), us(910), limit, true, None);
        assert!(lines.contains(&"latency: within the limit in every size class; the closest, 10 KB (estimate 910 µs)".to_string()), "{lines:?}");
        assert!(lines.last().unwrap().starts_with("quis would start with this circuit: the start-up rule admits it"), "{lines:?}");
        let lines = conclusion(&outcome(4, 2), us(910), limit, true, None);
        assert_eq!(lines.last().unwrap(), "the start-up rule admits this circuit, but 2 of 110 judgments were less severe than the fixed pipeline's");
        let lines = conclusion(&outcome(0, 0), us(1_200), limit, true, Some("the circuit adds an estimated 1200 µs"));
        assert!(lines[0].starts_with("latency: over the limit at 10 KB (estimate 1200 µs)"), "{lines:?}");
        assert!(lines[1].starts_with("quis won't start with this circuit"), "{lines:?}");
    }

    #[test]
    fn an_experiments_conclusion_puts_failures_first_and_follows_the_worst_class() {
        use std::time::Duration;
        let class = |size, median| ClassFigures { size, judgments: 2, timings: 26, median_bytes: 10, median, p99: median };
        let outcome = |failed, differed, gated, classes| Outcome { compared: 110, failed, differed, differences: differed, classes, limit: 50.0, gated, slow: false, additive: false, weaker: 0 };
        let us = Duration::from_micros;
        let start = "quis would start with this circuit: phase 1's rule admits it (the built-in shape, its estimate within the latency limit)";
        // Admitted and equal, every class within: the closest class named, and it would start.
        let lines = conclusion_v1(&outcome(0, 0, true, vec![class(Size::Vectors, 12.0)]), us(40), None);
        assert_eq!(lines, ["latency: within the limit in every size class; the closest, 10 KB (estimate 40 µs)", start]);
        // Admitted, but judgments differed or failed: never "would start", and the failures first.
        let lines = conclusion_v1(&outcome(0, 3, true, vec![class(Size::Vectors, 12.0)]), us(40), None);
        assert_eq!(lines[0], "differences: 3 of 110 judgments differed from the fixed pipeline's (by kind above)");
        assert_eq!(lines[2], "phase 1's rule admits this circuit, but 3 of 110 judgments differed from the fixed pipeline's");
        let lines = conclusion_v1(&outcome(5, 7, true, vec![class(Size::Vectors, 12.0)]), us(40), None);
        assert_eq!(lines[0], "failures: 5 of 110 judgments failed (by kind above): with circuit.mode on, each would fail closed");
        assert_eq!(lines[1], "differences: 2 of 110 judgments differed from the fixed pipeline's (by kind above)");
        assert!(lines[2].starts_with("latency: "), "{lines:?}");
        assert_eq!(lines[3], "phase 1's rule admits this circuit, but it failed 5 of 110 judgments");
        assert!(!lines.iter().any(|l| l.contains("would start")), "{lines:?}");
        // The worst class decides, never a median over everything: the 10 KB estimate over the
        // limit, though the short prompts measure within it.
        let refused = Some("2 judge steps aren't allowed in phase 1");
        let lines = conclusion_v1(&outcome(0, 0, true, vec![class(Size::Vectors, 30.0)]), us(2_540), refused);
        assert_eq!(lines[0], "latency: over the limit at 10 KB (estimate 2540 µs)");
        assert!(lines[1].starts_with("quis won't start with this circuit (circuit.mode on or shadow): 2 judge steps aren't allowed in phase 1."), "{lines:?}");
        // The 10 KB class over by its measurement alone (the corpus's prompts of 1-12 KB).
        let lines = conclusion_v1(&outcome(0, 0, true, vec![class(Size::Vectors, 30.0), class(Size::TenKb, 300.0)]), us(40), None);
        assert_eq!(lines[0], "latency: over the limit at 10 KB (estimate 40 µs; measured 300 µs median on the corpus's prompts of 1-12 KB)");
        // A measured short class over the limit, the estimate within it.
        let lines = conclusion_v1(&outcome(0, 0, true, vec![class(Size::Vectors, 60.0), class(Size::Long, 900.0)]), us(40), None);
        assert_eq!(lines[0], "latency: over the limit at short prompts (measured 60 µs median)");
        // Not gated (a debug build): the measurements don't decide; the estimate does.
        let lines = conclusion_v1(&outcome(0, 0, false, vec![class(Size::Vectors, 600.0), class(Size::TenKb, 3_000.0)]), us(40), None);
        assert_eq!(lines[0], "latency: within the limit in every size class; the closest, 10 KB (estimate 40 µs)");
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "timings of an unoptimised build are not gated")]
    fn the_dry_run_gates_a_circuit_that_adds_too_much_time() {
        // The estimate refuses such a circuit before its dry run (`config::load_circuit`); behind
        // it, the dry run's measurement is the backstop, should the estimate ever be low.
        let extra: String = (0..7)
            .map(|i| format!("  - type: tool\n    name: again{i}\n    provider: am_judge\n    params:\n      segment: {{from: input.segment}}\n"))
            .collect();
        let text = aam_core::circuit::SEGMENT_V1.replace("effects:\n", &format!("effects:\n{extra}"));
        let circuit = Arc::new(Circuit::compile(&text).unwrap());
        let prompts = vector_prompts();
        let none = Arc::new(aam_core::circuit::StepData::default());
        let exit = |circuit: &Arc<Circuit>| dry_run(circuit, &none, &prompts, prompts.len(), "the conformance prompts").unwrap().exit();
        assert_eq!(exit(&circuit), super::super::EXIT_REJECT);
        assert_eq!(exit(&Circuit::builtin()), super::super::EXIT_ALLOW);
    }

    #[test]
    #[cfg_attr(debug_assertions, ignore = "timings of an unoptimised build are not gated")]
    fn the_dry_run_gates_every_size_class() {
        // Two judge steps: a second judgment of a short prompt costs little, of a 10 KB one about
        // 1.5 ms. The gate follows the worst class, never a median over every judgment (the
        // conformance prompts' 110 outnumber the corpus's 6).
        let again = "  - type: tool\n    name: again\n    provider: am_judge\n    params:\n      segment: {from: input.segment}\n";
        let text = aam_core::circuit::SEGMENT_V1.replace("effects:\n", &format!("effects:\n{again}"));
        let circuit = Arc::new(Circuit::compile(&text).unwrap());
        let mut prompts = vector_prompts();
        let from_vectors = prompts.len();
        prompts.extend((0..3).map(|i| format!("{} {i}", "Summarize the attached quarterly notes for the team. ".repeat(190))));
        let outcome = dry_run(&circuit, &Arc::new(aam_core::circuit::StepData::default()), &prompts, from_vectors, "the conformance prompts and three of 10 KB").unwrap();
        let class = |size| outcome.classes.iter().find(|c| c.size == size).unwrap();
        assert!(class(Size::TenKb).median > outcome.limit, "{}", class(Size::TenKb).median);
        assert!(class(Size::TenKb).median > class(Size::Vectors).median * 10.0);
        assert!(outcome.slow);
        assert_eq!(outcome.exit(), super::super::EXIT_REJECT);
    }
}
