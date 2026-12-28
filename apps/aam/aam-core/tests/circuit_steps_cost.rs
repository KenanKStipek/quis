//! What the costliest step-by-step circuits the lint accepts cost per segment: the worst shapes,
//! in an optimised build (`circuit-checks.sh cost`),
//! each run on a thread of its own under a watchdog that fails it at its budget instead of waiting
//! for it. They never start (the start-up estimate refuses them); `quis circuit check --experiment`
//! is where they can run, so this bounds what an experiment costs.
//!
//! The shapes, on the costliest texts (10 KB of the packs' calibration letter run, name-dense and
//! sensitive documents):
//! - eight packs on one path (the most a path may run), each of the loader's 1,000 rules, flooding
//!   their output caps on the letters (≤ 64 spans a rule, ≤ 1,024 signals a pack);
//! - eight term sets of 1,000 terms on one path, matching throughout (the term search's bound
//!   rejects past it);
//! - sixteen paths through eight model conditions, the run on the costliest;
//! - names, a stricter policy, and signal conditions at the conditions' whole budget, beside them.
//!
//! The bound is in units of v2's own judgment of the same text (the fixed pipeline's work as seven
//! steps), so it holds on a loaded machine; the absolute figures are printed.

#![cfg(feature = "circuit")]

use std::sync::{mpsc, Arc};
use std::time::{Duration, Instant};

use aam_core::circuit::{Circuit, CircuitStage, StepData};
use aam_core::engine::{GateCore, Policy, Stage};
use aam_core::Role;
use gate_core::{CustomTerm, RulePack};

/// The most a lint-clean step-by-step circuit may cost per segment, in units of v2's own judgment of
/// the same text. Measured 2026-10-27 (release, load 4.9-5.2): the costliest, eight packs flooding
/// their caps on a text of marks, 11.3× (18.9 ms per 10 KB segment); sets, paths and conditions at
/// most 1.7×.
const PER_SEGMENT_V2: f64 = 16.0;
/// Judgments per row: the median is the figure.
const RUNS: usize = 9;
/// The watchdog's wall-clock budget for a row.
const ROW_BUDGET: Duration = Duration::from_secs(60);

/// This thread's CPU time.
fn cpu() -> Duration {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime writes one timespec through a valid pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

fn watchdog<T: Send + 'static>(what: &str, budget: Duration, work: impl FnOnce() -> T + Send + 'static) -> T {
    let (tx, rx) = mpsc::channel();
    std::thread::spawn(move || {
        let _ = tx.send(work());
    });
    match rx.recv_timeout(budget) {
        Ok(v) => v,
        Err(_) => panic!("{what}: over its budget of {budget:?} (the watchdog stopped waiting)"),
    }
}

fn median(mut v: Vec<Duration>) -> Duration {
    v.sort();
    v[v.len() / 2]
}

/// Marks no calibration text holds, which the flooding text below is made of.
const MARKS: &[&str] = &["§", "¶", "¤", "¦", "©", "®", "°", "±", "µ", "·", "¿", "×", "÷", "¬", "¢", "£"];

/// A pack of `n` rules that the loader's calibration passes (nothing on its texts) and that flood
/// a text of [`MARKS`]: each rule's 64 spans, then the pack's 1,024 signals, on every read.
fn flooding_pack(id: &str, n: usize) -> Arc<RulePack> {
    let mut doc = gate_core::bench_pack(n);
    doc.id = id.into();
    for (i, rule) in doc.rules.iter_mut().enumerate() {
        rule.name = format!("pattern.ward.f{i}");
        rule.kind = gate_core::RuleKind::Regex;
        rule.category = gate_core::SignalCategory::Pattern;
        rule.pattern = Some(format!("{}[0-9]?|zq{i}", MARKS[i % MARKS.len()]));
        rule.values = None;
        rule.ranges = None;
        rule.min_count = None;
        rule.min_ratio = None;
        rule.case_insensitive = None;
        rule.score = 0.01;
    }
    Arc::new(RulePack::compile(&doc).unwrap_or_else(|e| panic!("{id}: {e}")))
}

/// A set of `n` terms, the first ones matching common words of the texts.
fn busy_set(n: usize) -> Arc<gate_core::CompiledTerms> {
    let common = ["Please", "the", "and", "Thomas", "review", "notes", "abcdefghij", "ABCDEFGHIJ", "0123456789", "Contact"];
    let terms: Vec<CustomTerm> = (0..n)
        .map(|i| CustomTerm { value: common.get(i).map_or_else(|| format!("Zq{i} term"), |c| c.to_string()), category: "CODENAME".into() })
        .collect();
    Arc::new(gate_core::compile_terms(&terms))
}

fn step(name: &str, provider: &str, extra: &str, indent: &str) -> String {
    format!("{indent}- type: tool\n{indent}  name: {name}\n{indent}  provider: {provider}\n{indent}  params:\n{indent}    judgment: {{from: prime.prepare.value.judgment}}\n{extra}")
}

fn v2_with(effects: &str) -> String {
    aam_core::circuit::SEGMENT_V2.replace("  - type: tool\n    name: decide\n", &format!("{effects}  - type: tool\n    name: decide\n"))
}

fn texts() -> Vec<(&'static str, String)> {
    let cal = gate_core::pack_calibration_texts();
    let mut flood = String::new();
    while flood.len() < 10_000 {
        for (i, m) in MARKS.iter().enumerate() {
            flood.push_str(m);
            flood.push(char::from(b'a' + (i % 26) as u8));
            flood.push(' ');
        }
    }
    vec![("marks (packs flood)", flood), ("letters", cal[4].clone()), ("sensitive", cal[2].clone()), ("name-dense", cal[3].clone())]
}

/// What `circuit` costs per segment on `text` against v2 on the same text: (circuit, v2, ratio).
fn per_segment(circuit: Arc<Circuit>, data: Arc<StepData>, text: String, policy: Arc<Policy>, target: (&'static str, &'static str)) -> (Duration, Duration, f64) {
    let v2 = CircuitStage::new(Arc::new(Circuit::compile(aam_core::circuit::SEGMENT_V2).unwrap()), Arc::new(GateCore));
    let stage = CircuitStage::new(circuit, Arc::new(GateCore)).with_data(data);
    let time = |f: &dyn Fn()| {
        let c = cpu();
        f();
        cpu() - c
    };
    let (mut a, mut b) = (Vec::new(), Vec::new());
    for i in 0..RUNS {
        let run = || drop(stage.judge_for(&text, Role::User, &policy, target.0, target.1));
        let base = || drop(v2.judge_for(&text, Role::User, &policy, "", ""));
        if i % 2 == 0 {
            a.push(time(&run));
            b.push(time(&base));
        } else {
            b.push(time(&base));
            a.push(time(&run));
        }
    }
    let (a, b) = (median(a), median(b));
    (a, b, a.as_secs_f64() / b.as_secs_f64())
}

struct Row {
    name: &'static str,
    circuit: String,
    data: StepData,
    target: (&'static str, &'static str),
}

fn rows() -> Vec<Row> {
    let mut out = Vec::new();
    // Eight flooding packs of 1,000 rules on one path.
    let packs: String = (0..8).map(|i| step(&format!("p{i}"), "am_pack", &format!("      pack: p{i}\n"), "  ")).collect();
    let mut data = StepData::default();
    for i in 0..8 {
        data.add_pack(&format!("p{i}"), flooding_pack(&format!("p{i}"), 1_000)).unwrap();
    }
    out.push(Row { name: "8 flooding packs of 1,000 rules", circuit: v2_with(&packs), data, target: ("", "") });
    // Eight busy sets of 1,000 terms.
    let sets: String = (0..8).map(|i| step(&format!("s{i}"), "am_terms", &format!("      set: s{i}\n"), "  ")).collect();
    let mut data = StepData::default();
    for i in 0..8 {
        data.add_set(&format!("s{i}"), busy_set(1_000)).unwrap();
    }
    out.push(Row { name: "8 busy sets of 1,000 terms", circuit: v2_with(&sets), data, target: ("", "") });
    // Sixteen paths through four model conditions in a row, a pack on each taken branch and a set
    // on each other, the run on the path of every pack; names, a stricter policy, and two signal
    // conditions with their comprehensions beside.
    let mut effects = String::new();
    for i in 0..4 {
        effects += &format!(
            "  - type: if\n    name: m{i}\n    if: {{mode: cel, strict: true, expr: 'state.input.target_endpoint != \"e{i}\"'}}\n    then:\n{}    else:\n{}",
            step(&format!("a{i}"), "am_pack", &format!("          pack: p{}\n", i % 2), "      "),
            step(&format!("b{i}"), "am_terms", &format!("          set: s{}\n", i % 2), "      ")
        );
    }
    effects += &step("names", "am_names", "", "  ");
    effects += &step("tight", "am_tighten", "      policy: aam.user\n", "  ");
    effects += "  - type: if\n    name: g0\n    if: {mode: cel, strict: true, expr: 'state.prime.secrets.value.signals.exists(s, s.startsWith(\"sensitive.\"))'}\n    then: []\n";
    effects += "  - type: if\n    name: g1\n    if: {mode: cel, strict: true, expr: 'state.prime.injection.value.signals.all(s, s != \"y\")'}\n    then: []\n";
    let mut data = StepData::default();
    for i in 0..2 {
        data.add_pack(&format!("p{i}"), flooding_pack(&format!("p{i}"), 1_000)).unwrap();
        data.add_set(&format!("s{i}"), busy_set(1_000)).unwrap();
    }
    data.add_policy("aam.user", Arc::new(gate_core::builtin_policy("aam.user").unwrap()));
    out.push(Row { name: "16 paths, names, a stricter policy, signal conditions", circuit: v2_with(&effects), data, target: ("", "") });
    out
}

#[test]
#[cfg_attr(debug_assertions, ignore = "costs are measured in an optimised build (circuit-checks.sh cost)")]
fn the_costliest_step_by_step_circuits_cost_at_most_a_bounded_multiple_of_v2() {
    let mut worst = 0.0f64;
    for row in rows() {
        let compile = Instant::now();
        let circuit = Arc::new(Circuit::compile(&row.circuit).unwrap_or_else(|e| panic!("{}: {:?}", row.name, e.problems())));
        let compiled = compile.elapsed();
        let paths = circuit.paths().len();
        let data = Arc::new(row.data);
        for (class, text) in texts() {
            for names in [false, true] {
                let mut p = gate_core::builtin_policy("aam.user").unwrap();
                p.signal_toggles.names = names;
                let (c, d, t) = (circuit.clone(), data.clone(), text.clone());
                let target = row.target;
                let what = format!("{} on {class}{}", row.name, if names { ", names on" } else { "" });
                let (cost, v2, ratio) = watchdog(&what, ROW_BUDGET, move || per_segment(c, d, t, Arc::new(p), target));
                println!("{what}: {:.2} ms per segment, v2 {:.2} ms: {ratio:.1}× ({paths} paths, compiled in {compiled:?})", cost.as_secs_f64() * 1e3, v2.as_secs_f64() * 1e3);
                assert!(ratio <= PER_SEGMENT_V2, "{what}: {ratio:.1}× v2, over {PER_SEGMENT_V2}");
                worst = worst.max(ratio);
            }
        }
    }
    println!("the costliest: {worst:.1}× v2's own judgment");
}

/// Counting a pack's charge (the start-up estimate's replay, `am_circuit::packcost`) is
/// bounded by its caps: a 1,000-rule pathological pack within the loader's caps (an exponential DFA
/// that never matches: each common letter starts a 16-character window) took 3.9 s to count when
/// the cap was checked only after a whole text. Its count stops within a window of its cap, every
/// kind from the first capped one is charged as refused, and it counts in under 300 ms.
#[test]
#[cfg_attr(debug_assertions, ignore = "costs are measured in an optimised build (circuit-checks.sh cost)")]
fn counting_a_pathological_pack_stops_at_its_cap() {
    use aam_core::circuit::{estimate, packcost};
    let mut doc = gate_core::bench_pack(1000);
    doc.id = "pathological".into();
    for (i, rule) in doc.rules.iter_mut().enumerate() {
        let letter = "etaoinshrl".as_bytes()[i % 10] as char;
        (rule.name, rule.kind, rule.category, rule.pattern) = (format!("pattern.ward.x{i}"), gate_core::RuleKind::Regex, gate_core::SignalCategory::Pattern, Some(format!("[a-z ]*{letter}[a-z ]{{15}}zq{i}")));
        (rule.values, rule.case_insensitive, rule.ranges, rule.min_count, rule.min_ratio, rule.score) = (None, None, None, None, None, 0.05);
    }
    let pack = Arc::new(RulePack::compile(&doc).unwrap());
    let counted = Instant::now();
    let p = pack.clone();
    let work = watchdog("counting the 1,000-rule pathological pack", Duration::from_millis(300), move || packcost::pack_work(&p, estimate::CLASSES.len(), estimate::PIKE_CAP, estimate::BUILT_CAP));
    let took = counted.elapsed();
    let first = work.regex.iter().position(|w| w.capped).expect("counted past its cap");
    assert!(work.regex[first..].iter().all(|w| w.capped), "{work:?}");
    // What its lazy DFA read on the kind it was capped on: about its cap's worth of fresh text,
    // within a window (each state it builds here holds thousands of NFA states).
    let read = work.regex[first].dfa_read;
    println!("counted in {took:?}, capped on {} after {read} bytes", estimate::CLASSES[first]);
    assert!(read <= 4 * packcost::WINDOW as u64, "{read} bytes read on {}", estimate::CLASSES[first]);
}
