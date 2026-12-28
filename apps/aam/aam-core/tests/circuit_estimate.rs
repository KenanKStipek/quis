//! The latency estimate against what it estimates (`aam_core::circuit::estimate`,
//! docs/aam-plugin.md §7): what a circuit adds to one segment's judgment at p50 over the fixed
//! pipeline, measured as `quis circuit check`'s dry run measures it (the conformance prompts, as
//! user text and as a document, the fixed pipeline and the circuit timed in alternating order) and
//! on a 10 KB prompt (the latency job gates every size up to 10 KB), the larger of the two, in
//! thread CPU time, each class scaled to the reference machine by the fixed pipeline's own p50 on
//! it: on the conformance prompts against [`REFERENCE_VECTORS_P50`], on the 10 KB class against
//! [`REFERENCE_TEN_KB_P50`] (a busy machine slows the 10 KB class more than the short prompts, the
//! circuit's work on it as much as the fixed pipeline's).
//!
//! - **The calibration:** circuits that differ from the built-in one in one unit of their shape (a
//!   judge step, conditions, nodes, bytes, reads, comprehensions, dynamics); each unit's measured
//!   cost is printed beside its constant (`--nocapture`), the figures to recalibrate from.
//! - **The agreement:** no circuit the estimate admits measures clearly over the limit (the larger
//!   of the two classes, above one and a half times it), and the estimate is never far below the
//!   measurement. A circuit it refuses may measure within the limit on a calm machine: that is the
//!   margin the 10 KB class needs under load, printed, not failed. A circuit that disagrees is
//!   measured twice more and judged on the median of the three.
//! - **The tripwire:** every circuit the estimate admits measures under 0.8 of the limit, judged
//!   only when the fixed pipeline's own time on the 10 KB class says the machine is no busier than
//!   the calibration ([`BUSY_SCALE`]): on a busier one, the 10 KB class's figures say nothing about
//!   the reference. Never a circuit's time: a slowdown of the circuit path would stand it down.
//!   `the_tripwire_catches_a_slowdown_of_the_circuit_path` slows the circuit path into the band
//!   between 0.8 of the limit and the limit (which the latency job's limit still passes) and by
//!   30 µs, and the tripwire must catch both.
//!
//! Optimised builds only (`circuit-checks.sh cost`); each circuit is measured under a watchdog.

#![cfg(feature = "circuit")]

use std::collections::BTreeSet;
use std::sync::{mpsc, Arc};
use std::time::Duration;

use aam_core::circuit::{estimate, Circuit, CircuitStage, ADDED_P50_LIMIT, REFERENCE_VECTORS_P50, SEGMENT_V1};
use aam_core::engine::{GateCore, Stage};
use aam_core::Role;

// The latency job's corpus (`examples/circuit_latency.rs`): its 10 KB class.
#[allow(dead_code)]
#[path = "../../../gate/gate-core/benches/corpus.rs"]
mod corpus;

/// Passes over the conformance prompts per circuit (the first one only warms up).
const PASSES: usize = 7;
/// Passes over the 10 KB class (the first one only warms up): a sample there is two judgments of a
/// few ms each and the class holds a few prompts, so it takes more of them for a median of tens of
/// µs to settle.
const LONG_PASSES: usize = 25;
/// The fixed pipeline's CPU p50 on the latency job's 10 KB class (as user text) on the reference
/// machine, quiet: 1,509 µs at a load of 14 (the latency job, quiet-measurements, 2026-10-19).
const REFERENCE_TEN_KB_P50: f64 = 1_500.0;
/// Over this scale on the 10 KB class (the fixed pipeline's p50 there against
/// [`REFERENCE_TEN_KB_P50`]), the machine is busier than the calibration, and the tripwire isn't
/// judged. The fixed pipeline's own time, never a circuit's: no change to the circuit path can
/// move it. Measured 2026-10-19 on the reference machine: 1.00-1.28 at a 1-minute load of 19 to
/// 70, 1.00-1.16 in a whole calibration run at about 45.
const BUSY_SCALE: f64 = 1.3;
// The threshold itself: under a calibration run's 1.16 it would stand the tripwire down on the
// calibration's own machine (and the band test with it).
const _: () = assert!(BUSY_SCALE >= 1.2);

/// Busier than the calibration, by the fixed pipeline's time on 10 KB during `m`.
fn busy(m: &Measured) -> bool {
    m.long_scale > BUSY_SCALE
}
/// The watchdog's budget for one circuit's measurement, wall clock.
const BUDGET: Duration = Duration::from_secs(60);

const VECTORS: [&str; 3] = [
    include_str!("../../../../conformance/aam/requests.json"),
    include_str!("../../../../conformance/aam/names.json"),
    include_str!("../../../../conformance/aam/hybrid.json"),
];

/// Every `raw` and `prompt` string in the vectors, once each: `quis circuit check`'s prompts.
fn prompts() -> Vec<String> {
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
        walk(&serde_json::from_str(text).unwrap(), &mut out);
    }
    out.into_iter().collect()
}

/// This thread's CPU time.
fn cpu() -> Duration {
    let mut ts = libc::timespec { tv_sec: 0, tv_nsec: 0 };
    // SAFETY: clock_gettime writes one timespec through a valid pointer.
    unsafe { libc::clock_gettime(libc::CLOCK_THREAD_CPUTIME_ID, &mut ts) };
    Duration::new(ts.tv_sec as u64, ts.tv_nsec as u32)
}

fn median(mut v: Vec<f64>) -> f64 {
    v.sort_by(f64::total_cmp);
    v[v.len() / 2]
}

/// One circuit's measurement: what it adds per segment at p50, in µs at the reference machine's
/// speed, on the conformance prompts (`short`) and on the 10 KB class (`long`), and the fixed
/// pipeline's own scale on the 10 KB class (its p50 there against [`REFERENCE_TEN_KB_P50`], never
/// below 1): how busy the machine was, read from code no circuit runs.
#[derive(Clone, Copy, Debug)]
struct Measured {
    short: f64,
    long: f64,
    long_scale: f64,
}

impl Measured {
    /// The larger of the two classes: what the estimate is held to.
    fn added(&self) -> f64 {
        self.short.max(self.long)
    }
}

/// Burn `us` µs of this thread's CPU time: a slowdown of the circuit path, as a change to the
/// circuit stage would add it (the fixed pipeline untouched).
fn spin(us: f64) {
    let until = cpu() + Duration::from_secs_f64(us.max(0.0) / 1e6);
    while cpu() < until {
        std::hint::spin_loop();
    }
}

/// What `text`'s circuit adds per segment at p50, in µs at the reference machine's speed: on the
/// conformance prompts as user text and as a document (`quis circuit check`'s), and on the latency
/// job's 10 KB class as user text (its largest gated class, where another judgment costs the most).
/// Each of the circuit's judgments is followed by `slowdown` µs of CPU (0: the circuit as built).
/// Measured on a thread of its own under the watchdog.
fn measured(what: &str, text: &str, slowdown: f64) -> Measured {
    let (text, name) = (text.to_string(), what.to_string());
    let (tx, rx) = mpsc::channel();
    std::thread::Builder::new()
        .stack_size(8 << 20)
        .spawn(move || {
            let circuit = Arc::new(Circuit::compile(&text).unwrap_or_else(|e| panic!("{:?}", e.problems())));
            let stage = CircuitStage::new(circuit, Arc::new(GateCore));
            let policies = [(Role::User, gate_core::builtin_policy("aam.user").unwrap()), (Role::Document, gate_core::builtin_policy("aam.document").unwrap())];
            let short = prompts();
            let long = ten_kb();
            let time = |judge: &dyn Fn()| {
                let start = cpu();
                judge();
                (cpu() - start).as_secs_f64() * 1e6
            };
            let class = |prompts: &[String], roles: usize, passes: usize| {
                let (mut added, mut fixed_times) = (Vec::new(), Vec::new());
                for pass in 0..passes {
                    for (i, prompt) in prompts.iter().enumerate() {
                        for (r, (role, policy)) in policies.iter().take(roles).enumerate() {
                            let fixed_once = || drop(GateCore.judge(prompt, *role, policy));
                            let circuit_once = || {
                                drop(stage.judge(prompt, *role, policy));
                                if slowdown > 0.0 {
                                    spin(slowdown);
                                }
                            };
                            let (fixed, with) = if (i + r + pass) % 2 == 0 {
                                let fixed = time(&fixed_once);
                                (fixed, time(&circuit_once))
                            } else {
                                let with = time(&circuit_once);
                                (time(&fixed_once), with)
                            };
                            if pass > 0 {
                                added.push(with - fixed);
                                fixed_times.push(fixed);
                            }
                        }
                    }
                }
                (median(added), median(fixed_times))
            };
            let (short_added, short_fixed) = class(&short, 2, PASSES);
            let (long_added, long_fixed) = class(&long, 1, LONG_PASSES);
            // A scale for each class: the machine's time on it against the reference's (never below
            // 1). Load slows the 10 KB class more than the short prompts (its working set competes
            // for the caches), the circuit's work on it with the fixed pipeline's.
            let scale = (short_fixed / (REFERENCE_VECTORS_P50.as_secs_f64() * 1e6)).max(1.0);
            let long_scale = (long_fixed / REFERENCE_TEN_KB_P50).max(1.0);
            println!("  ({name}: scaled by {scale:.2} on the conformance prompts, {long_scale:.2} on 10 KB)");
            let _ = tx.send(Measured { short: short_added / scale, long: long_added / long_scale, long_scale });
        })
        .unwrap();
    match rx.recv_timeout(BUDGET) {
        Ok(m) => m,
        Err(mpsc::RecvTimeoutError::Timeout) => panic!("{what}: still measuring at the watchdog's {BUDGET:?}"),
        Err(mpsc::RecvTimeoutError::Disconnected) => panic!("{what}: failed (its own panic is above)"),
    }
}

/// The latency job's 10 KB class: its corpus's prompts of 1 to 12 KB.
fn ten_kb() -> Vec<String> {
    corpus::corpus().into_iter().map(|c| c.prompt).filter(|p| (1_001..=12_000).contains(&p.len())).collect()
}

/// `judges` judge steps (`j0`, …), then `dynamics` dynamics of one condition `true` each, then one
/// `if` per condition (no branch).
fn circuit(judges: usize, dynamics: usize, conditions: &[String]) -> String {
    let mut effects: String = (0..judges)
        .map(|i| format!("  - type: tool\n    name: j{i}\n    provider: am_judge\n    params:\n      segment: {{from: input.segment}}\n"))
        .collect();
    for i in 0..dynamics {
        effects += &format!("  - type: dynamic\n    name: d{i}\n    effects:\n      - type: if\n        name: g{i}\n        if: {{mode: cel, strict: true, expr: \"true\"}}\n        then: []\n");
    }
    for (i, expr) in conditions.iter().enumerate() {
        effects += &format!("  - type: if\n    name: c{i}\n    if: {{mode: cel, strict: true, expr: '{expr}'}}\n    then: []\n");
    }
    format!(
        "version: \"t/1\"\ninterface:\n  inputs:\n    segment: {{type: string, required: true}}\n  outputs:\n    verdict: {{path: prime.j0.value.verdict, type: string}}\neffects:\n{effects}"
    )
}

/// The built-in circuit's judge step inside `levels` dynamics (`d0`, `d1`, …): what quis admits
/// besides the built-in shape.
fn wrapped(levels: usize) -> String {
    let mut body = "  - type: tool\n    name: judge\n    provider: am_judge\n    params:\n      segment: {from: input.segment}\n".to_string();
    for level in (0..levels).rev() {
        let indented: String = body.lines().map(|l| format!("    {l}\n")).collect();
        body = format!("  - type: dynamic\n    name: d{level}\n    effects:\n{indented}");
    }
    let path: String = (0..levels).map(|l| format!("d{l}.")).collect();
    format!(
        "version: \"t/1\"\ninterface:\n  inputs:\n    segment: {{type: string, required: true}}\n  outputs:\n    verdict: {{path: prime.{path}judge.value.verdict, type: string}}\neffects:\n{body}"
    )
}

fn shape(text: &str) -> aam_core::circuit::Shape {
    *Circuit::compile(text).unwrap_or_else(|e| panic!("{:?}", e.problems())).shape()
}

fn n(k: usize, expr: &str) -> Vec<String> {
    vec![expr.to_string(); k]
}

#[test]
#[cfg_attr(debug_assertions, ignore = "a cost test: optimised builds only (circuit-checks.sh cost)")]
fn the_estimate_is_calibrated_and_agrees_with_the_measurement() {
    let signals = "state.prime.j0.value.signals";
    let and8 = ["1<2"; 8].join("&&");
    let spaced = format!("true{}&& true", " ".repeat(240));
    let read = r#"state.prime.j0.value.action == "x""#;
    let small_loop = format!(r#"{signals}.exists(s, s == "x")"#);
    let big_loop = format!(r#"{signals}.exists(s, s == "x" || s == "y" || s == "z")"#);
    // 8 and 16 nodes per element: the budget holds one of the longer.
    // The calibration: each circuit differs from the one before it (`base`) in one unit.
    let rows: Vec<(&str, String)> = vec![
        ("the built-in circuit", SEGMENT_V1.to_string()),
        ("2 judge steps", circuit(2, 0, &[])),
        ("8 conditions of true", circuit(1, 0, &n(8, "true"))),
        ("8 conditions of 8 comparisons", circuit(1, 0, &n(8, &and8))),
        ("8 conditions of true && true", circuit(1, 0, &n(8, "true && true"))),
        ("8 conditions of true && true, 240 spaces", circuit(1, 0, &n(8, &spaced))),
        ("8 conditions reading the state", circuit(1, 0, &n(8, read))),
        ("a comprehension", circuit(1, 0, &n(1, &small_loop))),
        ("a comprehension of a longer body", circuit(1, 0, &n(1, &big_loop))),
        ("4 dynamics of a condition", circuit(1, 4, &[])),
        ("8 conditions of parentheses 8 deep", circuit(1, 0, &n(8, "((((((((true))))))))"))),
        ("8 conditions of 8-item lists", circuit(1, 0, &n(8, "[1, 1, 1, 1, 1, 1, 1, 1] == []"))),
        ("the judge step in a dynamic", wrapped(1)),
    ];
    let mut figures = Vec::new();
    for (what, text) in &rows {
        figures.push((measured(what, text, 0.0), shape(text)));
    }
    // Per unit, on each class: the conformance prompts (0) and the 10 KB class (1). Each constant
    // is the larger of the two, rounded up by about a tenth: on 10 KB, where the judgment leaves
    // the caches cold and the state holds more signals, the circuit's own work costs up to half as
    // much again.
    let per_unit = |class: usize| {
        let at = |i: usize| if class == 0 { figures[i].0.short } else { figures[i].0.long };
        let delta = |i: usize, base: usize| at(i) - at(base);
        let units = |i: usize, base: usize, f: fn(&aam_core::circuit::Shape) -> usize| (f(&figures[i].1) - f(&figures[base].1)) as f64;
        let run = at(0);
        let judge = delta(1, 0);
        let condition = delta(2, 0) / 8.0;
        let node = delta(3, 2) / units(3, 2, |s| s.cost.nodes);
        let paren = delta(10, 2) / units(10, 2, |s| s.cost.parse_only);
        let descent = (delta(11, 2) - units(11, 2, |s| s.cost.nodes) * node) / units(11, 2, |s| s.cost.descents);
        let byte = delta(5, 4) / units(5, 4, |s| s.cost.bytes);
        let read_cost = (delta(6, 2) - units(6, 2, |s| s.cost.nodes) * node - units(6, 2, |s| s.cost.bytes) * byte) / 8.0;
        // A longer body is more nodes to parse as well as more to evaluate per element.
        let loop_node = (delta(8, 7) - units(8, 7, |s| s.cost.nodes) * node - units(8, 7, |s| s.cost.bytes) * byte) / units(8, 7, |s| s.cost.loop_nodes);
        let s7 = figures[7].1;
        let comprehension = delta(7, 0)
            - condition
            - (s7.cost.nodes - 1) as f64 * node
            - s7.cost.bytes as f64 * byte
            - s7.cost.reads as f64 * read_cost
            - s7.cost.loop_nodes as f64 * loop_node;
        // A dynamic, directly: the judge step in one against the built-in circuit (four dynamics of
        // a condition, less four conditions, is the difference of two noisy figures on 10 KB).
        let dynamic = delta(12, 0);
        [run, judge, condition, dynamic, node, descent, paren, read_cost, comprehension, loop_node, byte]
    };
    let (short, long) = (per_unit(0), per_unit(1));
    println!("measured per unit (µs at the reference machine's speed), on the conformance prompts and on 10 KB, beside the constant:");
    let constants = [
        ("run", estimate::RUN_US),
        ("judge step after the first", estimate::JUDGE_US),
        ("condition", estimate::CONDITION_US),
        ("dynamic", estimate::DYNAMIC_US),
        ("node (comparisons)", estimate::NODE_US),
        ("descent (a list item's, beyond its node)", estimate::DESCENT_US),
        ("parenthesis", estimate::PAREN_US),
        ("read", estimate::READ_US),
        ("comprehension", estimate::COMPREHENSION_US),
        ("loop node", estimate::LOOP_NODE_US),
        ("byte", estimate::BYTE_US),
    ];
    for (i, (unit, constant)) in constants.into_iter().enumerate() {
        println!("  {unit}: {:.3} / {:.3} µs measured, {constant:.3} µs estimated", short[i], long[i]);
    }
    // The agreement, on the calibration circuits and more.
    let paren = format!("{}true{}", "(".repeat(53), ")".repeat(53));
    let mut more: Vec<(&str, String)> = vec![
        ("the judge step 3 dynamics deep", wrapped(3)),
        ("1 judge step and 1 condition", circuit(1, 0, &n(1, "true"))),
        ("1 judge step and 2 conditions", circuit(1, 0, &n(2, "true"))),
        ("1 judge step, a condition reading the signals", circuit(1, 0, &n(1, &format!(r#""sensitive.email" in {signals}"#)))),
        ("4 judge steps", circuit(4, 0, &[])),
        ("8 judge steps", circuit(8, 0, &[])),
        ("1 judge step, 4 conditions of parentheses 53 deep", circuit(1, 0, &n(4, &paren))),
        ("31 judge steps", circuit(31, 0, &[])),
        ("1 judge step, 31 conditions of true", circuit(1, 0, &n(31, "true"))),
        // The same bytes in ASCII as the comment below, which the lint refuses.
        ("1 judge step, a comment of 80 x", circuit(1, 0, &[format!("true //{}", "x".repeat(80))])),
    ];
    // A non-ASCII character costs electricity's lexer several µs on each parse, which the estimate
    // doesn't charge: the lint refuses it, so no estimate is ever made of it (measured 123.5 µs,
    // estimated 49.6, before the lint refused it).
    for text in [circuit(1, 0, &[format!("true //{}", "é".repeat(40))]), circuit(1, 0, &[format!(r#""{}" == """#, "é".repeat(20))])] {
        let problems = Circuit::compile(&text).err().map(|e| e.problems().to_vec()).unwrap_or_default();
        assert!(problems.iter().any(|p| p.contains("a condition is ASCII only")), "{problems:?}");
    }
    more.extend(rows.iter().map(|(what, text)| (*what, text.clone())));
    let disagree: Vec<String> = agreement(&more, 0.0).into_iter().flat_map(|a| a.why).collect();
    assert!(disagree.is_empty(), "{disagree:#?}");
}

/// What the agreement found for one circuit.
struct Agreement {
    measured: Measured,
    /// The machine was busier than the calibration: the tripwire was not judged.
    busy: bool,
    /// Why the estimate and the measurement disagree (nothing: they agree).
    why: Vec<String>,
}

/// The agreement and the tripwire on each of `circuits`, every judgment of every circuit followed
/// by `slowdown` µs of CPU: a slowdown of the circuit path (0: as built).
fn agreement(circuits: &[(&str, String)], slowdown: f64) -> Vec<Agreement> {
    let limit = ADDED_P50_LIMIT.as_secs_f64() * 1e6;
    let verdict = |us: f64| if us > limit { "over" } else { "within" };
    // Why the estimate and the measurement disagree, if they do.
    let check = |what: &str, estimated: f64, m: Measured| {
        let (short, long, measured) = (m.short, m.long, m.added());
        let busy = busy(&m);
        let mut why = Vec::new();
        // The unsafe direction only: a circuit the estimate admits is never clearly over. The
        // other is the margin the 10 KB class needs under load (the judge step in a dynamic
        // measures 25-29 µs on a calm machine and 44 on a busy one), printed, not failed.
        if measured > limit * 1.5 && estimated <= limit {
            why.push(format!("{what}: measured {measured:.1} µs (over), estimated {estimated:.1} µs (within)"));
        }
        // The 10 KB class is two judgments of a few ms each per sample, noisy under load: the
        // estimate is held to the conformance prompts' figure, and to the 10 KB one where it is
        // clearly over.
        if estimated < short * 0.8 - 2.0 || long > limit * 1.5 && estimated < long * 0.5 {
            why.push(format!("{what}: estimated {estimated:.1} µs, well under the {short:.1} / {long:.1} µs measured"));
        }
        // A circuit the estimate admits is clearly within the limit, not borderline: it measures
        // under 0.8 of it. (A tripwire, judged on the median of three, and only when the fixed
        // pipeline's own time on 10 KB says the machine isn't busier than the calibration: what
        // quis admits costs little.)
        if !busy && estimated <= limit && measured > limit * 0.8 {
            why.push(format!("{what}: admitted (estimated {estimated:.1} µs), but measured {measured:.1} µs, over 0.8 of the limit"));
        }
        why
    };
    let mut found = Vec::new();
    for (what, text) in circuits {
        let estimated = Circuit::compile(text).unwrap().added_estimate().as_secs_f64() * 1e6;
        let mut m = measured(what, text, slowdown);
        // A disagreement is measured twice more, and judged on the median of the three (as the
        // latency job does): one preempted run is not the circuit's cost.
        if !check(what, estimated, m).is_empty() {
            let runs = [m, measured(what, text, slowdown), measured(what, text, slowdown)];
            let of = |f: fn(&Measured) -> f64| median(runs.iter().map(f).collect());
            m = Measured { short: of(|r| r.short), long: of(|r| r.long), long_scale: of(|r| r.long_scale) };
        }
        let (short, long) = (m.short, m.long);
        let margin = if estimated > limit && m.added() < limit * 2.0 / 3.0 { " (refused, though it measures clearly within: the margin)" } else { "" };
        println!(
            "{what}: {:.1} µs measured ({short:.1} on the conformance prompts, {long:.1} on 10 KB), {estimated:.1} µs estimated: {} the limit of {limit:.0} µs{margin}",
            m.added(),
            verdict(estimated)
        );
        let busy = busy(&m);
        if busy {
            println!("  (the tripwire not judged: the fixed pipeline's 10 KB scale is {:.2}, over {BUSY_SCALE})", m.long_scale);
        }
        found.push(Agreement { measured: m, busy, why: check(what, estimated, m) });
    }
    found
}


#[test]
#[cfg_attr(debug_assertions, ignore = "a cost test: optimised builds only (circuit-checks.sh cost)")]
fn the_tripwire_catches_a_slowdown_of_the_circuit_path() {
    // The circuit path slowed and the fixed pipeline not, as a change to the circuit stage would
    // slow it: the built-in circuit, the one circuit phase 1 starts, measured over 0.8 of the
    // limit is the tripwire's to catch. Into the band between 0.8 of the limit and the limit (where
    // the latency job's limit still passes it), and 30 µs over the circuit as built.
    let limit = ADDED_P50_LIMIT.as_secs_f64() * 1e6;
    let base = {
        let runs = [measured("the built-in circuit", SEGMENT_V1, 0.0), measured("the built-in circuit", SEGMENT_V1, 0.0), measured("the built-in circuit", SEGMENT_V1, 0.0)];
        Measured { short: median(runs.iter().map(|r| r.short).collect()), long: median(runs.iter().map(|r| r.long).collect()), long_scale: median(runs.iter().map(|r| r.long_scale).collect()) }
    };
    // Into the band: to 0.92 of the limit (46 µs), and on from where it landed if the noise left it
    // short (three tries at most).
    let target = limit * 0.92;
    let mut into_band = (target - base.added()).max(0.0) * base.long_scale;
    let (mut judged, mut stood_down) = (0, 0);
    for (how, tries) in [("into the band", 3), ("by 30 µs", 1)] {
        for _ in 0..tries {
            let slowdown = if how == "by 30 µs" { 30.0 } else { into_band };
            let what = format!("the built-in circuit, slowed {how} ({slowdown:.1} µs a judgment)");
            let a = agreement(&[(&what, SEGMENT_V1.to_string())], slowdown).remove(0);
            // Calm or busy by the fixed pipeline's time, read here as the agreement must read it.
            if a.measured.long_scale > BUSY_SCALE {
                println!("{what}: not judged, the fixed pipeline's 10 KB scale is {:.2} (over {BUSY_SCALE})", a.measured.long_scale);
                stood_down += 1;
                break;
            }
            if a.measured.added() <= limit * 0.8 {
                println!("{what}: measured {:.1} µs, under 0.8 of the limit: short of the band", a.measured.added());
                into_band += (target - a.measured.added()) * a.measured.long_scale;
                continue;
            }
            assert!(
                !a.why.is_empty(),
                "{what}: measured {:.1} µs on a machine the fixed pipeline calls calm ({:.2} on 10 KB), and nothing caught it (busy: {})",
                a.measured.added(),
                a.measured.long_scale,
                a.busy
            );
            println!("  caught: {:?}", a.why);
            judged += 1;
            break;
        }
    }
    println!("judged {judged} of 2 slowdowns ({stood_down} not judged: a busy machine)");
    // On a calm machine, a slowdown lands over 0.8 of the limit at least once: the test judged
    // something.
    assert!(judged > 0 || stood_down > 0, "neither slowdown landed over 0.8 of the limit");
}
