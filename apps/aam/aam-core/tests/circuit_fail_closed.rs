//! `fail_mode: open` never covers a circuit's own failure (docs/aam-plugin.md §7).
//!
//! A circuit that never judges, passes its deadline or hands back a handle that isn't a judgment
//! fails closed whatever `fail_mode` says: a circuit file must not be able to switch cleaning off.
//! So does the wrapped engine's own error (what `am_judge` got from the stage), exactly as it does
//! without a circuit.

#![cfg(feature = "circuit")]

use std::sync::Arc;
use std::time::Duration;

use aam_core::circuit::{Circuit, CircuitStage};
use aam_core::engine::{EngineError, GateCore, Judgment, Policy, Stage};
use aam_core::pipeline::{FailMode, Standalone};
use aam_core::{Engine, EngineConfig, Pipeline, PipelineConfig, Role};

const PROMPT: &str = "mail jane@example.com, key sk-test-CANARY-0123456789abcdef0123456789abcdef";

/// A circuit with `effects` (YAML list items, indented two spaces) and its output at
/// `prime.judge.value.verdict`.
fn doc(effects: &str) -> String {
    format!(
        "version: \"t/1\"\ninterface:\n  inputs:\n    segment: {{type: string, required: true}}\n  outputs:\n    verdict: {{path: prime.judge.value.verdict, type: string}}\neffects:\n{effects}"
    )
}

fn step(name: &str) -> String {
    format!("  - type: tool\n    name: {name}\n    provider: am_judge\n    params:\n      segment: {{from: input.segment}}\n")
}

fn pipeline(stage: impl Stage + 'static, fail_mode: FailMode) -> Pipeline {
    let engine = Engine::with_stages(&EngineConfig::default(), Box::new(stage)).unwrap();
    Pipeline::new(engine, PipelineConfig { fail_mode, ..PipelineConfig::default() })
}

fn circuit(text: &str, engine: impl Stage + 'static) -> CircuitStage {
    CircuitStage::new(Arc::new(Circuit::compile(text).unwrap()), Arc::new(engine))
}

#[track_caller]
fn assert_rejected(p: &Pipeline, what: &str) {
    match p.judge_text(PROMPT, Role::User) {
        Standalone::Rejected { signals } => assert_eq!(signals, ["engine.error"], "{what}"),
        Standalone::Passed { text, .. } => {
            assert!(!text.contains("jane@example.com"), "{what}: the raw segment was sent");
            panic!("{what}: passed under fail_mode: open");
        }
    }
}

/// A circuit that never judges: the only judge step sits under a condition that is always false, so the
/// run ends with no judgment (`CircuitError::Output`) on every segment.
fn never_judges() -> String {
    let judge = step("judge").replace("  - ", "      - ").replace("\n    ", "\n        ");
    doc(&format!("  - type: if\n    name: gate\n    if: {{mode: cel, strict: true, expr: \"false\"}}\n    then:\n{judge}"))
        .replace("prime.judge.value.verdict", "prime.gate.judge.value.verdict")
}

#[test]
fn a_circuit_that_never_judges_fails_closed_under_open() {
    for fail_mode in [FailMode::Closed, FailMode::Open] {
        assert_rejected(&pipeline(circuit(&never_judges(), GateCore), fail_mode), &format!("{fail_mode:?}"));
    }
}

/// Judges like [`GateCore`], slowly.
struct Slow(Duration);

impl Stage for Slow {
    fn judge(&self, text: &str, role: Role, policy: &Policy) -> Result<Judgment, EngineError> {
        std::thread::sleep(self.0);
        GateCore.judge(text, role, policy)
    }
}

#[test]
fn a_circuit_past_its_deadline_fails_closed_under_open() {
    let three = doc(&format!("{}{}{}", step("one"), step("two"), step("judge")));
    let stage = circuit(&three, Slow(Duration::from_millis(30))).with_timeout(Duration::from_millis(5));
    assert_rejected(&pipeline(stage, FailMode::Open), "cancelled");
}

#[test]
fn a_circuit_run_that_fails_without_an_engine_error_fails_closed_under_open() {
    // A strict condition that reads a step that never ran: the run fails in the VM. (A forged or
    // wrong handle fails the same way; the lint refuses them, and `circuit::tests` runs them
    // behind it.)
    let unset = doc(&format!(
        "{}  - type: if\n    name: gate\n    if: {{mode: cel, strict: true, expr: \"state.prime.nope.value.signals == []\"}}\n    then: []\n",
        step("judge")
    ));
    assert_rejected(&pipeline(circuit(&unset, GateCore), FailMode::Open), "a condition over an unset path");
}

struct Failing;

impl Stage for Failing {
    fn judge(&self, _: &str, _: Role, _: &Policy) -> Result<Judgment, EngineError> {
        Err(EngineError::new("down"))
    }
}

struct Panics;

impl Stage for Panics {
    fn judge(&self, _: &str, _: Role, _: &Policy) -> Result<Judgment, EngineError> {
        panic!("the engine panicked");
    }
}

/// What the fixed pipeline does with `engine` under `fail_mode`, and what the built-in circuit
/// wrapping it does: the same.
fn fixed_and_circuit(engine: fn() -> Box<dyn Stage>, fail_mode: FailMode) -> (Standalone, Standalone) {
    let fixed = Pipeline::new(Engine::with_stages(&EngineConfig::default(), engine()).unwrap(), PipelineConfig {
        fail_mode,
        ..PipelineConfig::default()
    });
    let stage = CircuitStage::new(Circuit::builtin(), Arc::from(engine()));
    (fixed.judge_text(PROMPT, Role::User), pipeline(stage, fail_mode).judge_text(PROMPT, Role::User))
}

fn summary(s: &Standalone) -> String {
    match s {
        Standalone::Rejected { signals } => format!("rejected {signals:?}"),
        Standalone::Passed { text, .. } => format!("passed {text}"),
    }
}

#[test]
fn the_engines_own_error_is_refused_as_without_a_circuit() {
    let failing: fn() -> Box<dyn Stage> = || Box::new(Failing);
    let panics: fn() -> Box<dyn Stage> = || Box::new(Panics);
    for (what, engine) in [("error", failing), ("panic", panics)] {
        for fail_mode in [FailMode::Closed, FailMode::Open] {
            let (fixed, circuit) = fixed_and_circuit(engine, fail_mode);
            assert_eq!(summary(&circuit), summary(&fixed), "{what}, {fail_mode:?}");
            assert_eq!(summary(&circuit), r#"rejected ["engine.error"]"#, "{what}, {fail_mode:?}");
        }
    }
}

/// Judges like [`GateCore`], but panics where gate-core would on am-circuit's engine marker: the
/// fixed pipeline with gate-core panicking, as the step-by-step circuit's floor call does.
struct GateCoreOnMarker;

impl Stage for GateCoreOnMarker {
    fn judge(&self, text: &str, role: Role, policy: &Policy) -> Result<Judgment, EngineError> {
        if text.contains(aam_core::circuit::testing::ENGINE_PANIC) {
            panic!("gate-core panicked");
        }
        GateCore.judge(text, role, policy)
    }
}

/// v2 with the optional steps quis runs (names on, a term set, a pack, a stricter policy), and the
/// data they name.
fn v2_with_every_optional_step() -> (Arc<Circuit>, Arc<aam_core::circuit::StepData>) {
    let judgment = "      judgment: {from: prime.prepare.value.judgment}\n";
    let step = |name: &str, provider: &str, extra: &str| format!("  - type: tool\n    name: {name}\n    provider: {provider}\n    params:\n{judgment}{extra}");
    let optional = [step("names", "am_names", ""), step("codenames", "am_terms", "      set: codenames\n"), step("tools", "am_pack", "      pack: tools\n"), step("stricter", "am_tighten", "      policy: aam.user\n")].concat();
    let text = aam_core::circuit::SEGMENT_V2.replace("  - type: tool\n    name: decide\n", &format!("{optional}  - type: tool\n    name: decide\n"));
    let mut data = aam_core::circuit::StepData::default();
    let terms = [gate_core::CustomTerm { value: "Bluebird".into(), category: "CODENAME".into() }];
    data.add_set("codenames", Arc::new(gate_core::compile_terms(&terms))).unwrap();
    let mut pack = gate_core::bench_pack(1);
    pack.id = "tools".into();
    pack.rules[0].name = "pattern.ward.tools".into();
    pack.rules[0].kind = gate_core::RuleKind::Regex;
    pack.rules[0].category = gate_core::SignalCategory::Pattern;
    pack.rules[0].pattern = Some("(?i)run the tool".into());
    (pack.rules[0].values, pack.rules[0].ranges, pack.rules[0].min_count, pack.rules[0].min_ratio, pack.rules[0].case_insensitive) = (None, None, None, None, None);
    data.add_pack("tools", Arc::new(gate_core::RulePack::compile(&pack).unwrap())).unwrap();
    data.add_policy("aam.user", Arc::new(gate_core::builtin_policy("aam.user").unwrap()));
    (Arc::new(Circuit::compile(&text).unwrap()), Arc::new(data))
}

/// The step-by-step circuit (`segment.v2`, and v2 with every optional step): a panic inside the
/// gate-core call a floor step makes is refused exactly as gate-core's panic is without a circuit
/// (`circuit.mode on` against `off`), and so is a panic in the step's own code around that call,
/// whatever `fail_mode` says.
#[test]
fn a_gate_core_panic_in_a_floor_step_is_refused_as_without_a_circuit() {
    let v2 = Arc::new(Circuit::compile(aam_core::circuit::SEGMENT_V2).unwrap());
    let (optional, data) = v2_with_every_optional_step();
    type MakeStage = Box<dyn Fn() -> CircuitStage>;
    let cases: [(MakeStage, Vec<&str>); 2] = [
        (Box::new(move || CircuitStage::new(v2.clone(), Arc::new(GateCore))), vec!["am_prepare", "am_secrets", "am_injection", "am_encoded", "am_statistical", "am_decide", "am_enforce"]),
        (Box::new(move || CircuitStage::new(optional.clone(), Arc::new(GateCore)).with_data(data.clone())), vec!["am_names", "am_terms", "am_pack", "am_tighten"]),
    ];
    for (stage, steps) in cases {
        for step in steps {
            let text = format!("{PROMPT} {}{step}", aam_core::circuit::testing::ENGINE_PANIC);
            for fail_mode in [FailMode::Closed, FailMode::Open] {
                let off = pipeline(GateCoreOnMarker, fail_mode).judge_text(&text, Role::User);
                let on = pipeline(stage(), fail_mode).judge_text(&text, Role::User);
                assert_eq!(summary(&on), summary(&off), "{step}, {fail_mode:?}");
                assert_eq!(summary(&on), r#"rejected ["engine.error"]"#, "{step}, {fail_mode:?}");
            }
            let text = format!("{PROMPT} {}{step}", aam_core::circuit::testing::STEP_PANIC);
            for fail_mode in [FailMode::Closed, FailMode::Open] {
                let on = pipeline(stage(), fail_mode).judge_text(&text, Role::User);
                assert_eq!(summary(&on), r#"rejected ["engine.error"]"#, "{step}, {fail_mode:?}: the circuit's own panic");
            }
        }
    }
}
