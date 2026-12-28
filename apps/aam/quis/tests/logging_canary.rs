//! The production log setup drops electricity's records: its CEL errors print the
//! operands, so a run's state values would reach the log. One test per process: the subscriber
//! is global.

use std::io::Write;
use std::sync::{Arc, Mutex};

use aam_core::circuit::{Circuit, CircuitStage};
use aam_core::engine::{GateCore, Stage};
use aam_core::Role;

#[derive(Clone, Default)]
struct Captured(Arc<Mutex<Vec<u8>>>);

impl Write for Captured {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }

    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

impl<'a> tracing_subscriber::fmt::MakeWriter<'a> for Captured {
    type Writer = Captured;

    fn make_writer(&'a self) -> Captured {
        self.clone()
    }
}

/// A lint-clean circuit whose condition fails at run time: electricity logs the CEL error, with
/// the operands, at `error`.
const FAILING_CONDITION: &str = r#"version: "t/1"
interface:
  inputs:
    segment: {type: string, required: true}
  outputs:
    verdict: {path: prime.judge.value.verdict, type: string}
effects:
  - type: tool
    name: judge
    provider: am_judge
    params:
      segment: {from: input.segment}
  - type: if
    name: probe
    if: {mode: cel, strict: true, expr: "state.prime.judge.value.signals[7] == 'x'"}
    then:
      - type: tool
        name: again
        provider: am_judge
        params:
          segment: {from: input.segment}
"#;

#[test]
fn electricity_records_never_reach_the_log_even_at_trace() {
    let captured = Captured::default();
    // The most permissive filter there is, naming electricity's targets explicitly.
    quis::logging::init_with("trace,electricity=trace,electricity_cel=trace,electricity_vm=trace", captured.clone());

    // No `log` bridge is installed (tracing-log stays off: cargo feature unification can turn it
    // on), so electricity's `log` records go nowhere…
    assert_eq!(log::max_level(), log::LevelFilter::Off, "a log bridge was installed");
    log::error!(target: "electricity_cel", "CANARY-LOG-7f3a CEL evaluation failed: Cannot use value String(\"jane@example.com\")");
    // …and a tracing record under electricity's targets is dropped by the filter.
    tracing::error!(target: "electricity_vm::exec::conditional", "CANARY-TRACING-7f3a");
    tracing::error!(target: "electricity", "CANARY-TRACING-ROOT-7f3a");
    // A real circuit failure: electricity logs the CEL error; quis logs the kind only.
    let circuit = Arc::new(Circuit::compile(FAILING_CONDITION).unwrap());
    let stage = CircuitStage::new(circuit, Arc::new(GateCore));
    let policy = aam_core::Engine::new(&aam_core::EngineConfig::default()).unwrap().policy(Role::User);
    assert!(stage.judge("mail jane@example.com, CANARY-PROMPT-7f3a", Role::User, &policy).is_err());
    // The control: quis's own records do reach the log.
    tracing::error!(target: "quis::control", "control-line-7f3a");

    let log = String::from_utf8(captured.0.lock().unwrap().clone()).unwrap();
    assert!(log.contains("control-line-7f3a"), "{log}");
    assert!(log.contains("circuit run failed") && log.contains("kind=\"run\""), "{log}");
    for never in ["CANARY", "jane@example.com", "CEL", "Cannot use value", "electricity"] {
        assert!(!log.contains(never), "{never} reached the log:\n{log}");
    }
}
