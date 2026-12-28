//! The circuit stage (Circuitry, docs/aam-plugin.md §7): the local judgment of each segment as a
//! Circuitry document, a *circuit*, run on electricity's VM embedded as a library. Behind the cargo
//! feature `circuit`, and in quis behind `circuit.mode` (off by default).
//!
//! The circuit itself (loading, the pre-load check, the lint, the estimate, the runner) is the
//! `am-circuit` crate, which the hosted gate links too; it is re-exported here. This module adds
//! aam-core's side:
//!
//! - [`CircuitStage`] is an [`engine::Stage`](crate::engine::Stage): `Engine::with_stages(config,
//!   Box::new(stage))` runs the whole request flow (walk, judge by role, absorb, forward, restore,
//!   and hybrid mode's request-level hosted step, [`crate::hosted::merge`]) with the circuit
//!   judging each segment. Its `am_judge` step calls the engine stage it wraps.
//! - [`ShadowStage`] runs the fixed stage and the circuit, serves the fixed judgment and counts
//!   the differences by kind and step ([`ShadowCounts`]).
//!
//! **Privacy:** the shadow state holds handles, actions and signal names, never prompt text, an
//! output or a map. Nothing here implements `Debug` with a value, and [`CircuitError`] is logged
//! by [`CircuitError::kind`] only: the VM's own error text can quote state values.

pub use am_circuit::*;

use std::collections::BTreeMap;
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use electricity_value::Value;

use crate::engine::{Action, EngineError, Judgment, Policy, Role, Stage};

/// `am_judge`'s host in aam-core: the wrapped engine stage, judging the segment in its role.
struct AamHost {
    engine: Arc<dyn Stage>,
    role: Role,
}

impl Host for AamHost {
    type Judgment = Judgment;

    fn judge(&self, segment: &Segment) -> Result<Judgment, EngineFault> {
        self.engine.judge(&segment.text, self.role, &segment.policy).map_err(|e| match e.is_circuits() {
            true => EngineFault::of_circuit(e.message()),
            false => EngineFault::new(e.message()),
        })
    }

    fn verdict(&self, segment: &Segment, verdict: gate_core::Verdict) -> Option<Judgment> {
        crate::engine::judgment_from_verdict(&segment.text, &segment.policy, verdict).ok()
    }

    fn action(judgment: &Judgment) -> Action {
        judgment.action
    }

    fn signals(judgment: &Judgment) -> Vec<&str> {
        judgment.signals.iter().map(String::as_str).collect()
    }
}

/// An engine stage that judges each segment with a circuit, whose `am_judge` step calls
/// `engine` (in quis, the embedded gate-core stage).
pub struct CircuitStage {
    circuit: Arc<Circuit>,
    engine: Arc<dyn Stage>,
    /// The packs, term sets and stricter policies the circuit's steps name.
    data: Arc<StepData>,
    timeout: Duration,
}

impl CircuitStage {
    pub fn new(circuit: Arc<Circuit>, engine: Arc<dyn Stage>) -> CircuitStage {
        CircuitStage {
            circuit,
            engine,
            data: Arc::new(StepData::default()),
            timeout: DEFAULT_TIMEOUT,
        }
    }

    /// The data the circuit's steps name (quis: `rule_packs`, the named `custom_terms` sets and
    /// the built-in stricter policies, compiled when it starts).
    pub fn with_data(self, data: Arc<StepData>) -> CircuitStage {
        CircuitStage { data, ..self }
    }

    /// The run's deadline: a run that passes it stops at its next step (fails closed).
    pub fn with_timeout(self, timeout: Duration) -> CircuitStage {
        CircuitStage { timeout, ..self }
    }

    pub fn circuit(&self) -> &Arc<Circuit> {
        &self.circuit
    }

    /// One run: the judgment and the final shadow state. A panic in the VM is a
    /// [`CircuitError::Panic`], one in the wrapped engine a [`CircuitError::Engine`]; nothing
    /// outlives the run.
    #[cfg(test)]
    pub(crate) fn run(&self, text: &str, role: Role, policy: &Policy) -> Result<(Judgment, Value), CircuitError> {
        self.run_for(text, role, &Arc::new(policy.clone()), "", "")
    }

    /// [`CircuitStage::run`] on the path of `target_model` and `target_endpoint`, the policy
    /// shared.
    pub(crate) fn run_for(&self, text: &str, role: Role, policy: &Arc<Policy>, target_model: &str, target_endpoint: &str) -> Result<(Judgment, Value), CircuitError> {
        let segment = Segment::new(Arc::from(text), policy.clone()).for_target(target_model, target_endpoint);
        let host = AamHost { engine: self.engine.clone(), role };
        let deadline = Instant::now() + self.timeout;
        self.circuit.run_with(segment, host, &self.data, deadline)
    }
}

/// The engine error for a circuit failure (aam-plugin §6): the wrapped engine's own error as it
/// is, or the circuit's own, by kind only.
fn engine_error(e: CircuitError) -> EngineError {
    match e {
        CircuitError::Engine { error, .. } if error.is_circuits() => EngineError::of_circuit(error.message()),
        CircuitError::Engine { error, .. } => EngineError::new(error.message()),
        other => EngineError::circuit(other.kind()),
    }
}

impl Stage for CircuitStage {
    fn judge(&self, text: &str, role: Role, policy: &Policy) -> Result<Judgment, EngineError> {
        self.judge_for(text, role, &Arc::new(policy.clone()), "", "")
    }

    fn judge_for(&self, text: &str, role: Role, policy: &Arc<Policy>, target_model: &str, target_endpoint: &str) -> Result<Judgment, EngineError> {
        self.run_for(text, role, policy, target_model, target_endpoint).map(|(j, _)| j).map_err(|e| {
            tracing::warn!(kind = e.kind(), "circuit run failed");
            engine_error(e)
        })
    }

    fn identity(&self) -> Option<Arc<str>> {
        Some(self.circuit.identity_for("", "").clone())
    }

    fn identity_for(&self, target_model: &str, target_endpoint: &str) -> Option<Arc<str>> {
        Some(self.circuit.identity_for(target_model, target_endpoint).clone())
    }
}

/// `circuit.mode: shadow`: judge with the fixed stage and the circuit, serve the fixed judgment,
/// count the differences. The counts hold kinds and effect names only, never text.
pub struct ShadowStage {
    fixed: Arc<dyn Stage>,
    circuit: CircuitStage,
    counts: Arc<ShadowCounts>,
}

impl ShadowStage {
    pub fn new(fixed: Arc<dyn Stage>, circuit: CircuitStage, counts: Arc<ShadowCounts>) -> ShadowStage {
        ShadowStage { fixed, circuit, counts }
    }
}

impl Stage for ShadowStage {
    fn judge(&self, text: &str, role: Role, policy: &Policy) -> Result<Judgment, EngineError> {
        self.judge_for(text, role, &Arc::new(policy.clone()), "", "")
    }

    fn judge_for(&self, text: &str, role: Role, policy: &Arc<Policy>, target_model: &str, target_endpoint: &str) -> Result<Judgment, EngineError> {
        let fixed = self.fixed.judge_for(text, role, policy, target_model, target_endpoint);
        let circuit = self.circuit.run_for(text, role, policy, target_model, target_endpoint).map(|(j, _)| j);
        let step = self.circuit.circuit.output_step().unwrap_or("-");
        for (kind, step) in differences(&fixed, &circuit, step) {
            let total = self.counts.record(kind, &step);
            tracing::warn!(kind, step = %step, total, "circuit shadow: the circuit's judgment differs from the fixed pipeline's");
        }
        self.counts.compared();
        fixed
    }

    // The fixed judgment is what's served (and cached).
}

/// Every way `circuit` differs from `fixed`, as (kind, step).
fn differences(
    fixed: &Result<Judgment, EngineError>,
    circuit: &Result<Judgment, CircuitError>,
    output_step: &str,
) -> Vec<(&'static str, String)> {
    match (fixed, circuit) {
        (Ok(f), Ok(c)) => {
            let kinds = [
                ("action", f.action != c.action),
                ("signals", f.signals != c.signals),
                ("output", f.output != c.output),
                ("map", f.map != c.map),
                ("policy", f.policy_id != c.policy_id || f.policy_version != c.policy_version),
            ];
            kinds.into_iter().filter(|(_, differs)| *differs).map(|(k, _)| (k, output_step.to_string())).collect()
        }
        (Ok(_), Err(e)) => {
            let kind = match e {
                CircuitError::Cancelled => "error.cancelled",
                CircuitError::Budget => "error.budget",
                CircuitError::Output => "error.output",
                CircuitError::Yielded => "error.yielded",
                CircuitError::Panic => "error.panic",
                CircuitError::Engine { .. } => "error.engine",
                _ => "error.run",
            };
            vec![(kind, e.step().unwrap_or("-").to_string())]
        }
        (Err(_), Ok(_)) => vec![("fixed_error", output_step.to_string())],
        (Err(_), Err(_)) => Vec::new(),
    }
}

/// Shadow mode's counters: segments compared, and differences by (kind, step).
#[derive(Default)]
pub struct ShadowCounts {
    inner: Mutex<ShadowReport>,
}

/// A snapshot of [`ShadowCounts`].
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct ShadowReport {
    pub compared: u64,
    /// (kind, step) → count.
    pub differences: BTreeMap<(String, String), u64>,
}

impl ShadowCounts {
    fn lock(&self) -> std::sync::MutexGuard<'_, ShadowReport> {
        self.inner.lock().unwrap_or_else(|e| e.into_inner())
    }

    fn compared(&self) {
        self.lock().compared += 1;
    }

    /// Count one difference; the running total for its (kind, step).
    fn record(&self, kind: &str, step: &str) -> u64 {
        let mut inner = self.lock();
        let n = inner.differences.entry((kind.to_string(), step.to_string())).or_insert(0);
        *n += 1;
        *n
    }

    pub fn report(&self) -> ShadowReport {
        self.lock().clone()
    }
}

#[cfg(test)]
mod tests;
