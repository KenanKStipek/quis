//! One circuit run: its context, its steps and the VM call.
//!
//! Each run builds its own step plugins around an `Rc` of its own context, which owns the segment
//! (`Arc<str>`), its policy (`Arc<Policy>`), the embedding's [`Host`] and the judgments the steps
//! make. A handle in the shadow state (`s`, `j1`, `j2`, …) names an entry of
//! this context only; there is no thread-local arena, no borrowed pointer and no `unsafe`.
//!
//! The VM runs on no async runtime: every step is synchronous, so a lint-clean run finishes on its
//! first poll. A run that would wait (`Poll::Pending`) fails closed instead ([`CircuitError::Yielded`]),
//! and a run is safe to start on any thread, an async worker's included.

use std::cell::{Cell, RefCell};
use std::collections::HashSet;
use std::future::Future;
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::path::PathBuf;
use std::rc::Rc;
use std::sync::Arc;
use std::task::{Context, Poll, Waker};
use std::time::Instant;

use async_trait::async_trait;
use electricity_tools::{CheckResult, ToolCall, ToolError, ToolPlugin, ToolRegistry, ToolResult};
use electricity_bytecode::Supported;
use electricity_value::{Dict, Value};
use electricity_vm::adapter::{AdapterRegistry, NoopAdapter};
use electricity_vm::{CancellationToken, Limiter, NullObserver, RunContext, Store, VmError};

use gate_core::{Action, CompiledTerms, Policy, RulePack};

use super::steps::{dict, StepData, StepState, Wrote, JUDGMENT};
use super::{lookup, Circuit, CircuitError, EngineFault, MAX_SHADOW_SIGNALS, MAX_STEP_RUNS, PROVIDERS};

/// `am_judge {segment}`: the local engine's judgment of the run's segment.
pub(crate) const JUDGE: &str = crate::floor::JUDGE;

/// The handle of the run's segment.
const SEGMENT: &str = "s";

/// The signal used to cancel a run at its deadline (SIGALRM's number; only the token reads it).
const DEADLINE_SIGNUM: i32 = 14;

/// What a run judges. Owned: nothing borrows from the caller.
pub struct Segment {
    pub text: Arc<str>,
    pub policy: Arc<Policy>,
    /// As the run holds them: checked natively ([`crate::model::target_model`],
    /// [`crate::model::target_endpoint`]), `""` when unknown or not what the input can hold.
    target_model: String,
    target_endpoint: String,
    /// The floor's own data in the hosted gate: the account's terms compiled ahead (in place of
    /// `policy.custom_terms`) and the pack selected for the target model. `None` in quis.
    own_terms: Option<Arc<CompiledTerms>>,
    selected: Option<Arc<RulePack>>,
}

impl Segment {
    /// `text` under `policy`, for an unknown model and endpoint.
    pub fn new(text: Arc<str>, policy: Arc<Policy>) -> Segment {
        Segment { text, policy, target_model: String::new(), target_endpoint: String::new(), own_terms: None, selected: None }
    }

    /// With the floor's own data, as the hosted gate's fixed pipeline reads it
    /// (`gate_core::process_with_compiled_terms`): the policy's terms compiled ahead, which
    /// `am_secrets` reads in place of `policy.custom_terms`, and the pack selected for the target
    /// model, which `am_injection` runs. An `am_pack` naming the selected pack runs nothing again.
    pub fn with_floor(self, own_terms: Option<Arc<CompiledTerms>>, selected: Option<Arc<RulePack>>) -> Segment {
        Segment { own_terms, selected, ..self }
    }

    pub fn own_terms(&self) -> Option<&Arc<CompiledTerms>> {
        self.own_terms.as_ref()
    }

    pub fn selected(&self) -> Option<&Arc<RulePack>> {
        self.selected.as_ref()
    }

    /// For the model the request names and the endpoint it goes to, each checked natively: a
    /// string the input can't hold is `""`, unknown.
    pub fn for_target(self, target_model: &str, target_endpoint: &str) -> Segment {
        Segment {
            target_model: crate::model::target_model(target_model).to_string(),
            target_endpoint: crate::model::target_endpoint(target_endpoint).to_string(),
            ..self
        }
    }

    pub fn target_model(&self) -> &str {
        &self.target_model
    }

    pub fn target_endpoint(&self) -> &str {
        &self.target_endpoint
    }
}

/// The embedding a run judges for: its whole judgment of a segment (`am_judge`), and how a judgment
/// reads in the shadow state. quis's is aam-core's engine stage for the segment's role.
pub trait Host {
    /// What a run returns: the judgment at the circuit's output. Radioactive in the embedding's
    /// terms (an output, a map): never in the shadow state, which holds a handle for it.
    type Judgment: 'static;
    /// The embedding's whole judgment of the segment (`am_judge`). Its error is the engine's own,
    /// and so is a panic that unwinds out of it.
    fn judge(&self, segment: &Segment) -> Result<Self::Judgment, EngineFault>;
    /// A step-by-step circuit's verdict (`am_enforce`) on the segment as the embedding's judgment; `None` fails
    /// the step (a verdict the embedding can't read).
    fn verdict(&self, segment: &Segment, verdict: gate_core::Verdict) -> Option<Self::Judgment>;
    /// The judgment's action, for the shadow state.
    fn action(judgment: &Self::Judgment) -> Action;
    /// The judgment's signal names, in order, for the shadow state.
    fn signals(judgment: &Self::Judgment) -> Vec<&str>;
}

/// One run's context, shared by its step plugins. Radioactive: it holds the segment and the
/// judgments (outputs, maps) — never `Debug`, never logged, dropped when the run ends.
struct RunCtx<H: Host> {
    segment: Segment,
    host: H,
    judgments: RefCell<Vec<Option<H::Judgment>>>,
    deadline: Instant,
    steps: Cell<u32>,
    timed_out: Cell<bool>,
    over_budget: Cell<bool>,
    /// The host engine's own error, if `am_judge` got one.
    engine_error: RefCell<Option<EngineFault>>,
    /// Set while the engine runs (the host's in `am_judge`, gate-core's in a floor step's call): a
    /// panic that unwinds with it set is the engine's.
    in_engine: Cell<bool>,
    /// The step-by-step circuit's judgment in progress, and the data its steps name.
    judging: RefCell<StepState>,
    data: Arc<StepData>,
}

impl<H: Host> RunCtx<H> {
    /// Every step starts here: the step budget, then the deadline. Past the deadline the run's
    /// token is cancelled, so the VM stops (`VmError::Cancelled`) instead of going on; a step
    /// that has started finishes.
    fn begin_step(&self, step: &str, call: &ToolCall<'_>) -> Result<(), ToolError> {
        let n = self.steps.get() + 1;
        self.steps.set(n);
        if n > MAX_STEP_RUNS {
            self.over_budget.set(true);
            return Err(fail(step, "over the run's step budget"));
        }
        if Instant::now() >= self.deadline {
            self.timed_out.set(true);
            call.token.request(DEADLINE_SIGNUM);
            // The VM reads a cancelled token plus this exact text as a cancellation.
            return Err(ToolError::message("cancelled"));
        }
        Ok(())
    }

    fn insert(&self, judgment: H::Judgment) -> String {
        let mut judgments = self.judgments.borrow_mut();
        judgments.push(Some(judgment));
        format!("j{}", judgments.len())
    }

    fn take(&self, handle: &str) -> Option<H::Judgment> {
        let index: usize = handle.strip_prefix('j')?.parse().ok()?;
        self.judgments.borrow_mut().get_mut(index.checked_sub(1)?)?.take()
    }
}

fn fail(step: &str, why: &str) -> ToolError {
    ToolError::message(format!("{step}: {why}"))
}

/// `params[name]` as a string (a handle).
fn param<'a>(params: &'a Value, step: &str, name: &str) -> Result<&'a str, ToolError> {
    params
        .as_dict()
        .and_then(|d| d.get(&Value::from(name)))
        .and_then(Value::as_str)
        .ok_or_else(|| fail(step, "a param must be a handle"))
}

pub(crate) fn action_name(action: Action) -> &'static str {
    match action {
        Action::Allow => "allow",
        Action::Reject => "reject",
        Action::Censor => "censor",
        Action::Redact => "redact",
        Action::Obfuscate => "obfuscate",
    }
}

/// A signal name the shadow state may hold: `[a-z0-9_.-]{1,64}`. Anything else
/// could carry text, so it fails the step.
fn signal_name_ok(name: &str) -> bool {
    (1..=64).contains(&name.len()) && name.bytes().all(|b| matches!(b, b'a'..=b'z' | b'0'..=b'9' | b'_' | b'.' | b'-'))
}

/// The signals as the shadow state holds them: each name once, in the order first seen, at most
/// [`MAX_SHADOW_SIGNALS`]. gate-core signals once per match, so the raw list grows with the text
/// (80,001 for a 1 MB document of e-mail addresses) and with it a condition's cost; the judgment
/// keeps them all.
fn shadow_signals(signals: &[&str]) -> Vec<Value> {
    let mut seen = HashSet::new();
    let names = signals.iter().filter(|s| seen.insert(**s));
    names.take(MAX_SHADOW_SIGNALS).map(|s| Value::from(*s)).collect()
}

/// `am_judge {segment}`: the host's whole judgment of the segment, as the fixed pipeline makes it
/// (in quis, the embedded gate-core stage). Returns `{verdict, action, signals}`.
struct AmJudge<H: Host>(Rc<RunCtx<H>>);

#[async_trait(?Send)]
impl<H: Host> ToolPlugin for AmJudge<H> {
    fn name(&self) -> &str {
        JUDGE
    }

    async fn execute(&self, params: Value, call: &ToolCall<'_>) -> Result<ToolResult, ToolError> {
        let run = &self.0;
        run.begin_step(JUDGE, call)?;
        if param(&params, JUDGE, "segment")? != SEGMENT {
            return Err(fail(JUDGE, "param 'segment' is not this run's segment handle"));
        }
        run.in_engine.set(true);
        let judged = run.host.judge(&run.segment);
        run.in_engine.set(false);
        let judgment = judged.map_err(|e| {
            *run.engine_error.borrow_mut() = Some(e);
            fail(JUDGE, "engine error")
        })?;
        let signals = H::signals(&judgment);
        if !signals.iter().all(|name| signal_name_ok(name)) {
            return Err(fail(JUDGE, "a signal name the shadow state may not hold"));
        }
        let mut d = Dict::new();
        d.insert(Value::from("action"), Value::from(action_name(H::action(&judgment))));
        d.insert(Value::from("signals"), Value::List(shadow_signals(&signals)));
        d.insert(Value::from("verdict"), Value::Str(run.insert(judgment)));
        Ok(ToolResult::new(Value::Dict(d), Value::Dict(Dict::new())))
    }

    fn check(&self) -> CheckResult {
        CheckResult::default()
    }
}

/// A step of the step-by-step circuit (`am_prepare` … `am_enforce`): one stage of gate-core's
/// pipeline on the run's judgment in progress ([`crate::steps`]). A panic inside the stage's
/// gate-core call is the engine's, as in the fixed pipeline; one in the step's own code around it
/// is the circuit's own failure (closed).
struct AmStep<H: Host> {
    provider: &'static str,
    run: Rc<RunCtx<H>>,
}

#[async_trait(?Send)]
impl<H: Host> ToolPlugin for AmStep<H> {
    fn name(&self) -> &str {
        self.provider
    }

    async fn execute(&self, params: Value, call: &ToolCall<'_>) -> Result<ToolResult, ToolError> {
        let run = &self.run;
        let step = self.provider;
        run.begin_step(step, call)?;
        // The handles first: the segment's for am_prepare, the judgment's for every other step.
        let (key, handle) = if step == crate::floor::PREPARE { ("segment", SEGMENT) } else { ("judgment", JUDGMENT) };
        if param(&params, step, key)? != handle {
            return Err(fail(step, &format!("param '{key}' is not this run's handle")));
        }
        let signals = |names: Vec<&str>| {
            if !names.iter().all(|n| signal_name_ok(n)) {
                return Err("a signal name the shadow state may not hold");
            }
            Ok(Value::List(shadow_signals(&names)))
        };
        let wrote = crate::steps::execute(step, &params, &mut run.judging.borrow_mut(), &run.segment, &run.data, &signals, &run.in_engine).map_err(|why| fail(step, &why))?;
        let value = match wrote {
            Wrote::Value(v) => v,
            Wrote::Verdict(verdict) => {
                let action = verdict.action;
                let judgment = run.host.verdict(&run.segment, verdict).ok_or_else(|| fail(step, "a verdict the embedding can't read"))?;
                dict(vec![("verdict", Value::Str(run.insert(judgment))), ("action", Value::from(action_name(action)))])
            }
        };
        Ok(ToolResult::new(value, Value::Dict(Dict::new())))
    }

    fn check(&self) -> CheckResult {
        CheckResult::default()
    }
}

/// Poll `future` once with a waker that does nothing: `None` if it isn't ready.
fn poll_once<F: Future>(future: F) -> Option<F::Output> {
    let mut future = std::pin::pin!(future);
    match future.as_mut().poll(&mut Context::from_waker(Waker::noop())) {
        Poll::Ready(out) => Some(out),
        Poll::Pending => None,
    }
}

/// One run as the VM ended it, before it is read as a judgment or a failure.
pub struct Ran<H: Host> {
    run: Rc<RunCtx<H>>,
    /// What the VM returned (`None`: it waited), or the panic of a step or the VM.
    pub polled: std::thread::Result<Option<Result<(), VmError>>>,
    /// The final shadow state (none after a panic).
    state: Option<Value>,
}

/// Run `circuit` on `segment`: the judgment at the circuit's output, and the final shadow state.
pub(crate) fn execute<H: Host + 'static>(circuit: &Circuit, segment: Segment, host: H, data: &Arc<StepData>, deadline: Instant) -> Result<(H::Judgment, Value), CircuitError> {
    let Ran { run, polled, state } = run_vm(circuit, segment, host, data, deadline)?;
    // A panic in a step or the VM fails the run; one that unwinds out of the engine (the host's in
    // `am_judge`, gate-core's in a floor step's call) is the engine's, as the fixed pipeline
    // treats it (aam-core's `engine::judge_caught`, gate-server's `api::judge`).
    let (Ok(result), Some(state)) = (polled, state) else {
        return Err(match run.in_engine.get() {
            true => CircuitError::Engine { step: None, error: EngineFault::new("engine stage panicked") },
            false => CircuitError::Panic,
        });
    };
    let failed_at = first_error(&state);
    if run.timed_out.get() {
        return Err(CircuitError::Cancelled);
    }
    if run.over_budget.get() {
        return Err(CircuitError::Budget);
    }
    match result {
        None => return Err(CircuitError::Yielded),
        Some(Err(VmError::Cancelled)) => return Err(CircuitError::Cancelled),
        // The run stopped at the engine's own error.
        Some(Err(_)) => {
            return Err(match run.engine_error.borrow_mut().take() {
                Some(error) => CircuitError::Engine { step: failed_at, error },
                None => CircuitError::Run { step: failed_at },
            })
        }
        Some(Ok(())) => {}
    }
    // The third line of defence: a run can end `Ok` with a failure recorded under `meta.error`
    // (an `on_error` the lint forbids, but the runner checks anyway).
    if failed_at.is_some() {
        return Err(CircuitError::Run { step: failed_at });
    }
    let output = &circuit.path_for(run.segment.target_model(), run.segment.target_endpoint()).output;
    let handle = lookup(&state, output).and_then(Value::as_str).ok_or(CircuitError::Output)?;
    let judgment = run.take(handle).ok_or(CircuitError::Output)?;
    Ok((judgment, state))
}

/// Build the run's context and registry and poll the VM once.
pub fn run_vm<H: Host + 'static>(circuit: &Circuit, segment: Segment, host: H, data: &Arc<StepData>, deadline: Instant) -> Result<Ran<H>, CircuitError> {
    let run = Rc::new(RunCtx {
        segment,
        host,
        judgments: RefCell::new(Vec::new()),
        deadline,
        steps: Cell::new(0),
        timed_out: Cell::new(false),
        over_budget: Cell::new(false),
        engine_error: RefCell::new(None),
        in_engine: Cell::new(false),
        judging: RefCell::new(StepState::default()),
        data: data.clone(),
    });
    let mut registry = ToolRegistry::new();
    registry.register(Box::new(AmJudge(run.clone())));
    for provider in crate::floor::STEPS {
        registry.register(Box::new(AmStep { provider, run: run.clone() }));
    }
    let limiter = Limiter::new();
    let adapters = AdapterRegistry::new();
    let complexity = Default::default();
    let dir = PathBuf::new();
    let store = Store::new();
    let input = store.ensure_dict(&store.root, Value::from("input")).map_err(|_| CircuitError::Run { step: None })?;
    store.set_leaf(&input, Value::from("segment"), Value::from(SEGMENT));
    // Both checked natively when the segment was made; a run's path already tested them, and a
    // circuit compiled whole (tests) reads them here.
    store.set_leaf(&input, Value::from("target_model"), Value::from(run.segment.target_model()));
    store.set_leaf(&input, Value::from("target_endpoint"), Value::from(run.segment.target_endpoint()));
    let ctx = store.snapshot(&store.root);
    let program = &circuit.path_for(run.segment.target_model(), run.segment.target_endpoint()).program;
    let run_ctx = RunContext {
        registry: &registry,
        limiter: &limiter,
        model: "",
        adapter: "_noop",
        runtime_config: &Value::None,
        dry_run: false,
        armed: false,
        adapters: &adapters,
        default_adapter: Rc::new(NoopAdapter),
        model_locked: false,
        adapter_timeout_seconds: 1,
        complexity: &complexity,
        decomposition_depth: 0,
        orchestration_dir: &dir,
        declared_prompts: &program.prompts,
        effect_names: &program.effect_names,
        supported: Supported::m0(PROVIDERS),
    };
    let token = CancellationToken::new();
    let polled = catch_unwind(AssertUnwindSafe(|| {
        poll_once(electricity_vm::execute_root(program, &store, &ctx, &run_ctx, &NullObserver, &token))
    }));
    let state = polled.is_ok().then(|| store.snapshot(&store.root));
    Ok(Ran { run, polled, state })
}

/// The name of the first, innermost effect that recorded a failure (`meta.error`), if any.
pub fn first_error(state: &Value) -> Option<String> {
    fn walk(name: &str, v: &Value) -> Option<String> {
        let d = v.as_dict()?;
        let meta = Value::from("meta");
        // A container records its child's failure too: name the child.
        let inner = d.iter().filter(|(k, _)| **k != meta).find_map(|(k, v)| walk(k.as_str().unwrap_or("-"), v));
        if inner.is_some() {
            return inner;
        }
        let own = d.get(&meta).and_then(Value::as_dict);
        own.is_some_and(|m| matches!(m.get(&Value::from("error")), Some(Value::Str(_)))).then(|| name.to_string())
    }
    lookup(state, &["prime"]).and_then(|prime| walk("prime", prime))
}

/// Every string anywhere in a state, keys and values (the privacy tests read it).
#[cfg(any(test, feature = "testing"))]
pub fn strings_in(v: &Value) -> Vec<String> {
    fn walk(v: &Value, out: &mut Vec<String>) {
        match v {
            Value::Str(s) => out.push(s.clone()),
            Value::List(items) => items.iter().for_each(|i| walk(i, out)),
            Value::Dict(d) => d.iter().for_each(|(k, v)| {
                walk(k, out);
                walk(v, out);
            }),
            _ => {}
        }
    }
    let mut out = Vec::new();
    walk(v, &mut out);
    out
}
