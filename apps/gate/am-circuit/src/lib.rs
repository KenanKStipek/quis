//! The cleaning circuit (docs/aam-plugin.md §5 and §7): a segment's judgment
//! as a Circuitry document, a *circuit*, run on electricity's VM embedded as a library. quis runs it
//! through aam-core (`aam_core::circuit`, behind `circuit.mode`, off by default); the hosted gate
//! links the same crate.
//!
//! - [`Circuit`] loads a document, checks it (size cap; the pre-load check; the am lint with its
//!   node cap, the document's shape, effect and depth caps and the conditions' budget; Circuitry's
//!   structural checks; electricity's refusal walker) and compiles it once.
//! - [`Circuit::run`] judges one segment. Its steps are the providers this crate registers: phase
//!   1's `am_judge`, which calls the embedding's whole judgment ([`Host`]).
//!
//! **Memory, safely:** a run owns everything its steps read. The segment is an `Arc<str>`, the
//! policy an `Arc<Policy>`, and both, with the embedding's [`Host`], go into a per-run context the
//! run's own step plugins hold (`Rc`). No `unsafe`, no thread-local arena: a handle names an entry
//! of this run's context and nothing else.
//!
//! **Privacy:** the shadow state holds handles, actions and signal names, never prompt text, an
//! output or a map. Nothing here implements `Debug` with a value, and [`CircuitError`] is logged
//! by [`CircuitError::kind`] only: the VM's own error text can quote state values.

pub mod calibration;
pub mod estimate;
mod events;
pub mod explain;
pub mod floor;
mod lint;
pub mod model;
pub mod packcost;
pub mod paths;
mod run;
mod steps;

pub use lint::{Cost, Shape};
pub use run::{Host, Segment};
pub use steps::StepData;

use std::sync::{Arc, OnceLock};
use std::time::{Duration, Instant};

use electricity_bytecode::{first_unsupported, Program, Supported};
use electricity_compiler::DocumentOrigin;
use electricity_value::Value;
use sha2::{Digest, Sha256};

// The circuits are this crate's own copies of quis's (`apps/aam/aam-core/circuits`, which the docs
// and quis's tests name), byte for byte (`tests::the_circuits_are_quis_own`): the gate's image is
// built from `apps/gate` alone, so what gate-server compiles in must live under it.

/// The default circuit (`am.segment/1`): one step, judged exactly as the fixed pipeline judges.
pub const SEGMENT_V1: &str = include_str!("../circuits/segment.v1.yml");

/// The default circuit step by step (`am.segment/2`): the same judgment as [`SEGMENT_V1`], byte for
/// byte, as the fixed pipeline's stages, so optional steps can join it.
pub const SEGMENT_V2: &str = include_str!("../circuits/segment.v2.yml");
/// The example: packs per model, a term set where the text leaves the owner's control.
pub const EXAMPLE_MODEL_ROUTING: &str = include_str!("../circuits/examples/model-routing.yml");

/// The largest circuit document, in bytes (checked before it is parsed).
pub const MAX_DOCUMENT_BYTES: usize = 64 * 1024;
/// The most nodes (every value, key and list item) a document may hold, counted on its YAML event
/// stream before it is loaded, and again by the lint on the loaded document: electricity's
/// structural and schema passes walk every node. (A document has no aliases to expand: the
/// pre-load check refuses them.)
pub const MAX_DOCUMENT_NODES: usize = 2_048;
/// The longest step name, in bytes (`[A-Za-z_][A-Za-z0-9_]*`).
pub const MAX_NAME_BYTES: usize = 64;
/// The longest `description`, in bytes (never rendered; kept with the compiled program).
pub const MAX_TEXT_BYTES: usize = 1_024;
/// The longest `version`, in bytes (part of the circuit's identity, in every judgment's cache key).
pub const MAX_VERSION_BYTES: usize = 128;
/// The most state reads (`state.<step>.value.signals`, `.action`, `.verdict`) all of a circuit's
/// conditions may make: each converts up to [`MAX_SHADOW_SIGNALS`] names for the evaluator and
/// compares them (about 0.1 ms in an optimised build).
pub const MAX_STATE_READS: usize = 8;
/// The most parse-tree nodes all of a circuit's conditions may hold, a list literal's items one by
/// one, and every `(`, `!` (but a `!=`'s) and `-` as one more: electricity parses a condition again
/// on every evaluation (several µs a node, and as much a parenthesis).
pub const MAX_CONDITION_NODES: usize = 256;
/// The most bytes all of a circuit's conditions may hold between them: electricity's lexer reads
/// each condition twice on every evaluation, whitespace, string escapes and comments too, which make
/// no node (0.02-0.06 µs a byte measured, release: at this cap, at most 4 of the built-in
/// circuit's steps). The bytes are ASCII: the lint refuses any other character in a condition,
/// which the lexer pays several µs for.
pub const MAX_CONDITIONS_BYTES: usize = 2_048;
/// The most comprehensions (`all`, `exists`, `exists_one`, `map`, `filter`) all of a circuit's
/// conditions may hold: each loops over at most [`MAX_SHADOW_SIGNALS`] names.
pub const MAX_COMPREHENSIONS: usize = 2;
/// The most nodes all of a circuit's comprehensions may evaluate per element between them (their
/// loop conditions and steps, a list literal's items one by one).
pub const MAX_LOOP_NODES: usize = 16;
/// The most effects a circuit may have, at any depth (each step can cost a judgment).
pub const MAX_EFFECTS: usize = 32;
/// The longest CEL condition (`if.expr`), in bytes, ASCII only; the lint also bounds what one may
/// call and loop over (one comprehension level, over a path into the state, its body reading only
/// its own variables).
pub const MAX_CONDITION_BYTES: usize = 512;
/// The most signal names one judgment puts in the shadow state, each once, in the order first
/// seen (the judgment itself keeps every signal). A condition's comprehension loops over at most
/// this many.
pub const MAX_SHADOW_SIGNALS: usize = 256;
/// The deepest a circuit may nest (`dynamic` and `if` branches; the top-level list is 1).
pub const MAX_DEPTH: usize = 4;
/// The most steps one run may execute. Loops are refused by the lint (an iteration bound of
/// zero); this is the runner's own bound behind it.
pub const MAX_STEP_RUNS: u32 = 32;
/// How long one run may take before it stops at its next step (`circuit.timeout_ms`).
pub const DEFAULT_TIMEOUT: Duration = Duration::from_millis(2_000);

/// The latency gate (the latency job and `quis circuit check`): the most a circuit may add to one
/// segment's judgment at p50, on the reference machine.
pub const ADDED_P50_LIMIT: Duration = Duration::from_micros(50);
/// The fixed pipeline's p50 for a short prompt (at most 1 KB) on the reference machine (an Apple
/// M2 Max, release build), against which [`added_p50_limit`] scales.
pub const REFERENCE_SHORT_P50: Duration = Duration::from_micros(155);

/// The fixed pipeline's p50 over the conformance prompts (as user text and as a document) on the
/// reference machine: [`REFERENCE_SHORT_P50`] times the ratio of the two sets, 0.07–0.085 measured
/// side by side (2026-10-18). `quis circuit check`'s dry run and the latency estimate's calibration
/// ([`estimate`]) scale by the machine's time on these prompts against it.
pub const REFERENCE_VECTORS_P50: Duration = Duration::from_micros(12);

/// The most a circuit may add to one segment's judgment at p50 on this machine, whose fixed
/// pipeline judges a short prompt in `fixed_short_p50`: [`ADDED_P50_LIMIT`] scaled by how much
/// slower than the reference this machine is, never below it. One limit for every size of
/// segment, so a cost that grows with the segment shows as it grows.
pub fn added_p50_limit(fixed_short_p50: Duration) -> Duration {
    scaled_limit(fixed_short_p50, REFERENCE_SHORT_P50)
}

/// [`added_p50_limit`] for another set of prompts: `reference_p50` is the fixed pipeline's p50 over
/// the same prompts on the reference machine.
pub fn scaled_limit(fixed_p50: Duration, reference_p50: Duration) -> Duration {
    scaled(ADDED_P50_LIMIT, fixed_p50, reference_p50)
}

/// `limit` scaled by how much slower than the reference this machine is, never below it.
pub fn scaled(limit: Duration, fixed_p50: Duration, reference_p50: Duration) -> Duration {
    let scale = (fixed_p50.as_secs_f64() / reference_p50.as_secs_f64()).max(1.0);
    limit.mul_f64(scale)
}

/// The step providers a cleaning circuit may name: the steps this runner registers, and no
/// other tool.
pub const PROVIDERS: &[&str] = &[
    floor::JUDGE,
    floor::PREPARE,
    floor::SECRETS,
    floor::INJECTION,
    floor::ENCODED,
    floor::STATISTICAL,
    floor::NAMES,
    floor::TERMS,
    floor::PACK,
    floor::TIGHTEN,
    floor::DECIDE,
    floor::ENFORCE,
];

/// `circuit.mode` (docs/aam-plugin.md §7). The kill switch: `off` is today's fixed pipeline.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum Mode {
    /// The fixed pipeline; no circuit runs.
    #[default]
    Off,
    /// Both run, the circuit after the fixed stage, so a judgment takes both their times; the
    /// fixed pipeline's judgment is served and differences are counted. A deadline that can't tell
    /// whose slowness it was (a Claude Code hook's) fails closed, as with `On`.
    Shadow,
    /// The circuit's judgment is served.
    On,
}

impl Mode {
    pub fn parse(s: &str) -> Option<Mode> {
        match s {
            "off" => Some(Mode::Off),
            "shadow" => Some(Mode::Shadow),
            "on" => Some(Mode::On),
            _ => None,
        }
    }
}

/// The embedding's own engine failure in `am_judge` (its message, no prompt text). It refuses the
/// text, as every failure of a run does; every other one is the circuit's own.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EngineFault {
    message: String,
    circuit: bool,
}

impl EngineFault {
    pub fn new(message: impl Into<String>) -> EngineFault {
        EngineFault { message: message.into(), circuit: false }
    }

    /// The failure of a wrapped engine that is itself a circuit.
    pub fn of_circuit(message: impl Into<String>) -> EngineFault {
        EngineFault { message: message.into(), circuit: true }
    }

    pub fn message(&self) -> &str {
        &self.message
    }

    /// Whether the wrapped engine is a circuit, and the failure that circuit's.
    pub fn is_circuits(&self) -> bool {
        self.circuit
    }
}

/// Why a circuit didn't load or didn't produce a judgment. Log it by [`Self::kind`] only:
/// `Structural` and `Lint` name places in the document (for its author, `quis circuit check`),
/// and nothing here holds a value from a run.
#[derive(Clone, PartialEq, Eq)]
pub enum CircuitError {
    /// The document is over [`MAX_DOCUMENT_BYTES`].
    TooLarge,
    /// The YAML didn't parse.
    Load,
    /// Circuitry's structural checks failed.
    Structural(Vec<String>),
    /// The am lint failed: the deterministic profile or a cap.
    Lint(Vec<String>),
    /// electricity's compiler refused it.
    Compile,
    /// electricity's refusal walker refused it (outside the deterministic profile).
    Refused,
    /// The run passed its deadline and stopped at a step boundary.
    Cancelled,
    /// The run executed more than [`MAX_STEP_RUNS`] steps.
    Budget,
    /// The run failed, or recorded a failure; `step` names the effect, when one did.
    Run { step: Option<String> },
    /// The embedding's engine failed (or panicked) in `am_judge`, or gate-core panicked in a floor
    /// step's call, and the run failed with it: the engine's own error, which the embedding answers
    /// as it does without a circuit. Every other kind is the circuit's own failure.
    Engine { step: Option<String>, error: EngineFault },
    /// The run finished without a judgment at `interface.outputs.verdict`.
    Output,
    /// The run waited on something: a cleaning circuit never does (its steps are synchronous).
    Yielded,
    /// A step's own code or the VM panicked (outside the engine).
    Panic,
}

impl CircuitError {
    /// The error's kind: what logs and counters carry.
    pub fn kind(&self) -> &'static str {
        match self {
            CircuitError::TooLarge => "too_large",
            CircuitError::Load => "load",
            CircuitError::Structural(_) => "structural",
            CircuitError::Lint(_) => "lint",
            CircuitError::Compile => "compile",
            CircuitError::Refused => "refused",
            CircuitError::Cancelled => "cancelled",
            CircuitError::Budget => "budget",
            CircuitError::Run { .. } => "run",
            CircuitError::Engine { .. } => "engine",
            CircuitError::Output => "output",
            CircuitError::Yielded => "yielded",
            CircuitError::Panic => "panic",
        }
    }

    /// The effect a run failed at, if one recorded the failure (a name from the document).
    pub fn step(&self) -> Option<&str> {
        match self {
            CircuitError::Run { step } | CircuitError::Engine { step, .. } => step.as_deref(),
            _ => None,
        }
    }

    /// The problems a check found, each naming a place in the document.
    pub fn problems(&self) -> &[String] {
        match self {
            CircuitError::Structural(p) | CircuitError::Lint(p) => p,
            _ => &[],
        }
    }
}

/// The kind only, never a value.
impl std::fmt::Debug for CircuitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        write!(f, "CircuitError({})", self.kind())
    }
}

impl std::fmt::Display for CircuitError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let what = match self {
            CircuitError::TooLarge => "the circuit document is too large",
            CircuitError::Load => "the circuit is not valid YAML",
            CircuitError::Structural(_) => "the circuit fails Circuitry's structural checks",
            CircuitError::Lint(_) => "the circuit is outside the cleaning profile",
            CircuitError::Compile => "the circuit does not compile",
            CircuitError::Refused => "electricity refuses the circuit (outside the cleaning profile)",
            CircuitError::Cancelled => "the circuit run passed its deadline",
            CircuitError::Budget => "the circuit run went over its step budget",
            CircuitError::Run { .. } => "the circuit run failed",
            CircuitError::Engine { .. } => "the engine failed in a circuit step",
            CircuitError::Output => "the circuit run produced no judgment",
            CircuitError::Yielded => "the circuit run waited on something",
            CircuitError::Panic => "a circuit step panicked",
        };
        f.write_str(what)
    }
}

impl std::error::Error for CircuitError {}

/// What a circuit is: phase 1's one whole judgment (`am_judge`), or the step-by-step circuit
/// (`am_prepare` … `am_enforce` over gate-core's stages).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Kind {
    Whole,
    Steps,
}

/// The data a circuit names (`am_terms {set}`, `am_pack {pack}`, `am_tighten`/`am_decide
/// {policy}`), each name once: the configuration must define every one before quis starts.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct Names {
    pub sets: std::collections::BTreeSet<String>,
    pub packs: std::collections::BTreeSet<String>,
    pub policies: std::collections::BTreeSet<String>,
}

/// One path through a circuit's model conditions, compiled.
pub struct Path {
    /// `1--`, `01-`, … ([`paths::label`]); empty for a circuit without model conditions.
    label: String,
    /// The outcome of each model condition it reaches, by the condition's index.
    outcomes: Vec<(usize, bool)>,
    program: Program,
    /// `interface.outputs.verdict`, split into path segments.
    output: Vec<String>,
    /// What runs on it (the lint's count of the specialised document).
    shape: Shape,
    /// The steps that run on it, in order: provider and the name its data param holds (an upper
    /// bound: those under signal conditions too).
    steps: Vec<(&'static str, Option<String>)>,
    /// `<version>@sha256:<hex>`, then `#<label>` for a circuit with model conditions.
    identity: Arc<str>,
}

impl Path {
    pub fn label(&self) -> &str {
        &self.label
    }

    pub fn outcomes(&self) -> &[(usize, bool)] {
        &self.outcomes
    }

    pub fn shape(&self) -> &Shape {
        &self.shape
    }

    pub fn identity(&self) -> &Arc<str> {
        &self.identity
    }

    /// The step providers that run on this path, in order, with the data each names.
    pub fn steps(&self) -> &[(&'static str, Option<String>)] {
        &self.steps
    }
}

/// A circuit document, checked and compiled once: one program per path through its model
/// conditions ([`paths`]).
pub struct Circuit {
    sha256: String,
    version: Option<String>,
    identity: Arc<str>,
    kind: Kind,
    /// The model conditions, in document order.
    models: Vec<model::ModelExpr>,
    paths: Vec<Path>,
    names: Names,
    /// The document's effects, numbered, for `quis circuit explain` ([`explain`]).
    outline: Vec<explain::Node>,
    /// What the whole document is made of (the lint's count), for phase 1's latency estimate.
    shape: Shape,
    /// Effects at any depth, and the deepest nesting (against [`MAX_EFFECTS`], [`MAX_DEPTH`]).
    effects: usize,
    depth: usize,
    bytes: usize,
}

// The compiled programs are plain data, so one circuit is shared by every judging thread.
const _: fn() = || {
    fn shared<T: Send + Sync>() {}
    shared::<Circuit>();
};

impl Circuit {
    /// The built-in default circuit ([`SEGMENT_V1`]), compiled once per process.
    pub fn builtin() -> Arc<Circuit> {
        static BUILTIN: OnceLock<Arc<Circuit>> = OnceLock::new();
        BUILTIN
            .get_or_init(|| Arc::new(Circuit::compile(SEGMENT_V1).expect("the built-in circuit compiles")))
            .clone()
    }

    /// Check and compile a circuit document: the size cap, the pre-load check (no anchors,
    /// aliases, tags, merge keys or second documents; the node cap), the am lint (the document's
    /// shape, the deterministic profile, the floor of a step-by-step circuit, the model tests, the
    /// effect and depth caps, the conditions' budget), Circuitry's structural checks, then each path
    /// through its model conditions specialised (at most [`paths::MAX_PATHS`]) and linted again,
    /// and compiled by electricity's compiler behind its refusal walker.
    pub fn compile(text: &str) -> Result<Circuit, CircuitError> {
        Self::compile_with(text, true)
    }

    fn compile_with(text: &str, linted: bool) -> Result<Circuit, CircuitError> {
        let document = Self::load(text)?;
        // The lint first: it counts the document's nodes before anything walks them, and refuses
        // every shape electricity's own passes (structural, schema, compile) weren't measured on.
        let (lint, models) = lint::lint_with(&document, PROVIDERS);
        if linted {
            if !lint.problems.is_empty() {
                return Err(CircuitError::Lint(lint.problems));
            }
            let structural = electricity_compiler::structural_errors(&document);
            if !structural.is_empty() {
                return Err(CircuitError::Structural(structural));
            }
        }
        let specialised = match linted {
            true => paths::specialise(&document, &models).map_err(CircuitError::Lint)?,
            // Tests reach the lines behind the lint with the document as it is.
            false => vec![paths::PathDoc { outcomes: Vec::new(), document: document.clone() }],
        };
        let sha256 = hex(&Sha256::digest(text.as_bytes()));
        let version = lookup(&document, &["version"]).and_then(Value::as_str).map(str::to_string);
        let identity: Arc<str> = format!("{}@sha256:{sha256}", version.as_deref().unwrap_or("unversioned")).into();
        let mut compiled = Vec::new();
        let mut names = Names::default();
        for path in specialised {
            let label = paths::label(&path.outcomes, models.len());
            // Lint-clean by construction (only optional steps move); checked again all the same.
            let (again, _) = lint::lint_with(&path.document, PROVIDERS);
            if linted && !again.problems.is_empty() {
                return Err(CircuitError::Lint(again.problems));
            }
            let program = Self::program(&path.document)?;
            let output = lookup(&path.document, &["interface", "outputs", "verdict"])
                .and_then(|o| o.as_str().or_else(|| lookup(o, &["path"]).and_then(Value::as_str)))
                .map(|o| o.split('.').map(str::to_string).collect::<Vec<_>>())
                .ok_or_else(|| CircuitError::Lint(vec!["interface.outputs.verdict must name a path".into()]))?;
            let steps = path_steps(&path.document);
            for (provider, name) in &steps {
                let Some(name) = name.clone() else { continue };
                match *provider {
                    floor::TERMS => names.sets.insert(name),
                    floor::PACK => names.packs.insert(name),
                    _ => names.policies.insert(name),
                };
            }
            let identity = match models.is_empty() {
                true => identity.clone(),
                false => format!("{identity}#{label}").into(),
            };
            compiled.push(Path { label, outcomes: path.outcomes, program, output, shape: again.shape, steps, identity });
        }
        let kind = if lint.shape.steps > 0 { Kind::Steps } else { Kind::Whole };
        let outline = explain::outline(&document, &models);
        Ok(Circuit {
            sha256,
            version,
            identity,
            kind,
            models,
            paths: compiled,
            names,
            outline,
            shape: lint.shape,
            effects: lint.effects,
            depth: lint.depth,
            bytes: text.len(),
        })
    }

    /// The size cap, then the pre-load check ([`events::check`]: no anchors, aliases, tags, merge
    /// keys or second documents, and the node cap, on the YAML event stream, before anything is
    /// built), then electricity-yaml's loader.
    fn load(text: &str) -> Result<Value, CircuitError> {
        if text.len() > MAX_DOCUMENT_BYTES {
            return Err(CircuitError::TooLarge);
        }
        match events::check(text) {
            Ok(()) => {}
            Err(events::Refusal::Invalid) => return Err(CircuitError::Load),
            Err(events::Refusal::Problems(problems)) => return Err(CircuitError::Lint(problems)),
        }
        electricity_yaml::load_yaml(text).map_err(|_| CircuitError::Load)
    }

    /// electricity's compiler, then its own walker: every capability off (prompt, loop, use, yield,
    /// reflector, model conditions and expects, every native tool), and only our steps on top.
    fn program(document: &Value) -> Result<Program, CircuitError> {
        let program = electricity_compiler::compile_document(document, &DocumentOrigin::Generated).map_err(|_| CircuitError::Compile)?;
        if first_unsupported(&program, false, &Supported::m0(PROVIDERS)).is_some() {
            return Err(CircuitError::Refused);
        }
        Ok(program)
    }

    /// The document's SHA-256 (hex).
    pub fn sha256(&self) -> &str {
        &self.sha256
    }

    /// The document's own `version:`.
    pub fn version(&self) -> Option<&str> {
        self.version.as_deref()
    }

    /// `<version>@sha256:<hex>`: the circuit's identity. Each path's adds `#<label>` when the
    /// circuit has model conditions ([`Circuit::identity_for`]), and that is the judgment cache's.
    pub fn identity(&self) -> &Arc<str> {
        &self.identity
    }

    /// Whole (phase 1's `am_judge`) or step by step.
    pub fn kind(&self) -> Kind {
        self.kind
    }

    /// The data the circuit names, each once.
    pub fn names(&self) -> &Names {
        &self.names
    }

    /// The model conditions, in document order.
    pub fn model_conditions(&self) -> &[model::ModelExpr] {
        &self.models
    }

    /// Every path, in the order of the document's branches (then before else).
    pub fn paths(&self) -> &[Path] {
        &self.paths
    }

    /// The path a run for `target_model` and `target_endpoint` takes (each as the run holds it:
    /// [`model::target_model`], [`model::target_endpoint`]): the one whose outcomes all hold.
    pub fn path_for(&self, target_model: &str, target_endpoint: &str) -> &Path {
        let (model, endpoint) = (model::target_model(target_model), model::target_endpoint(target_endpoint));
        self.paths
            .iter()
            .find(|p| p.outcomes.iter().all(|&(i, taken)| self.models[i].eval(model, endpoint) == taken))
            .unwrap_or(&self.paths[0])
    }

    /// The path a run takes when it knows neither the model nor the endpoint (`""`, `""`): the one a
    /// mis-normalised or over-long model id gets too.
    pub fn unknown_path(&self) -> &Path {
        self.path_for("", "")
    }

    /// Why the unknown path isn't the conservative one, when it isn't: it must run every optional
    /// step any other path runs (their union: each pack, set, names step and stricter policy), so
    /// a destination or model the circuit doesn't recognise (a mis-normalised or over-long id
    /// included) never gets less than a known one.
    pub fn unknown_path_warning(&self) -> Option<String> {
        if self.paths.len() < 2 {
            return None;
        }
        let unknown = self.unknown_path();
        let optional = |p: &Path| p.steps.iter().filter(|(provider, _)| floor::OPTIONAL.contains(provider)).cloned().collect::<std::collections::BTreeSet<_>>();
        let mine = optional(unknown);
        let union: std::collections::BTreeSet<_> = self.paths.iter().filter(|p| p.label != unknown.label).flat_map(optional).collect();
        let missing = union.difference(&mine).count();
        (missing > 0).then(|| {
            format!(
                "the path for an unknown model or endpoint ({}) isn't the conservative path: it lacks {missing} optional {} another \
                 path runs, so a destination the circuit doesn't recognise gets less than a known one (give it every other path's \
                 optional steps)",
                unknown.label,
                if missing == 1 { "step" } else { "steps" }
            )
        })
    }

    /// The document's effects, numbered (`quis circuit explain`).
    pub fn outline(&self) -> &[explain::Node] {
        &self.outline
    }

    /// The numbers of the steps `path` runs, in order ([`Circuit::outline`]'s).
    pub fn path_steps(&self, path: &Path) -> Vec<String> {
        explain::path_numbers(&self.outline, &path.outcomes)
    }

    /// The identity of the path a run for these inputs takes: part of the judgment cache key, so
    /// a segment judged for one path is never served to another.
    pub fn identity_for(&self, target_model: &str, target_endpoint: &str) -> &Arc<str> {
        &self.path_for(target_model, target_endpoint).identity
    }

    /// (effects, nesting depth, document bytes): the circuit's size against the caps.
    pub fn size(&self) -> (usize, usize, usize) {
        (self.effects, self.depth, self.bytes)
    }

    /// What the whole document is made of: its effects by type and its conditions' cost.
    pub fn shape(&self) -> &Shape {
        &self.shape
    }

    /// What the circuit adds to one segment's judgment at p50 on the reference machine, estimated
    /// from its shape ([`estimate`]): phase 1's figure, for a whole-judgment circuit.
    pub fn added_estimate(&self) -> Duration {
        estimate::added(&self.shape)
    }

    /// The start-up rule for a whole-judgment circuit, quis's start and the hosted gate's load
    /// alike: the built-in shape (one judge step, no condition, no `dynamic`), its estimate
    /// ([`Circuit::added_estimate`]) within [`ADDED_P50_LIMIT`]. Never true of a step-by-step
    /// circuit, whose rule is each path's estimate ([`Circuit::estimates_for`]).
    pub fn whole_judgment_starts(&self) -> bool {
        self.kind == Kind::Whole && self.shape.is_builtin() && self.added_estimate() <= ADDED_P50_LIMIT
    }

    /// What each path adds to a 10 KB segment at its worst ([`estimate::path_added`]), with the
    /// packs and sets `data` holds; a whole-judgment circuit has phase 1's one figure. `Err`: a name
    /// the data lacks ([`Circuit::check_data`] says which).
    pub fn estimates(&self, data: &StepData) -> Result<Vec<estimate::PathEstimate>, String> {
        self.estimates_for(data, false)
    }

    /// [`Circuit::estimates`] for a policy that turns personal names on (`names_on`): its
    /// name-dense class counts too.
    pub fn estimates_for(&self, data: &StepData, names_on: bool) -> Result<Vec<estimate::PathEstimate>, String> {
        if self.kind == Kind::Whole {
            let added = self.added_estimate();
            return Ok(vec![estimate::PathEstimate { label: self.paths[0].label.clone(), added, class: "10 KB", names: false }]);
        }
        // Each named pack's counts once (`StepData::pack_size`), not once per class, step and path:
        // they replay its matching on the calibration texts, milliseconds to about 0.8 s a pack, so
        // the packs not yet counted are counted at once (`StepData::count_packs`).
        data.count_packs(&self.names.packs);
        let pack = |name: &str| data.pack_size(name);
        self.paths
            .iter()
            .map(|p| {
                let set = |name: &str| data.set_size(name);
                let (us, class, names) = estimate::path_added(&p.steps, &p.shape, pack, set, names_on)?;
                let added = Duration::from_secs_f64(us / 1e6);
                Ok(estimate::PathEstimate { label: p.label.clone(), added, class: estimate::CLASSES[class], names })
            })
            .collect()
    }

    /// [`Circuit::estimates_for`] on every class: each path's label and what it is charged on each
    /// class (`None`: a name-dense class with names on, where `names_on` is false), the figures the
    /// estimate's worst is taken over. `Err`: a whole-judgment circuit (phase 1's one figure has no
    /// classes), or a name the data lacks.
    pub fn estimates_by_class(&self, data: &StepData, names_on: bool) -> Result<Vec<(String, estimate::ClassCharges)>, String> {
        if self.kind == Kind::Whole {
            return Err("a whole-judgment circuit is estimated as a whole".into());
        }
        data.count_packs(&self.names.packs);
        let pack = |name: &str| data.pack_size(name);
        self.paths
            .iter()
            .map(|p| {
                let set = |name: &str| data.set_size(name);
                let (by_class, _) = estimate::path_by_class(&p.steps, &p.shape, pack, set, names_on)?;
                Ok((p.label.clone(), by_class))
            })
            .collect()
    }

    /// What each set and pack the circuit names adds at most on a 10 KB segment full of its own
    /// words (v2 with that one list or pack), which the estimate doesn't charge
    /// ([`estimate::dense_set_us`], [`estimate::dense_pack_us`]): `quis circuit explain`'s line for
    /// each. Sets first, then packs, each by name. `Err`: a name the data lacks.
    pub fn dense_lines(&self, data: &StepData, names_on: bool) -> Result<Vec<estimate::DenseLine>, String> {
        let mut out = Vec::new();
        for name in &self.names.sets {
            let set = data.set(name).ok_or_else(|| format!("no term set {name}"))?;
            let shortest = set.terms().iter().map(|t| t.value.len()).min().unwrap_or(1);
            let us = estimate::dense_set_us(set.terms().len(), shortest, names_on);
            out.push(estimate::DenseLine { set: true, name: name.clone(), added: Duration::from_secs_f64(us / 1e6) });
        }
        data.count_packs(&self.names.packs);
        for name in &self.names.packs {
            let size = data.pack_size(name).ok_or_else(|| format!("no rule pack {name}"))?;
            let us = estimate::dense_pack_us(size, names_on);
            out.push(estimate::DenseLine { set: false, name: name.clone(), added: Duration::from_secs_f64(us / 1e6) });
        }
        Ok(out)
    }

    /// Whether `data` defines every name the circuit uses, and every stricter policy it names is
    /// at least as strict as each of `bases` (the policies it could tighten:
    /// [`gate_core::Policy::at_least_as_strict_as`]). Problems name the data by its configured name
    /// and a policy by its id, never a term's value or a rule's pattern.
    pub fn check_data(&self, data: &StepData, bases: &[&gate_core::Policy]) -> Vec<String> {
        let mut out = Vec::new();
        let missing = |what: &str, name: &str| format!("the circuit names the {what} {name}, which the configuration doesn't define");
        for name in &self.names.sets {
            if data.set(name).is_none() {
                out.push(missing("term set", name));
            }
        }
        for name in &self.names.packs {
            if data.pack(name).is_none() {
                out.push(missing("rule pack", name));
            }
        }
        for name in &self.names.policies {
            match data.policy(name) {
                None => out.push(missing("stricter policy", name)),
                Some(stricter) => {
                    for base in bases {
                        if let Err(why) = stricter.at_least_as_strict_as(base) {
                            out.push(format!("the stricter policy {name} is not at least as strict as {}: {why}", base.id));
                        }
                    }
                }
            }
        }
        out
    }

    /// The effect whose value holds the output: the path segment before `value`.
    pub fn output_step(&self) -> Option<&str> {
        let output = &self.paths[0].output;
        let at = output.iter().position(|s| s == "value")?;
        at.checked_sub(1).map(|i| output[i].as_str())
    }

    /// Judge `segment` with this circuit, on the path its target model and endpoint take, `host`
    /// answering its `am_judge` steps: the judgment at the circuit's output, and the final shadow
    /// state. A run that passes `deadline` stops at its next step. A panic in the VM or a step's own
    /// code is a [`CircuitError::Panic`], one in the engine (the host's, or a floor step's
    /// gate-core call) a [`CircuitError::Engine`]; nothing outlives the run.
    pub fn run<H: Host + 'static>(&self, segment: Segment, host: H, deadline: Instant) -> Result<(H::Judgment, Value), CircuitError> {
        static NONE: OnceLock<Arc<StepData>> = OnceLock::new();
        run::execute(self, segment, host, NONE.get_or_init(Default::default), deadline)
    }

    /// [`Circuit::run`] with the packs, term sets and stricter policies its steps name.
    pub fn run_with<H: Host + 'static>(&self, segment: Segment, host: H, data: &Arc<StepData>, deadline: Instant) -> Result<(H::Judgment, Value), CircuitError> {
        run::execute(self, segment, host, data, deadline)
    }
}

/// The steps of a document at any depth, in order: provider and the name its data param holds.
fn path_steps(document: &Value) -> Vec<(&'static str, Option<String>)> {
    fn walk(list: &[Value], out: &mut Vec<(&'static str, Option<String>)>) {
        for effect in list {
            if lookup(effect, &["type"]).and_then(Value::as_str) == Some("tool") {
                let Some(provider) = lookup(effect, &["provider"]).and_then(Value::as_str) else { continue };
                let Some(p) = PROVIDERS.iter().find(|p| **p == provider) else { continue };
                let name = floor::data_param(p).and_then(|(key, _)| lookup(effect, &["params", key])).and_then(Value::as_str).map(str::to_string);
                out.push((p, name));
            }
            for key in ["then", "else", "effects"] {
                if let Some(l) = lookup(effect, &[key]).and_then(Value::as_list) {
                    walk(l, out);
                }
            }
        }
    }
    let mut out = Vec::new();
    walk(lookup(document, &["effects"]).and_then(Value::as_list).unwrap_or_default(), &mut out);
    out
}

fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

fn lookup<'a>(v: &'a Value, path: &[impl AsRef<str>]) -> Option<&'a Value> {
    path.iter().try_fold(v, |v, k| v.as_dict()?.get(&Value::from(k.as_ref())))
}

/// The lines of defence behind the lint, for tests only (this crate's, and feature `testing` for
/// aam-core's): production code has no way around the lint.
#[cfg(any(test, feature = "testing"))]
#[doc(hidden)]
pub mod testing {
    use super::*;

    /// Compile without the am lint, so tests can reach the lines of defence behind it.
    pub fn compile_unlinted(text: &str) -> Result<Circuit, CircuitError> {
        Circuit::compile_with(text, false)
    }

    pub use super::run::{first_error, run_vm, strings_in, Ran};

    /// The lint's entry points, for tests that probe them directly.
    pub mod lint {
        pub use crate::lint::{condition_cost, lint};
    }

    /// A value at `path` in a state.
    pub fn lookup<'a>(v: &'a Value, path: &[&str]) -> Option<&'a Value> {
        super::lookup(v, path)
    }

    /// A segment whose text holds this and a step's provider (`…engine-panic:am_secrets`) makes
    /// that step's gate-core call panic: the engine's panic, as gate-core's own would be.
    pub const ENGINE_PANIC: &str = "am-circuit-testing:engine-panic:";
    /// The same, in the step's own code around its gate-core call: the circuit's panic.
    pub const STEP_PANIC: &str = "am-circuit-testing:step-panic:";

    /// Panic (a fixed message, never the text) when `segment` asks for one at `marker` `provider`.
    pub(crate) fn panic_if_asked(segment: &crate::Segment, marker: &str, provider: &str) {
        let asked = segment.text.match_indices(marker).any(|(at, _)| segment.text[at + marker.len()..].starts_with(provider));
        if asked {
            panic!("a test panic in {provider}");
        }
    }
}
#[cfg(test)]
mod tests;
