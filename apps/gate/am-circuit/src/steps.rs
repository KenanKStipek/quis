//! The step-by-step circuit's native steps (docs/aam-plugin.md §5). Each `am_*` step
//! is one stage of gate-core's pipeline ([`gate_core::Judging`]) on the run's one judgment in
//! progress, which the run's context owns (`Judging<'static>`: the segment and its policy shared as
//! `Arc`s, never copied, nothing borrowed). The shadow state holds the handle `p` for it, signal
//! names and actions, never text.
//!
//! gate-core's state machine refuses every other order ([`gate_core::StageError`]): a stage before
//! `am_prepare`, a floor stage twice (`am_prepare` included), the decision before every floor check,
//! a stage after it, enforcement before it, a pack under an id already added or selected with other
//! content. Each fails the step, so the run fails closed, behind the lint.

use std::cell::Cell;
use std::collections::BTreeMap;
use std::sync::Arc;

use electricity_value::{Dict, Value};
use gate_core::{CompiledTerms, Floor, Input, Judging, Policy, RulePack, StageError};

use crate::floor::{self, data_name_ok};

/// The handle of the run's judgment in progress.
pub(crate) const JUDGMENT: &str = "p";

/// The packs, term sets and stricter policies a circuit may name, each under its configured name,
/// compiled once (quis: from config.yaml when it starts; the hosted gate: from its snapshot).
#[derive(Default)]
pub struct StepData {
    sets: BTreeMap<String, Arc<CompiledTerms>>,
    packs: BTreeMap<String, Arc<RulePack>>,
    /// Each pack's and set's charge's counts, counted once, when first asked for
    /// ([`StepData::pack_size`], [`StepData::set_size`]).
    sizes: BTreeMap<String, Arc<std::sync::OnceLock<crate::estimate::PackSize>>>,
    set_sizes: BTreeMap<String, Arc<std::sync::OnceLock<crate::estimate::SetSize>>>,
    policies: BTreeMap<String, Arc<Policy>>,
}

impl StepData {
    /// A term set under `name` (`[a-z0-9][a-z0-9._-]{0,63}`, never `default`: that set is the
    /// floor's own, the policy's terms).
    pub fn add_set(&mut self, name: &str, terms: Arc<CompiledTerms>) -> Result<(), String> {
        if !data_name_ok(name) || name == "default" {
            return Err(format!("term set name {name:?} must be [a-z0-9][a-z0-9._-], at most 64 bytes, and not default"));
        }
        self.sets.insert(name.to_string(), terms);
        self.set_sizes.insert(name.to_string(), Arc::default());
        Ok(())
    }

    /// A rule pack under `name`. Refused when another configured pack has its id: a pack runs once
    /// per segment by id, so the second would be skipped or refused at run time (gate-core's
    /// `PackConflict`), and the circuit would protect less than its text says.
    pub fn add_pack(&mut self, name: &str, pack: Arc<RulePack>) -> Result<(), String> {
        if !data_name_ok(name) || name == "selected" {
            return Err(format!("rule pack name {name:?} must be [a-z0-9][a-z0-9._-], at most 64 bytes, and not selected"));
        }
        if let Some((other, _)) = self.packs.iter().find(|(n, p)| n.as_str() != name && p.id() == pack.id()) {
            return Err(format!("rule packs {other} and {name} have the same id; each pack runs once per segment, by id"));
        }
        self.packs.insert(name.to_string(), pack);
        self.sizes.insert(name.to_string(), Arc::default());
        Ok(())
    }

    /// A stricter policy under `name` (checked against the base policies with
    /// [`Policy::at_least_as_strict_as`] by [`crate::Circuit::check_data`]).
    pub fn add_policy(&mut self, name: &str, policy: Arc<Policy>) {
        self.policies.insert(name.to_string(), policy);
    }

    /// The hosted gate's selected pack against the configured ones: a configured pack under the
    /// selected pack's id with other content is refused (the same pack is allowed: naming it runs
    /// nothing again).
    pub fn check_selected(&self, selected: &RulePack) -> Result<(), String> {
        match self.packs.iter().find(|(_, p)| p.id() == selected.id() && p.content_sha256() != selected.content_sha256()) {
            Some((name, _)) => Err(format!("rule pack {name} has the selected pack's id with other content")),
            None => Ok(()),
        }
    }

    pub fn set(&self, name: &str) -> Option<&Arc<CompiledTerms>> {
        self.sets.get(name)
    }

    pub fn pack(&self, name: &str) -> Option<&Arc<RulePack>> {
        self.packs.get(name)
    }

    /// What the estimate charges the set `name` by ([`crate::estimate::set_size`]), and the pack
    /// `name` by ([`crate::estimate::pack_size`]), counted the first time it is asked for (off the
    /// request path: the pack's counts replay its matching on the calibration texts, milliseconds).
    pub fn set_size(&self, name: &str) -> Option<crate::estimate::SetSize> {
        let set = self.sets.get(name)?;
        Some(*self.set_sizes.get(name)?.get_or_init(|| crate::estimate::set_size(set.terms())))
    }

    pub fn pack_size(&self, name: &str) -> Option<crate::estimate::PackSize> {
        let pack = self.packs.get(name)?;
        Some(*self.sizes.get(name)?.get_or_init(|| crate::estimate::pack_size(pack)))
    }

    /// Counts the packs `names` that aren't counted yet at once, on up to the machine's cores, as
    /// [`StepData::pack_size`] would one at a time (quis's start counts every pack a circuit names:
    /// up to about 0.8 s each). Each count replays its own pack's matchers, with its own caches, on
    /// the shared calibration texts, so the counts are the same either way.
    pub fn count_packs<'a>(&self, names: impl IntoIterator<Item = &'a String>) {
        use std::sync::atomic::{AtomicUsize, Ordering};
        let todo: Vec<_> = names.into_iter().filter_map(|n| Some((self.packs.get(n)?, self.sizes.get(n)?))).filter(|(_, size)| size.get().is_none()).collect();
        if todo.len() < 2 {
            return;
        }
        let workers = std::thread::available_parallelism().map_or(1, |n| n.get()).min(todo.len());
        let next = AtomicUsize::new(0);
        std::thread::scope(|scope| {
            for _ in 0..workers {
                scope.spawn(|| {
                    while let Some((pack, size)) = todo.get(next.fetch_add(1, Ordering::Relaxed)) {
                        size.get_or_init(|| crate::estimate::pack_size(pack));
                    }
                });
            }
        });
    }

    pub fn policy(&self, name: &str) -> Option<&Arc<Policy>> {
        self.policies.get(name)
    }
}

/// One run's step state: the judgment in progress, until `am_enforce` takes it.
#[derive(Default)]
pub(crate) struct StepState {
    pub judging: Option<Judging<'static>>,
}

/// What a step wrote, and the verdict `am_enforce` made.
pub(crate) enum Wrote {
    Value(Value),
    Verdict(gate_core::Verdict),
}

pub(crate) fn dict(entries: Vec<(&str, Value)>) -> Value {
    let mut d = Dict::new();
    for (k, v) in entries {
        d.insert(Value::from(k), v);
    }
    Value::Dict(d)
}

/// Why a stage call failed, by kind, for the step's error (no text of the run).
pub(crate) fn stage_kind(e: StageError) -> &'static str {
    match e {
        StageError::Again(_) => "a floor step ran twice",
        StageError::BeforeSecrets => "before am_secrets",
        StageError::FloorMissing(_) => "a floor step is missing",
        StageError::Decided => "after the decision",
        StageError::NotDecided => "before the decision",
        StageError::PackConflict => "another pack with this id was already added or selected",
    }
}

/// The gate-core call a step makes: the engine's, as in the fixed pipeline. `in_engine` is set
/// while it runs, so a panic that unwinds out of it is the engine's error, which the embedding answers
/// as it answers a panic of the fixed pipeline; a panic in the step's own code around it is the
/// circuit's.
fn engine<T>(in_engine: &Cell<bool>, segment: &crate::Segment, provider: &str, call: impl FnOnce() -> T) -> T {
    in_engine.set(true);
    #[cfg(any(test, feature = "testing"))]
    crate::testing::panic_if_asked(segment, crate::testing::ENGINE_PANIC, provider);
    #[cfg(not(any(test, feature = "testing")))]
    let _ = (segment, provider);
    let out = call();
    in_engine.set(false);
    out
}

/// Run step `provider` on the run's judgment. `names(…)` makes a step's `{signals}` value (each
/// name once, checked; the caller's shadow rules); `name` reads a step's data param. Each gate-core
/// call goes through [`engine`], with `in_engine`.
pub(crate) fn execute(
    provider: &str,
    params: &Value,
    state: &mut StepState,
    segment: &crate::Segment,
    data: &StepData,
    signals: &dyn Fn(Vec<&str>) -> Result<Value, &'static str>,
    in_engine: &Cell<bool>,
) -> Result<Wrote, String> {
    #[cfg(any(test, feature = "testing"))]
    crate::testing::panic_if_asked(segment, crate::testing::STEP_PANIC, provider);
    let staged = |e: StageError| format!("out of order ({})", stage_kind(e));
    let name = |key: &str| params.as_dict().and_then(|d| d.get(&Value::from(key))).and_then(Value::as_str).filter(|n| data_name_ok(n));
    if provider == floor::PREPARE {
        match state.judging.as_mut() {
            // A second am_prepare can't replace the judgment in progress: Again(Prepare).
            Some(j) => engine(in_engine, segment, provider, || j.prepare()).map_err(staged)?,
            None => {
                let own_terms = segment.own_terms().map(|t| Input::Shared(t.clone()));
                let selected = segment.selected().map(|p| Input::Shared(p.clone()));
                let j = engine(in_engine, segment, provider, || {
                    let mut j = Judging::new(Input::Shared(segment.text.clone()), Input::Shared(segment.policy.clone()), own_terms, selected);
                    j.prepare().map(|()| j)
                });
                state.judging = Some(j.map_err(staged)?);
            }
        }
        return Ok(Wrote::Value(dict(vec![("judgment", Value::from(JUDGMENT))])));
    }
    if provider == floor::ENFORCE {
        let j = state.judging.take().ok_or("no judgment in progress")?;
        return engine(in_engine, segment, provider, || j.enforce()).map(Wrote::Verdict).map_err(staged);
    }
    let j = state.judging.as_mut().ok_or("no judgment in progress")?;
    let found = |j: &Judging<'static>, f: Floor| signals(j.found(f)).map_err(str::to_string);
    let value = match provider {
        floor::SECRETS => {
            engine(in_engine, segment, provider, || j.secrets()).map_err(staged)?;
            dict(vec![("signals", found(j, Floor::Secrets)?)])
        }
        floor::INJECTION => {
            engine(in_engine, segment, provider, || j.injection()).map_err(staged)?;
            dict(vec![("signals", found(j, Floor::Injection)?)])
        }
        floor::ENCODED => {
            engine(in_engine, segment, provider, || j.encoded()).map_err(staged)?;
            dict(vec![("signals", found(j, Floor::Encoded)?)])
        }
        floor::STATISTICAL => {
            engine(in_engine, segment, provider, || j.statistical()).map_err(staged)?;
            dict(vec![("signals", found(j, Floor::Statistical)?)])
        }
        floor::NAMES => {
            engine(in_engine, segment, provider, || j.names()).map_err(staged)?;
            dict(vec![])
        }
        floor::TERMS => {
            let set_name = name("set").ok_or("param 'set' is not a configured name")?;
            let set = data.set(set_name).ok_or("not a configured term set")?;
            let added = engine(in_engine, segment, provider, || j.terms(set_name, set)).map_err(staged)?;
            // A term match's signal: gate-core's `sensitive::CUSTOM_TERM_SIGNAL`.
            let names = if added > 0 { vec!["sensitive.custom_term"] } else { Vec::new() };
            dict(vec![("signals", signals(names)?)])
        }
        floor::PACK => {
            let pack = data.pack(name("pack").ok_or("param 'pack' is not a configured name")?).ok_or("not a configured rule pack")?;
            let found = engine(in_engine, segment, provider, || j.pack(pack)).map_err(staged)?;
            dict(vec![("signals", signals(found.iter().map(String::as_str).collect())?)])
        }
        floor::TIGHTEN => {
            let policy = data.policy(name("policy").ok_or("param 'policy' is not a configured name")?).ok_or("not a configured stricter policy")?;
            engine(in_engine, segment, provider, || j.tighten(Input::Shared(policy.clone()))).map_err(staged)?;
            dict(vec![])
        }
        floor::DECIDE => {
            let stricter = match params.as_dict().is_some_and(|d| d.contains_key(&Value::from("policy"))) {
                true => Some(data.policy(name("policy").ok_or("param 'policy' is not a configured name")?).ok_or("not a configured stricter policy")?),
                false => None,
            };
            let action = engine(in_engine, segment, provider, || j.decide(stricter.map(|p| Input::Shared(p.clone())))).map_err(staged)?;
            dict(vec![("action", Value::from(crate::run::action_name(action)))])
        }
        _ => return Err("not a step".into()),
    };
    Ok(Wrote::Value(value))
}
