//! The judgment cache (docs/aam-plugin.md §5) and what may change a judgment: the stage's
//! identity (a circuit's `<version>@sha256:<hex>`) is part of the key, and an engine error is
//! never cached across requests — a circuit can fail for a reason that passes (its deadline).

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use aam_core::engine::{Action, EngineError, Judgment, Policy, Stage};
use aam_core::providers::transform_request;
use aam_core::{Endpoint, Engine, EngineConfig, Outcome, Pipeline, PipelineConfig, Role};
use serde_json::json;

/// Allows everything and counts its calls; fails while `failing` is set; reports `identity`.
#[derive(Clone, Default)]
struct Probe {
    calls: Arc<AtomicUsize>,
    failing: Arc<Mutex<bool>>,
    identity: Arc<Mutex<Option<Arc<str>>>>,
}

impl Stage for Probe {
    fn judge(&self, text: &str, _: Role, policy: &Policy) -> Result<Judgment, EngineError> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        if *self.failing.lock().unwrap() {
            return Err(EngineError::new("circuit cancelled"));
        }
        Ok(Judgment {
            action: Action::Allow,
            signals: Vec::new(),
            output: text.into(),
            map: BTreeMap::new(),
            policy_id: policy.id.clone(),
            members: Default::default(),
            own_words: Default::default(),
            policy_version: policy.version.clone(),
        })
    }

    fn identity(&self) -> Option<Arc<str>> {
        self.identity.lock().unwrap().clone()
    }
}

fn pipeline(probe: &Probe) -> Pipeline {
    let engine = Engine::with_stages(&EngineConfig::default(), Box::new(probe.clone())).unwrap();
    Pipeline::new(engine, PipelineConfig::default())
}

fn request(p: &Pipeline) -> Outcome {
    let mut body = json!({"model": "m", "messages": [{"role": "user", "content": "hello there"}]});
    transform_request(Endpoint::AnthropicMessages, &mut body, p)
}

#[test]
fn the_cache_key_includes_the_stage_identity() {
    let probe = Probe::default();
    *probe.identity.lock().unwrap() = Some("am.segment/1@sha256:aaaa".into());
    let p = pipeline(&probe);
    assert!(matches!(request(&p), Outcome::Forward { .. }));
    let first = probe.calls.load(Ordering::SeqCst);
    assert!(first >= 1);
    // The same text again: a cache hit.
    request(&p);
    assert_eq!(probe.calls.load(Ordering::SeqCst), first);
    // Another circuit judges it afresh.
    *probe.identity.lock().unwrap() = Some("am.segment/2@sha256:bbbb".into());
    request(&p);
    assert_eq!(probe.calls.load(Ordering::SeqCst), first + 1);
    assert_eq!(p.engine().stage_identity().as_deref(), Some("am.segment/2@sha256:bbbb"));
}

#[test]
fn an_engine_error_is_never_cached_across_requests() {
    let probe = Probe::default();
    *probe.failing.lock().unwrap() = true;
    let p = pipeline(&probe);
    match request(&p) {
        Outcome::Reject { signals } => assert_eq!(signals, vec!["engine.error".to_string()]),
        Outcome::Forward { .. } => panic!("an engine error must not forward"),
    }
    // Within the request, the segment was judged once, whatever the passes.
    assert_eq!(probe.calls.load(Ordering::SeqCst), 1);
    assert_eq!(p.stats().engine_errors, 1);
    assert_eq!(p.cache_len(), 0, "no error in the session's cache");
    // The next request asks again, and the error has passed.
    *probe.failing.lock().unwrap() = false;
    assert!(matches!(request(&p), Outcome::Forward { .. }));
    assert_eq!(probe.calls.load(Ordering::SeqCst), 2);
    assert_eq!(p.stats().engine_errors, 1);
}

/// Judges for a model and an endpoint: records what it was given, and names its path by them.
#[derive(Clone, Default)]
struct Routed {
    seen: Arc<Mutex<Vec<(String, String, bool)>>>,
    policies: Arc<Mutex<Option<Arc<aam_core::engine::Policies>>>>,
}

impl Stage for Routed {
    fn judge(&self, _: &str, _: Role, _: &Policy) -> Result<Judgment, EngineError> {
        panic!("the pipeline judges for the request's model and endpoint (judge_for)")
    }

    fn judge_for(&self, text: &str, role: Role, policy: &Arc<Policy>, target_model: &str, target_endpoint: &str) -> Result<Judgment, EngineError> {
        // The policy reaches the stage shared, never cloned.
        let shared = self.policies.lock().unwrap().as_ref().is_some_and(|p| Arc::ptr_eq(p.policy_arc(role), policy));
        self.seen.lock().unwrap().push((target_model.to_string(), target_endpoint.to_string(), shared));
        Ok(Judgment {
            action: Action::Allow,
            signals: Vec::new(),
            output: text.into(),
            map: BTreeMap::new(),
            policy_id: policy.id.clone(),
            members: Default::default(),
            own_words: Default::default(),
            policy_version: policy.version.clone(),
        })
    }

    fn identity_for(&self, target_model: &str, target_endpoint: &str) -> Option<Arc<str>> {
        Some(format!("r/1@sha256:cccc#{}{}", u8::from(target_endpoint == "local"), u8::from(target_model.starts_with("local/"))).into())
    }
}

#[test]
fn a_judgment_is_for_its_requests_model_and_endpoint_and_cached_by_its_path() {
    let routed = Routed::default();
    let engine = Engine::with_stages(&EngineConfig::default(), Box::new(routed.clone())).unwrap();
    *routed.policies.lock().unwrap() = Some(engine.policies());
    let p = Pipeline::new(engine, PipelineConfig::default());
    let send = |model: &str, endpoint: &str| {
        let mut body = json!({"model": model, "messages": [{"role": "user", "content": "hello there"}]});
        aam_core::providers::transform_request_to(Endpoint::AnthropicMessages, &mut body, &p, endpoint).0
    };
    assert!(matches!(send("claude-sonnet-5-5", "anthropic"), Outcome::Forward { .. }));
    // The model as hybrid mode names it (the endpoint's provider, unless the model names one).
    assert_eq!(routed.seen.lock().unwrap().as_slice(), [("anthropic/claude-sonnet-5-5".to_string(), "anthropic".to_string(), true)]);
    // The same text for another model on the same path: a cache hit.
    send("claude-opus-5-5", "anthropic");
    assert_eq!(routed.seen.lock().unwrap().len(), 1);
    // Another path judges it afresh: by the model, and by the endpoint.
    send("local/llama", "anthropic");
    assert_eq!(routed.seen.lock().unwrap().len(), 2);
    send("local/llama", "local");
    assert_eq!(routed.seen.lock().unwrap().last().cloned(), Some(("local/llama".to_string(), "local".to_string(), true)));
    assert_eq!(routed.seen.lock().unwrap().len(), 3);
    // A standalone judgment says both, or neither.
    p.judge_text_at("a fresh text", Role::Document, Some("openai/gpt-5".into()), "openai");
    assert_eq!(routed.seen.lock().unwrap().last().cloned(), Some(("openai/gpt-5".to_string(), "openai".to_string(), true)));
    p.judge_text("another fresh text", Role::User);
    assert_eq!(routed.seen.lock().unwrap().last().cloned(), Some((String::new(), String::new(), true)));
}

#[test]
fn a_stage_without_routing_judges_as_before() {
    // judge_for's default calls judge; identity_for's, identity.
    let probe = Probe::default();
    *probe.identity.lock().unwrap() = Some("am.segment/1@sha256:aaaa".into());
    let policy = Arc::new(gate_core::builtin_policy("aam.user").unwrap());
    let j = probe.judge_for("hi", Role::User, &policy, "openai/gpt-5", "openai").unwrap();
    assert_eq!((j.output.as_str(), probe.calls.load(Ordering::SeqCst)), ("hi", 1));
    assert_eq!(probe.identity_for("openai/gpt-5", "local").as_deref(), Some("am.segment/1@sha256:aaaa"));
}
