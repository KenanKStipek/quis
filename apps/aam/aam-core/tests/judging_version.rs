//! The hosted gate's judging version (`ProcessResult.judging_version`): a merged judgment is kept
//! under the version its verdicts carry and looked up under the last one seen for its policy and
//! target model, taken once per request. A gate whose rules change mid-process re-judges from the
//! next request, once; a gate without the field behaves as before; a text whose pieces disagree is
//! not kept. Through the Anthropic walker and the pipeline, against a gate in memory.

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use aam_core::engine::Action;
use aam_core::hosted::{HostedError, HostedGate, HostedItem, HostedVerdict};
use aam_core::providers::transform_request;
use aam_core::{Endpoint, Engine, EngineConfig, Outcome, Pipeline, PipelineConfig};
use common::Fake;
use serde_json::json;

/// Allows everything, each verdict carrying `version` (or, with `alternate`, `jv1-0` and `jv1-1`
/// in turn); records every prompt.
#[derive(Default)]
struct Versioned {
    version: Mutex<Option<String>>,
    alternate: Mutex<bool>,
    n: AtomicUsize,
    prompts: Mutex<Vec<(String, Option<String>)>>,
    calls: AtomicUsize,
}

impl Versioned {
    fn set(&self, version: Option<&str>) {
        *self.version.lock().unwrap() = version.map(str::to_string);
    }
    fn prompts(&self) -> Vec<String> {
        self.prompts.lock().unwrap().iter().map(|(p, _)| p.clone()).collect()
    }
}

impl HostedGate for Versioned {
    fn judge(&self, items: &[HostedItem]) -> Vec<Result<HostedVerdict, HostedError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        items
            .iter()
            .map(|item| {
                self.prompts.lock().unwrap().push((item.prompt.clone(), item.target_model.clone()));
                let version = match *self.alternate.lock().unwrap() {
                    true => Some(format!("jv1-{}", self.n.fetch_add(1, Ordering::SeqCst) % 2)),
                    false => self.version.lock().unwrap().clone(),
                };
                Ok(HostedVerdict {
                    action: Action::Allow,
                    signals: vec![],
                    output_prompt: Some(item.prompt.clone()),
                    map: BTreeMap::new(),
                    policy_id: item.policy_id.clone(),
                    policy_version: "1".into(),
                    terms_version: 0,
                    rule_pack: None,
                    judging_version: version,
                })
            })
            .collect()
    }
}

fn pipeline(gate: &Arc<Versioned>) -> Pipeline {
    let calls = Arc::new(AtomicUsize::new(0));
    let engine = Engine::with_stages(&EngineConfig::default(), Box::new(Fake { calls })).unwrap().with_hosted(gate.clone(), false);
    Pipeline::new(engine, PipelineConfig::default())
}

/// One Anthropic request to `model` whose user turns are `turns`, in order.
fn send(p: &Pipeline, model: &str, turns: &[&str]) {
    let messages: Vec<_> = turns.iter().map(|t| json!({"role": "user", "content": t})).collect();
    let mut body = json!({"model": model, "max_tokens": 16, "messages": messages});
    match transform_request(Endpoint::AnthropicMessages, &mut body, p) {
        Outcome::Forward { .. } => {}
        Outcome::Reject { signals } => panic!("rejected: {signals:?}"),
    }
}

const OPUS: &str = "claude-opus-5-5";

#[test]
fn a_new_version_re_judges_from_the_next_request_once() {
    let gate = Arc::new(Versioned::default());
    gate.set(Some("jv1-a"));
    let p = pipeline(&gate);
    send(&p, OPUS, &["alpha"]);
    gate.set(Some("jv1-b")); // the gate's rules change mid-process
    send(&p, OPUS, &["alpha", "beta"]); // alpha is keyed by jv1-a still: reused; beta says jv1-b
    assert_eq!(gate.prompts(), ["alpha", "beta"]);
    send(&p, OPUS, &["alpha", "beta", "gamma"]); // from now on the key is jv1-b
    assert_eq!(gate.prompts(), ["alpha", "beta", "alpha", "gamma"]);
    send(&p, OPUS, &["alpha", "beta", "gamma"]);
    assert_eq!(gate.prompts(), ["alpha", "beta", "alpha", "gamma"]);
    assert_eq!(gate.calls.load(Ordering::SeqCst), 3);
}

#[test]
fn a_gate_without_the_field_behaves_as_before() {
    let gate = Arc::new(Versioned::default());
    let p = pipeline(&gate);
    send(&p, OPUS, &["alpha"]);
    send(&p, OPUS, &["alpha", "beta"]);
    send(&p, OPUS, &["alpha", "beta", "gamma"]);
    assert_eq!(gate.prompts(), ["alpha", "beta", "gamma"]);
}

#[test]
fn a_gate_that_starts_sending_the_field_re_judges_once() {
    let gate = Arc::new(Versioned::default());
    let p = pipeline(&gate);
    send(&p, OPUS, &["alpha"]);
    gate.set(Some("jv1-a"));
    send(&p, OPUS, &["alpha", "beta"]);
    send(&p, OPUS, &["alpha", "beta"]);
    assert_eq!(gate.prompts(), ["alpha", "beta", "alpha"]);
}

#[test]
fn the_last_value_is_per_target_model() {
    let gate = Arc::new(Versioned::default());
    gate.set(Some("jv1-a"));
    let p = pipeline(&gate);
    send(&p, OPUS, &["alpha"]);
    send(&p, "claude-sonnet-5-5", &["alpha"]);
    gate.set(Some("jv1-b"));
    send(&p, "claude-sonnet-5-5", &["alpha", "beta"]); // sonnet learns jv1-b
    send(&p, OPUS, &["alpha"]); // opus still keys by jv1-a: reused
    assert_eq!(gate.prompts(), ["alpha", "alpha", "beta"]);
    send(&p, "claude-sonnet-5-5", &["alpha", "beta"]); // sonnet: alpha again
    assert_eq!(gate.prompts(), ["alpha", "alpha", "beta", "alpha"]);
}

#[test]
fn a_text_whose_pieces_carry_different_versions_is_not_kept() {
    let gate = Arc::new(Versioned::default());
    *gate.alternate.lock().unwrap() = true;
    let p = pipeline(&gate);
    let long = format!("{}end", "word ".repeat(12_000)); // more than one piece
    send(&p, OPUS, &[&long]);
    let first = gate.prompts().len();
    assert!(first > 1, "{first}");
    send(&p, OPUS, &[&long]);
    assert_eq!(gate.prompts().len(), first * 2);
}

#[test]
fn the_engine_keeps_the_last_version_per_policy_and_target_model() {
    let gate = Arc::new(Versioned::default());
    gate.set(Some("jv1-a"));
    let p = pipeline(&gate);
    send(&p, OPUS, &["alpha"]);
    let seen = p.engine().judging_versions();
    assert_eq!(seen.get("aam.user", Some("anthropic/claude-opus-5-5")), Some("jv1-a"));
    assert_eq!(seen.get("aam.document", Some("anthropic/claude-opus-5-5")), None);
    assert_eq!(seen.get("aam.user", None), None);
    // A later verdict without the field, from a gate that sends them (an answer never judged
    // under its rules): not kept, and the last version stays.
    gate.set(None);
    send(&p, OPUS, &["alpha", "beta"]);
    assert_eq!(p.engine().judging_versions().get("aam.user", Some("anthropic/claude-opus-5-5")), Some("jv1-a"));
    send(&p, OPUS, &["alpha", "beta"]);
    assert_eq!(gate.prompts(), ["alpha", "beta", "beta"], "beta was not kept; alpha still keyed by jv1-a");
}

#[test]
fn what_was_kept_before_the_gate_sent_versions_is_not_reused_once_it_does() {
    let gate = Arc::new(Versioned::default());
    let p = pipeline(&gate);
    send(&p, OPUS, &["alpha"]); // a gate without the field: kept under none
    gate.set(Some("jv1-a"));
    send(&p, "claude-sonnet-5-5", &["beta"]); // the gate now sends versions (another pair)
    send(&p, OPUS, &["alpha"]); // opus has no version yet: not the entry kept under none
    assert_eq!(gate.prompts(), ["alpha", "beta", "alpha"]);
}

#[test]
fn the_engine_keeps_at_most_max_judging_keys_pairs_the_one_noted_longest_ago_first_out() {
    use aam_core::engine::{MAX_JUDGING_KEYS, UNKNOWN_JUDGING_VERSION};
    let gate = Arc::new(Versioned::default());
    let p = pipeline(&gate);
    let engine = p.engine();
    let v = |s: &str| Some(Arc::<str>::from(s));
    assert!(engine.note_judging_version("aam.user", Some("model-0"), v("jv1-first")));
    assert!(engine.note_judging_version("aam.user", Some("model-1"), v("jv1-second")));
    for i in 2..MAX_JUDGING_KEYS {
        engine.note_judging_version("aam.user", Some(&format!("model-{i}")), v("jv1-x"));
    }
    engine.note_judging_version("aam.user", Some("model-0"), v("jv1-first")); // noted again: the newest
    engine.note_judging_version("aam.user", Some("model-new"), v("jv1-y")); // one past the bound
    let seen = engine.judging_versions();
    assert_eq!(seen.get("aam.user", Some("model-1")), None, "the one noted longest ago");
    assert_eq!(seen.get("aam.user", Some("model-0")), Some("jv1-first"));
    assert_eq!(seen.get("aam.user", Some("model-2")), Some("jv1-x"));
    assert_eq!(seen.get("aam.user", Some("model-new")), Some("jv1-y"));
    assert_eq!(seen.key_part("aam.user", Some("model-1")), Some(UNKNOWN_JUDGING_VERSION));
    assert_eq!(seen.get("aam.user", None), None);
    // A version-less verdict on this versioned gate changes nothing.
    assert!(!engine.note_judging_version("aam.user", Some("model-0"), None));
    assert_eq!(engine.judging_versions().get("aam.user", Some("model-0")), Some("jv1-first"));
}

/// Allows everything; only `alpha`'s verdict carries a version (a call mixing a judged answer and
/// one that was never judged).
struct OnlyAlpha;

impl HostedGate for OnlyAlpha {
    fn judge(&self, items: &[HostedItem]) -> Vec<Result<HostedVerdict, HostedError>> {
        items
            .iter()
            .map(|item| {
                Ok(HostedVerdict {
                    action: Action::Allow,
                    signals: vec![],
                    output_prompt: Some(item.prompt.clone()),
                    map: BTreeMap::new(),
                    policy_id: item.policy_id.clone(),
                    policy_version: "1".into(),
                    terms_version: 0,
                    rule_pack: None,
                    judging_version: (item.prompt == "alpha").then(|| "jv1-a".to_string()),
                })
            })
            .collect()
    }
}

#[test]
fn nothing_version_less_is_kept_from_a_call_that_versions_another_in_any_order() {
    for order in [["alpha", "beta"], ["beta", "alpha"]] {
        let calls = Arc::new(AtomicUsize::new(0));
        let engine = Engine::with_stages(&EngineConfig::default(), Box::new(Fake { calls })).unwrap().with_hosted(Arc::new(OnlyAlpha), false);
        let p = Pipeline::new(engine, PipelineConfig::default());
        send(&p, OPUS, &order);
        // The local judgments of both texts went on to the hosted gate (kept as merged only): alpha's
        // merged judgment is the one entry.
        assert_eq!(p.cache_len(), 1, "{order:?}");
    }
}
