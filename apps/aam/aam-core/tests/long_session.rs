//! Text already judged is never judged again (decided 2026-11-15): a long
//! Codex-shaped conversation (OpenAI Responses), re-sent whole on every turn as Codex does, in
//! hybrid mode. A second turn sends only its new texts to the hosted gate, through a standalone
//! pipeline and through the session store `quis proxy` keeps, with their default budgets.

mod common;

use std::collections::BTreeMap;
use std::sync::atomic::{AtomicUsize, Ordering};
use std::sync::{Arc, Mutex};

use aam_core::engine::Action;
use aam_core::hosted::{HostedError, HostedGate, HostedItem, HostedVerdict};
use aam_core::providers::transform_request;
use aam_core::sessions::{SessionKey, SessionStore, StoreLimits};
use aam_core::{Endpoint, Engine, EngineConfig, Outcome, Pipeline, PipelineConfig};
use common::Fake;
use serde_json::{json, Value};

/// Allows everything; counts calls and items.
#[derive(Default)]
struct Counting {
    calls: AtomicUsize,
    items: Mutex<Vec<String>>,
}

impl HostedGate for Counting {
    fn judge(&self, items: &[HostedItem]) -> Vec<Result<HostedVerdict, HostedError>> {
        self.calls.fetch_add(1, Ordering::SeqCst);
        self.items.lock().unwrap().extend(items.iter().map(|i| i.prompt.clone()));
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
                    judging_version: None,
                })
            })
            .collect()
    }
}

impl Counting {
    fn items(&self) -> Vec<String> {
        self.items.lock().unwrap().clone()
    }
}

fn hybrid_engine(gate: &Arc<Counting>) -> Engine {
    let calls = Arc::new(AtomicUsize::new(0));
    Engine::with_stages(&EngineConfig::default(), Box::new(Fake { calls })).unwrap().with_hosted(gate.clone(), false)
}

/// A filler of `n` bytes, distinct per `seed` (a command's output, a file read).
fn filler(seed: usize, n: usize) -> String {
    let line = format!("line {seed}: the quick brown fox jumps over the lazy dog; build ok in {} ms\n", seed % 97);
    line.repeat(n / line.len() + 1)[..n].to_string()
}

/// A Codex conversation (Responses `input`) holding about `bytes` of judged text: user turns,
/// shell calls and their outputs of about 4 KB (some with a secret), assistant replies. Returns the
/// input and how many texts the hosted gate sees once (each user turn and each output).
pub fn codex_conversation(bytes: usize) -> (Vec<Value>, usize) {
    let mut input = Vec::new();
    let (mut size, mut judged) = (0, 0);
    let mut i = 0;
    while size < bytes {
        let prompt = format!("Turn {i}: look at src/module_{i}.rs and fix the failing test");
        let mut output = filler(i, 4096);
        if i % 7 == 3 {
            output.push_str(&format!("\nlet key = \"sk-test-CANARY-{i}abcdef\";\n"));
        }
        size += prompt.len() + output.len();
        judged += 2;
        input.push(json!({"type": "message", "role": "user", "content": [{"type": "input_text", "text": prompt}]}));
        input.push(json!({"type": "function_call", "call_id": format!("call_{i}"), "name": "shell",
            "arguments": json!({"command": ["cat", format!("src/module_{i}.rs")]}).to_string()}));
        input.push(json!({"type": "function_call_output", "call_id": format!("call_{i}"), "output": output}));
        input.push(json!({"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": format!("Read module {i}.")}]}));
        i += 1;
    }
    (input, judged)
}

fn body(input: &[Value]) -> Value {
    json!({"model": "gpt-5.6-sol", "instructions": "You are Codex.", "input": input, "stream": true})
}

fn send(p: &Pipeline, input: &[Value]) {
    let mut b = body(input);
    match transform_request(Endpoint::OpenAiResponses, &mut b, p) {
        Outcome::Forward { .. } => {}
        Outcome::Reject { signals } => panic!("rejected: {signals:?}"),
    }
    assert!(!b.to_string().contains("sk-test-CANARY-"), "a secret went out raw");
}

/// The second turn of `input`: a reply, a new prompt and a new command output.
fn second_turn(input: &[Value]) -> Vec<Value> {
    let mut next = input.to_vec();
    next.push(json!({"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "Fixed."}]}));
    next.push(json!({"type": "message", "role": "user", "content": [{"type": "input_text", "text": "Now run the whole suite"}]}));
    next.push(json!({"type": "function_call", "call_id": "call_n", "name": "shell", "arguments": "{\"command\":[\"cargo\",\"test\"]}"}));
    next.push(json!({"type": "function_call_output", "call_id": "call_n", "output": "all 2,412 tests passed"}));
    next
}

/// Judge `input`, then its second turn; return the items of each, and the calls of the first.
fn two_turns(p: &Pipeline, gate: &Counting, input: &[Value]) -> (usize, usize, Vec<String>) {
    send(p, input);
    let first = gate.items().len();
    let first_calls = gate.calls.load(Ordering::SeqCst);
    send(p, &second_turn(input));
    (first, first_calls, gate.items()[first..].to_vec())
}

const NEW: [&str; 2] = ["Now run the whole suite", "all 2,412 tests passed"];

#[test]
fn a_long_codex_conversation_is_judged_once_by_a_pipeline() {
    for mb in [5, 20] {
        let gate = Arc::new(Counting::default());
        let p = Pipeline::new(hybrid_engine(&gate), PipelineConfig::default());
        let (input, judged) = codex_conversation(mb << 20);
        let started = std::time::Instant::now();
        let (first, calls, second) = two_turns(&p, &gate, &input);
        if std::env::var_os("JCACHE_MEASURE").is_some() {
            eprintln!(
                "{mb} MB: first turn {first} items in {calls} calls; second turn {} items in {} calls; both {} ms",
                second.len(),
                gate.calls.load(Ordering::SeqCst) - calls,
                started.elapsed().as_millis()
            );
        }
        assert_eq!(first, judged, "{mb} MB: each text once in the first turn");
        assert_eq!(calls, 1, "{mb} MB: the first turn in one call");
        assert_eq!(second, NEW, "{mb} MB: the second turn sends only its new texts");
    }
}

#[test]
fn a_long_codex_conversation_is_judged_once_in_the_proxys_session_store() {
    for mb in [5, 20] {
        let gate = Arc::new(Counting::default());
        let template = Pipeline::new(hybrid_engine(&gate), PipelineConfig::default());
        let store = SessionStore::new(template, StoreLimits::default());
        let key = SessionKey::new("local", "019a0000-0000-7000-8000-000000000002");
        let (input, judged) = codex_conversation(mb << 20);
        let session = store.session(&key);
        send(&session, &input);
        let first = gate.items().len();
        assert_eq!(first, judged, "{mb} MB");
        // The store is looked up again for each request, as the proxy does.
        send(&store.session(&key), &second_turn(&input));
        assert_eq!(gate.items()[first..].to_vec(), NEW, "{mb} MB: only the new texts");
        assert_eq!(store.store_stats().caches_trimmed, 0);
    }
}

/// Room for about `texts` hybrid texts (one entry each: the merged judgment).
fn budget_for(texts: usize) -> usize {
    texts * aam_core::pipeline::ENTRY_BYTES + 100
}

fn documents(p: &Pipeline, texts: &[String], model: Option<&str>) {
    for t in texts {
        match p.judge_text_for(t, aam_core::Role::Document, model.map(str::to_string)) {
            aam_core::pipeline::Standalone::Passed { .. } => {}
            aam_core::pipeline::Standalone::Rejected { signals } => panic!("rejected: {signals:?}"),
        }
    }
}

#[test]
fn a_full_cache_lets_the_least_recently_used_go_never_everything() {
    let gate = Arc::new(Counting::default());
    let p = Pipeline::new(hybrid_engine(&gate), PipelineConfig { cache_bytes: budget_for(100), ..PipelineConfig::default() });
    let texts: Vec<String> = (0..150).map(|i| format!("text {i}: {}", "x".repeat(100))).collect();
    let model = Some("openai/gpt-5");
    documents(&p, &texts[..100], model);
    documents(&p, &texts[..1], model); // text 0 is now the most recently used
    documents(&p, &texts[100..], model); // 50 new: texts 1..=50 go, the least recently used
    assert_eq!(gate.items().len(), 150);
    assert!(p.cache_bytes() <= budget_for(100));
    documents(&p, &texts[..1], model);
    documents(&p, &texts[51..], model);
    assert_eq!(gate.items().len(), 150, "the rest are all still there");
    documents(&p, &texts[1..2], model);
    assert_eq!(gate.items().len(), 151, "the least recently used went");
}

#[test]
fn one_request_larger_than_the_cache_judges_each_text_once() {
    let gate = Arc::new(Counting::default());
    let p = Pipeline::new(hybrid_engine(&gate), PipelineConfig { cache_bytes: budget_for(5), ..PipelineConfig::default() });
    let (input, judged) = codex_conversation(200 * 1024);
    send(&p, &input);
    assert_eq!(gate.items().len(), judged);
    assert_eq!(gate.calls.load(Ordering::SeqCst), 1, "one call, whatever the cache holds");
}

#[test]
fn another_target_model_or_terms_revision_judges_again() {
    let gate = Arc::new(Counting::default());
    let engine = Arc::new(hybrid_engine(&gate));
    let p = Pipeline::shared(engine.clone(), Arc::new(PipelineConfig::default()));
    let text = ["alpha".to_string()];
    documents(&p, &text, Some("openai/gpt-5"));
    documents(&p, &text, Some("openai/gpt-5"));
    assert_eq!(gate.items().len(), 1);
    documents(&p, &text, Some("anthropic/claude-opus-5-5"));
    documents(&p, &text, None);
    assert_eq!(gate.items().len(), 3, "each target model once");
    documents(&p, &text, Some("openai/gpt-5"));
    assert_eq!(gate.items().len(), 3, "the first is still cached");
    // The same term list under a new version changes nothing; a changed one judges again.
    assert!(engine.apply_synced_terms(1, vec![aam_core::engine::CustomTerm { value: "Acme Orbital".into(), category: "ORG".into() }]).unwrap());
    documents(&p, &text, Some("openai/gpt-5"));
    assert_eq!(gate.items().len(), 4);
    assert!(!engine.apply_synced_terms(2, vec![aam_core::engine::CustomTerm { value: "Acme Orbital".into(), category: "ORG".into() }]).unwrap());
    documents(&p, &text, Some("openai/gpt-5"));
    assert_eq!(gate.items().len(), 4);
}

#[test]
fn a_hosted_failure_is_never_cached() {
    struct Flaky(Mutex<bool>, AtomicUsize);
    impl HostedGate for Flaky {
        fn judge(&self, items: &[HostedItem]) -> Vec<Result<HostedVerdict, HostedError>> {
            self.1.fetch_add(1, Ordering::SeqCst);
            let fail = *self.0.lock().unwrap();
            items.iter().map(|i| if fail { Err(HostedError::Unavailable) } else { Counting::default().judge(std::slice::from_ref(i)).remove(0) }).collect()
        }
    }
    let gate = Arc::new(Flaky(Mutex::new(true), AtomicUsize::new(0)));
    let calls = Arc::new(AtomicUsize::new(0));
    let engine = Engine::with_stages(&EngineConfig::default(), Box::new(Fake { calls })).unwrap().with_hosted(gate.clone(), false);
    let p = Pipeline::new(engine, PipelineConfig::default());
    assert!(matches!(p.judge_text("alpha", aam_core::Role::User), aam_core::pipeline::Standalone::Rejected { .. }));
    *gate.0.lock().unwrap() = false;
    assert!(matches!(p.judge_text("alpha", aam_core::Role::User), aam_core::pipeline::Standalone::Passed { .. }));
    assert!(matches!(p.judge_text("alpha", aam_core::Role::User), aam_core::pipeline::Standalone::Passed { .. }));
    assert_eq!(gate.1.load(Ordering::SeqCst), 2, "asked again after the failure, then cached");
}

#[test]
fn over_the_session_cap_the_least_recently_used_judgments_go_never_everything() {
    // A cache budget past the session's cap: the cap is what evicts.
    let cap = 64 * 1024;
    let (p, calls) = common::pipeline_with(PipelineConfig { session_bytes: cap, cache_bytes: 4 * cap, ..PipelineConfig::default() });
    let texts: Vec<String> = (0..1000).map(|i| format!("text {i}")).collect();
    let full = cap / aam_core::pipeline::ENTRY_BYTES;
    for (i, t) in texts.iter().enumerate() {
        p.judge_text(t, aam_core::Role::Document);
        assert!(p.approx_bytes() <= cap, "{}", p.approx_bytes());
        // Once full, it stays nearly full: only the oldest go.
        assert!(i < full || p.cache_len() >= full * 3 / 4, "after {i}: {} of {full}", p.cache_len());
    }
    assert_eq!(p.stats().sessions_reset, 0);
    let before = calls.load(Ordering::SeqCst);
    for t in &texts[990..] {
        p.judge_text(t, aam_core::Role::Document);
    }
    assert_eq!(calls.load(Ordering::SeqCst), before, "the newest are still cached");
}

/// `n` tool outputs the engine leaves unchanged, one Responses request.
fn outputs(n: usize) -> Vec<Value> {
    (0..n).map(|i| json!({"type": "function_call_output", "call_id": format!("c{i}"), "output": format!("output {i}: all good")})).collect()
}

#[test]
fn past_the_budget_a_resent_conversation_re_judges_only_its_overflow_locally() {
    // Room for 50 judgments; a conversation of 100 texts (2x the budget), re-sent.
    let room = 50;
    let (p, calls) = common::pipeline_with(PipelineConfig { cache_bytes: room * aam_core::pipeline::ENTRY_BYTES, ..PipelineConfig::default() });
    let input = outputs(100);
    send(&p, &input);
    assert_eq!(calls.load(Ordering::SeqCst), 100);
    for turn in [2, 3] {
        let before = calls.load(Ordering::SeqCst);
        send(&p, &input);
        assert_eq!(calls.load(Ordering::SeqCst) - before, 100 - room, "turn {turn}");
    }
}

#[test]
fn past_the_budget_a_resent_conversation_re_judges_only_its_overflow_in_hybrid_mode() {
    let room = 50;
    let gate = Arc::new(Counting::default());
    let local = Arc::new(AtomicUsize::new(0));
    let engine = Engine::with_stages(&EngineConfig::default(), Box::new(Fake { calls: local.clone() })).unwrap().with_hosted(gate.clone(), false);
    let p = Pipeline::new(engine, PipelineConfig { cache_bytes: room * aam_core::pipeline::ENTRY_BYTES, ..PipelineConfig::default() });
    let input = outputs(100);
    send(&p, &input);
    assert_eq!(gate.items().len(), 100);
    for turn in [2, 3] {
        let (items, judged) = (gate.items().len(), local.load(Ordering::SeqCst));
        send(&p, &input);
        assert_eq!(gate.items().len() - items, 100 - room, "turn {turn}: hosted");
        assert_eq!(local.load(Ordering::SeqCst) - judged, 100 - room, "turn {turn}: local");
    }
}

#[test]
fn under_open_a_hosted_failure_is_asked_again_and_its_verdict_applied() {
    // The gate fails on the first request, then rejects: the second asks again and withholds.
    struct Recovering(Mutex<bool>, AtomicUsize);
    impl HostedGate for Recovering {
        fn judge(&self, items: &[HostedItem]) -> Vec<Result<HostedVerdict, HostedError>> {
            self.1.fetch_add(items.len(), Ordering::SeqCst);
            let fail = *self.0.lock().unwrap();
            items
                .iter()
                .map(|i| {
                    if fail {
                        return Err(HostedError::Unavailable);
                    }
                    Ok(HostedVerdict {
                        action: Action::Reject,
                        signals: vec![aam_core::hosted::HostedSignal { name: "pattern.ward.wire".into(), span: None }],
                        output_prompt: None,
                        map: BTreeMap::new(),
                        policy_id: i.policy_id.clone(),
                        policy_version: "1".into(),
                        terms_version: 0,
                        rule_pack: None,
                        judging_version: None,
                    })
                })
                .collect()
        }
    }
    let gate = Arc::new(Recovering(Mutex::new(true), AtomicUsize::new(0)));
    let calls = Arc::new(AtomicUsize::new(0));
    let engine = Engine::with_stages(&EngineConfig::default(), Box::new(Fake { calls })).unwrap().with_hosted(gate.clone(), false);
    let p = Pipeline::new(engine, PipelineConfig { fail_mode: aam_core::pipeline::FailMode::Open, ..PipelineConfig::default() });
    let text = "plain text the gate will reject";
    let sent = |p: &Pipeline| {
        let mut b = json!({"model": "m", "input": [{"type": "function_call_output", "call_id": "c", "output": text}]});
        assert!(matches!(transform_request(Endpoint::OpenAiResponses, &mut b, p), Outcome::Forward { .. }));
        b["input"][0]["output"].clone()
    };
    assert_eq!(sent(&p), json!(text), "under open, the local verdict goes");
    *gate.0.lock().unwrap() = false;
    let asked = gate.1.load(Ordering::SeqCst);
    assert_eq!(sent(&p), json!(aam_core::pipeline::WITHHELD), "asked again, and the reject applies");
    assert_eq!(gate.1.load(Ordering::SeqCst) - asked, 1);
}

#[test]
fn closed_mode_sends_nothing_after_a_sync_failure_cached_or_not() {
    for cache_bytes in [0, aam_core::pipeline::DEFAULT_CACHE_BYTES] {
        let gate = Arc::new(Counting::default());
        let calls = Arc::new(AtomicUsize::new(0));
        let engine = Arc::new(Engine::with_stages(&EngineConfig::default(), Box::new(Fake { calls })).unwrap().with_hosted(gate.clone(), true));
        engine.apply_synced_terms(1, vec![aam_core::engine::CustomTerm { value: "Kestrel".into(), category: "PROJECT".into() }]).unwrap();
        let p = Pipeline::shared(engine.clone(), Arc::new(PipelineConfig { cache_bytes, ..PipelineConfig::default() }));
        let request = || {
            let mut b = json!({"model": "m", "input": [
                {"type": "function_call_output", "call_id": "c", "output": "the Kestrel notes"},
                {"type": "message", "role": "user", "content": [{"type": "input_text", "text": "go on"}]}]});
            transform_request(Endpoint::OpenAiResponses, &mut b, &p)
        };
        assert!(matches!(request(), Outcome::Forward { .. }), "cache {cache_bytes}");
        engine.sync_failed(HostedError::Unavailable);
        match request() {
            Outcome::Reject { signals } => assert_eq!(signals, vec!["hosted.unavailable".to_string()], "cache {cache_bytes}"),
            Outcome::Forward { .. } => panic!("cache {cache_bytes}: sent while the terms are not synced"),
        }
    }
}
