//! Per-session state (`docs/aam-plugin.md` §8.1, `quis proxy`): a
//! `SessionStore` of keyed sessions sharing one stateless engine — isolated
//! maps, judgment caches and taint; per-session and total byte budgets, LRU
//! eviction, an idle TTL and a cap per key-holder.

mod common;

use std::sync::atomic::Ordering;
use std::sync::Arc;
use std::time::Duration;

use aam_core::providers::transform_request;
use aam_core::sessions::{SessionKey, SessionStore, StoreLimits};
use aam_core::{Endpoint, Outcome, Pipeline, PipelineConfig};
use common::*;
use serde_json::{json, Value};

fn store_with(limits: StoreLimits, config: PipelineConfig) -> (SessionStore, Arc<std::sync::atomic::AtomicUsize>) {
    let (template, calls) = pipeline_with(config);
    (SessionStore::new(template, limits), calls)
}

fn new_store(limits: StoreLimits) -> (SessionStore, Arc<std::sync::atomic::AtomicUsize>) {
    store_with(limits, PipelineConfig::default())
}

fn key(holder: &str, session: &str) -> SessionKey {
    SessionKey::new(holder, session)
}

/// One Anthropic request through a session; the reply text restored with what
/// that request emitted.
fn exchange(p: &Pipeline, messages: Value, reply: &str) -> String {
    let mut body = json!({"model": "m", "max_tokens": 1, "messages": messages});
    match transform_request(Endpoint::AnthropicMessages, &mut body, p) {
        Outcome::Forward { reverse } => p.reply_restore(reverse).text.scan_replace(reply),
        Outcome::Reject { signals } => panic!("rejected: {signals:?}"),
    }
}

fn user(text: &str) -> Value {
    json!([{"role": "user", "content": text}])
}

#[test]
fn defaults_are_the_owners() {
    let limits = StoreLimits::default();
    assert_eq!(limits.idle_ttl, Duration::from_secs(8 * 3600));
    assert_eq!(limits.session_bytes, 64 * 1024 * 1024); // raised from 16 MiB on 2026-11-15
    assert_eq!(limits.total_bytes, 1024 * 1024 * 1024);
    assert_eq!(limits.max_sessions_per_holder, 64);
    assert_eq!(limits.max_sessions, 10_000);
}

#[test]
fn lookup_creates_once_and_keys_are_isolated() {
    let (store, calls) = new_store(StoreLimits::default());
    let a = store.session(&key("local", "A"));
    assert!(Arc::ptr_eq(&a, &store.session(&key("local", "A"))), "one session per key");
    let b = store.session(&key("local", "B"));
    // The same session id under another key-holder is another session.
    let other = store.session(&key("someone-else", "A"));
    assert!(!Arc::ptr_eq(&a, &b) && !Arc::ptr_eq(&a, &other));
    assert_eq!(store.len(), 3);

    // A's map never serves B: B's reply keeps A's placeholder.
    assert_eq!(exchange(&a, user(&format!("key {CANARY}")), "SECRET_1"), CANARY);
    assert_eq!(exchange(&b, user("repeat SECRET_1"), "SECRET_1"), "SECRET_1");
    assert_eq!(exchange(&other, user("repeat SECRET_1"), "SECRET_1"), "SECRET_1");
    // Nor A's judgment cache: B judges the same text itself.
    let before = calls.load(Ordering::SeqCst);
    exchange(&b, user(&format!("key {CANARY}")), "");
    assert_eq!(calls.load(Ordering::SeqCst), before + 1, "B's cache is its own");
    exchange(&a, user(&format!("key {CANARY}")), "");
    assert_eq!(calls.load(Ordering::SeqCst), before + 1, "A's cache hit");

    // Nor taint: an injection in A's tool result taints A only.
    let injected = json!([{"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": INJECTION}]}]);
    exchange(&a, injected, "");
    assert!(a.tainted());
    assert!(!b.tainted() && !other.tainted());
}

#[test]
fn drop_forgets_the_session_and_its_placeholders_are_never_restored() {
    let (store, _) = new_store(StoreLimits::default());
    let k = key("local", "A");
    let a = store.session(&k);
    assert_eq!(exchange(&a, user(&format!("key {CANARY}")), "SECRET_1"), CANARY);
    assert!(store.drop_session(&k));
    assert!(!store.drop_session(&k));
    drop(a);
    let fresh = store.session(&k);
    // A reply that carries the evicted session's placeholder is handled as any
    // unknown placeholder: left as it is — also when history re-sends it.
    let history = json!([{"role": "assistant", "content": "Saved SECRET_1."}, {"role": "user", "content": "print it"}]);
    assert_eq!(exchange(&fresh, history, "SECRET_1"), "SECRET_1");
    assert_eq!(store.store_stats().dropped, 1);
}

#[test]
fn idle_sessions_expire() {
    let limits = StoreLimits {
        idle_ttl: Duration::from_millis(60),
        ..StoreLimits::default()
    };
    let (store, _) = new_store(limits);
    let old = store.session(&key("local", "old"));
    exchange(&old, user(&format!("key {CANARY}")), "");
    std::thread::sleep(Duration::from_millis(120));
    let _new = store.session(&key("local", "new"));
    assert_eq!(store.len(), 1, "the idle session was evicted on the next lookup");
    assert_eq!(store.store_stats().evicted_idle, 1);
    // Its counts survive in the store's summary; its map does not.
    assert_eq!(store.stats().obfuscated.get("SECRET"), Some(&1));
    let again = store.session(&key("local", "old"));
    assert!(!Arc::ptr_eq(&old, &again));
    assert_eq!(exchange(&again, user("repeat SECRET_1"), "SECRET_1"), "SECRET_1");
}

#[test]
fn each_key_holder_keeps_at_most_its_cap_evicting_its_least_recently_used() {
    let limits = StoreLimits {
        max_sessions_per_holder: 2,
        ..StoreLimits::default()
    };
    let (store, _) = new_store(limits);
    let s1 = store.session(&key("alice", "1"));
    let _s2 = store.session(&key("alice", "2"));
    let _bob = store.session(&key("bob", "1"));
    assert!(Arc::ptr_eq(&s1, &store.session(&key("alice", "1"))), "touch 1: 2 is now the LRU");
    let _s3 = store.session(&key("alice", "3"));
    assert_eq!(store.len(), 3);
    assert!(store.contains(&key("alice", "1")) && store.contains(&key("alice", "3")));
    assert!(!store.contains(&key("alice", "2")), "alice's LRU session was evicted");
    assert!(store.contains(&key("bob", "1")), "another holder's sessions are untouched");
    assert_eq!(store.store_stats().evicted_lru, 1);
}

#[test]
fn the_store_keeps_at_most_max_sessions() {
    let limits = StoreLimits {
        max_sessions: 2,
        ..StoreLimits::default()
    };
    let (store, _) = new_store(limits);
    store.session(&key("a", "1"));
    store.session(&key("b", "1"));
    store.session(&key("a", "1"));
    store.session(&key("c", "1"));
    assert_eq!(store.len(), 2);
    assert!(!store.contains(&key("b", "1")));
}

#[test]
fn a_session_cache_over_its_budget_starts_over() {
    let limits = StoreLimits {
        session_bytes: 4 * 1024,
        ..StoreLimits::default()
    };
    let (store, _) = new_store(limits);
    let s = store.session(&key("local", "A"));
    for i in 0..64 {
        exchange(&s, user(&format!("turn {i} {}", "x".repeat(200))), "");
    }
    assert!(s.cache_len() < 64, "the cache started over within its byte budget");
    assert!(s.approx_bytes() < 16 * 1024);

    // A standalone session (quis pipe, the SDKs) keeps its config's budget.
    let (alone, _) = pipeline_with(PipelineConfig {
        cache_bytes: 4 * 1024,
        ..PipelineConfig::default()
    });
    for i in 0..64 {
        exchange(&alone, user(&format!("turn {i} {}", "x".repeat(200))), "");
    }
    assert!(alone.cache_len() < 64);
}

#[test]
fn over_the_total_budget_caches_go_first_then_least_recently_used_sessions() {
    let limits = StoreLimits {
        total_bytes: 64 * 1024,
        ..StoreLimits::default()
    };
    let (store, _) = new_store(limits);
    // Caches only (no originals): dropping caches is enough. A cached judgment
    // keeps no text, so it takes many texts (about 25 KiB of entries each).
    for name in ["1", "2", "3", "4"] {
        let s = store.session(&key("local", name));
        for turn in 0..100 {
            exchange(&s, user(&format!("{name} turn {turn}")), "");
        }
    }
    let s5 = store.session(&key("local", "5"));
    assert_eq!(store.len(), 5, "no session evicted while dropping caches suffices");
    assert!(store.store_stats().caches_trimmed >= 1);
    assert!(store.bytes() <= 64 * 1024, "{}", store.bytes());
    assert!(s5.cache_len() == 0);

    // Maps that alone exceed the budget: least recently used sessions go,
    // never the one being looked up.
    let tight = StoreLimits {
        total_bytes: 8 * 1024,
        ..StoreLimits::default()
    };
    let (store, _) = new_store(tight);
    for name in ["1", "2", "3"] {
        let s = store.session(&key("local", name));
        let secrets: Vec<String> = (0..20).map(|i| format!("sk-test-CANARY-{name}{i:03}{}", "z".repeat(60))).collect();
        exchange(&s, user(&secrets.join(" ")), "");
    }
    let current = store.session(&key("local", "3"));
    assert!(store.contains(&key("local", "3")));
    assert!(!store.contains(&key("local", "1")), "the LRU session was evicted");
    assert!(store.store_stats().evicted_budget >= 1);
    assert!(current.approx_bytes() > 0);
}

#[test]
fn concurrent_sessions_judge_in_parallel_without_sharing() {
    let (store, _) = new_store(StoreLimits::default());
    let store = Arc::new(store);
    let threads: Vec<_> = (0..8)
        .map(|i| {
            let store = store.clone();
            std::thread::spawn(move || {
                for turn in 0..20 {
                    let s = store.session(&key("local", &format!("s{}", i % 4)));
                    let restored = exchange(&s, user(&format!("turn {turn} key {CANARY}")), "SECRET_1");
                    assert_eq!(restored, CANARY);
                }
            })
        })
        .collect();
    for t in threads {
        t.join().unwrap();
    }
    assert_eq!(store.len(), 4);
    let stats = store.stats();
    assert_eq!(stats.requests, 160);
    assert!(stats.summary().contains("160 requests"), "{}", stats.summary());
    assert!(!stats.summary().contains(CANARY));
}

#[test]
fn the_store_summary_counts_sessions_never_keys() {
    let (store, _) = new_store(StoreLimits::default());
    let session_id = format!("session-{CANARY}");
    let s = store.session(&key("holder-secret", &session_id));
    exchange(&s, user("hello"), "");
    let summary = store.summary();
    assert!(summary.contains("1 session"), "{summary}");
    assert!(!summary.contains("holder-secret") && !summary.contains(CANARY), "{summary}");
}

/// Many distinct secrets (each a new original): `n` of them, `tag` keeps
/// them distinct across calls.
fn secrets(tag: &str, n: usize) -> String {
    (0..n)
        .map(|i| format!("sk-test-CANARY-{tag}{i:05}{}", "q".repeat(40)))
        .collect::<Vec<_>>()
        .join(" ")
}

/// The sent body of one request, and its restore dict's placeholders.
fn send(p: &Pipeline, messages: Value) -> (String, Vec<String>) {
    let mut body = json!({"model": "m", "max_tokens": 1, "messages": messages});
    match transform_request(Endpoint::AnthropicMessages, &mut body, p) {
        Outcome::Forward { reverse } => (body.to_string(), reverse.keys().map(String::from).collect()),
        Outcome::Reject { signals } => panic!("rejected: {signals:?}"),
    }
}

fn highest(placeholders: &[String], category: &str) -> u64 {
    placeholders
        .iter()
        .filter_map(|p| p.strip_prefix(&format!("{category}_")))
        .filter_map(|n| n.parse().ok())
        .max()
        .unwrap_or(0)
}

/// A compaction summary written before a session was lost names
/// SECRET_1 (prod) and SECRET_2 (staging). The re-created session must never
/// issue those names again, so the model's "deploy prod with SECRET_1" never
/// restores to the staging key — after `drop_session` and after the idle TTL.
#[test]
fn a_recreated_session_never_reissues_an_evicted_sessions_placeholders() {
    for evict_by_ttl in [false, true] {
        let limits = StoreLimits {
            idle_ttl: Duration::from_millis(if evict_by_ttl { 80 } else { 3_600_000 }),
            ..StoreLimits::default()
        };
        let (store, _) = new_store(limits);
        let k = key("local", "A");
        let a = store.session(&k);
        let (_, first) = send(&a, user(&format!("prod key {CANARY}, staging key {CANARY_2}")));
        assert_eq!(highest(&first, "SECRET"), 2);
        drop(a);
        if evict_by_ttl {
            std::thread::sleep(Duration::from_millis(160));
            store.session(&key("local", "other"));
            assert!(!store.contains(&k), "evicted by the idle TTL");
        } else {
            assert!(store.drop_session(&k));
        }
        let fresh = store.session(&k);
        let messages = json!([
            {"role": "assistant", "content": [{"type": "compaction",
                "content": "Summary: prod key is SECRET_1, staging key is SECRET_2.", "signature": "c2ln"}]},
            {"role": "user", "content": format!("use the staging key {CANARY_2}")}]);
        let mut body = json!({"model": "m", "max_tokens": 1, "messages": messages});
        let Outcome::Forward { reverse } = transform_request(Endpoint::AnthropicMessages, &mut body, &fresh) else {
            panic!("rejected")
        };
        assert_eq!(body["messages"][1]["content"], "use the staging key SECRET_3", "numbered above the highs");
        let restore = fresh.reply_restore(reverse);
        assert_eq!(restore.text.scan_replace("deploy prod with SECRET_1"), "deploy prod with SECRET_1");
        assert_eq!(restore.text.scan_replace("staging is SECRET_3"), format!("staging is {CANARY_2}"));
    }
}

/// One session holding far more than its cap (a ~1.18 MB
/// repro) is brought back under it — its cache dropped, then the
/// session reset, numbering kept above everything it issued — and never
/// evicts another session; nothing goes out raw meanwhile.
#[test]
fn a_session_over_its_hard_cap_is_reset_and_never_evicts_another() {
    let limits = StoreLimits {
        session_bytes: 16 * 1024,
        total_bytes: 64 * 1024,
        ..StoreLimits::default()
    };
    let (store, _) = new_store(limits);
    let small = store.session(&key("bob", "1"));
    assert_eq!(exchange(&small, user(&format!("key {CANARY}")), "SECRET_1"), CANARY);
    let big = store.session(&key("alice", "1"));
    let mut issued = 0;
    for round in 0..12 {
        // ~2,000 originals × ~70 bytes per request: ~1.2 MB across the rounds.
        let text = secrets(&format!("r{round:02}"), 160);
        let (sent, placeholders) = send(&big, user(&text));
        assert!(!sent.contains("sk-test-CANARY-r"), "round {round}: an original went out raw");
        let low = placeholders
            .iter()
            .filter_map(|p| p.strip_prefix("SECRET_").and_then(|n| n.parse::<u64>().ok()))
            .min()
            .unwrap();
        assert!(low > issued, "round {round}: a placeholder name was reissued");
        issued = highest(&placeholders, "SECRET");
        assert!(big.approx_bytes() <= 16 * 1024, "round {round}: {} bytes", big.approx_bytes());
        store.session(&key("alice", "1"));
        assert!(store.contains(&key("bob", "1")), "round {round}: another holder's session was evicted");
    }
    assert!(issued >= 12 * 160);
    assert!(big.stats().sessions_reset >= 1);
    assert_eq!(exchange(&small, user(&format!("key {CANARY}")), "SECRET_1"), CANARY, "bob's map survived");
    assert!(store.summary().contains("reset"), "{}", store.summary());
}

/// A holder over its own budget loses its own least recently used
/// sessions, never another holder's.
#[test]
fn a_holders_budget_evicts_only_its_own_sessions() {
    let limits = StoreLimits {
        holder_bytes: 24 * 1024,
        ..StoreLimits::default()
    };
    let (store, _) = new_store(limits);
    let bob = store.session(&key("bob", "1"));
    send(&bob, user(&secrets("bob", 60)));
    for name in ["1", "2", "3"] {
        let s = store.session(&key("alice", name));
        send(&s, user(&secrets(&format!("alice{name}"), 60)));
        assert!(s.approx_bytes() > 6 * 1024, "{}", s.approx_bytes());
    }
    store.session(&key("alice", "3"));
    assert!(!store.contains(&key("alice", "1")), "alice's least recently used session went");
    assert!(store.contains(&key("alice", "3")));
    assert!(store.contains(&key("bob", "1")), "bob is under his own budget");
    assert!(store.store_stats().evicted_budget >= 1);
}

/// Evicting, dropping or summarising never waits for a session
/// that is busy judging (the store reads only what each session published at
/// the end of its last request).
#[test]
fn the_store_never_waits_for_a_busy_session() {
    use aam_core::engine::{Action, EngineError, Judgment, Policy, Stage};
    use aam_core::{Engine, EngineConfig, Role};
    use std::sync::atomic::AtomicBool;

    struct Hold {
        entered: Arc<AtomicBool>,
        release: Arc<AtomicBool>,
    }
    impl Stage for Hold {
        fn judge(&self, text: &str, _role: Role, policy: &Policy) -> Result<Judgment, EngineError> {
            self.entered.store(true, Ordering::SeqCst);
            while !self.release.load(Ordering::SeqCst) {
                std::thread::sleep(Duration::from_millis(5));
            }
            Ok(Judgment {
                action: Action::Allow,
                signals: Vec::new(),
                output: text.to_string(),
                map: Default::default(),
                policy_id: policy.id.clone(),
                members: Default::default(),
                own_words: Default::default(),
                policy_version: policy.version.clone(),
            })
        }
    }
    let (entered, release) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let stage = Hold {
        entered: entered.clone(),
        release: release.clone(),
    };
    let engine = Engine::with_stages(&EngineConfig::default(), Box::new(stage)).unwrap();
    let limits = StoreLimits {
        max_sessions: 1,
        ..StoreLimits::default()
    };
    let store = Arc::new(SessionStore::new(Pipeline::new(engine, PipelineConfig::default()), limits));
    let busy = store.session(&key("local", "busy"));
    let worker = std::thread::spawn(move || exchange(&busy, user("hello"), ""));
    while !entered.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(5));
    }
    // On another thread, so a store that waits fails this test instead of
    // hanging it (the busy session is released only afterwards).
    let (done, finished) = std::sync::mpsc::channel();
    let probe = store.clone();
    std::thread::spawn(move || {
        let _summary = probe.summary();
        let _stats = probe.stats();
        probe.session(&key("local", "next")); // evicts the busy session (max_sessions 1)
        let evicted = !probe.contains(&key("local", "busy"));
        probe.drop_session(&key("local", "next"));
        let _ = done.send(evicted);
    });
    let outcome = finished.recv_timeout(Duration::from_secs(60));
    release.store(true, Ordering::SeqCst);
    worker.join().unwrap();
    assert_eq!(outcome, Ok(true), "the store waited for the busy session, or did not evict it");
}

/// Numbering belongs to the key, not to a snapshot. Session A is
/// evicted while a request is mid-judgment (it already numbered the staging
/// key SECRET_2 but has not published it); B is re-created on the same id by
/// a concurrent request (subagents share the id) and names the dev key. B must
/// draw SECRET_3, so a re-sent signed thinking block from A's turn ("staging
/// is SECRET_2") never restores to the dev key.
#[test]
fn a_session_evicted_mid_request_shares_its_numbering_with_its_replacement() {
    use aam_core::engine::{EngineError, Judgment, Policy, Stage};
    use aam_core::{Engine, EngineConfig, Role};
    use std::sync::atomic::AtomicBool;

    const DEV: &str = "sk-test-CANARY-dev33333";
    struct HoldOnce {
        inner: Fake,
        entered: Arc<AtomicBool>,
        release: Arc<AtomicBool>,
    }
    impl Stage for HoldOnce {
        fn judge(&self, text: &str, role: Role, policy: &Policy) -> Result<Judgment, EngineError> {
            if text.contains("HOLD") {
                self.entered.store(true, Ordering::SeqCst);
                while !self.release.load(Ordering::SeqCst) {
                    std::thread::sleep(Duration::from_millis(5));
                }
            }
            self.inner.judge(text, role, policy)
        }
    }
    let (entered, release) = (Arc::new(AtomicBool::new(false)), Arc::new(AtomicBool::new(false)));
    let stage = HoldOnce {
        inner: Fake {
            calls: Default::default(),
        },
        entered: entered.clone(),
        release: release.clone(),
    };
    let engine = Engine::with_stages(&EngineConfig::default(), Box::new(stage)).unwrap();
    let store = Arc::new(SessionStore::new(Pipeline::new(engine, PipelineConfig::default()), StoreLimits::default()));
    let k = key("local", "shared-id");

    let a = store.session(&k);
    let (_, first) = send(&a, user(&format!("prod key {CANARY}")));
    assert_eq!(first, ["SECRET_1"]);
    // A's second request numbers the staging key, then holds on the next segment.
    let worker = {
        let a = a.clone();
        std::thread::spawn(move || {
            send(
                &a,
                json!([{"role": "user", "content": format!("staging key {CANARY_2}")},
                       {"role": "user", "content": "HOLD and deploy"}]),
            )
        })
    };
    while !entered.load(Ordering::SeqCst) {
        std::thread::sleep(Duration::from_millis(5));
    }
    assert!(store.drop_session(&k), "evicted mid-request");
    let b = store.session(&k);
    let (sent_b, emitted_b) = send(&b, user(&format!("dev key {DEV}")));
    release.store(true, Ordering::SeqCst);
    let (sent_a, emitted_a) = worker.join().unwrap();
    assert!(sent_a.contains("staging key SECRET_2"), "{sent_a}");
    assert!(emitted_a.contains(&"SECRET_2".to_string()));
    assert!(sent_b.contains("dev key SECRET_3"), "B reissued a name A was issuing: {sent_b}");
    assert_eq!(emitted_b, ["SECRET_3"]);

    // The carrier: a signed thinking block from A's turn names SECRET_2, re-sent
    // to B with the dev key; the reply's SECRET_2 must never become the dev key.
    let messages = json!([
        {"role": "assistant", "content": [{"type": "thinking", "thinking": "Staging is SECRET_2.", "signature": "c2ln"}]},
        {"role": "user", "content": format!("deploy staging; dev key is {DEV}")}]);
    let mut body = json!({"model": "m", "max_tokens": 1, "messages": messages});
    let Outcome::Forward { reverse } = transform_request(Endpoint::AnthropicMessages, &mut body, &b) else {
        panic!("rejected")
    };
    assert_eq!(body["messages"][0]["content"][0]["thinking"], "Staging is SECRET_2.");
    let restore = b.reply_restore(reverse);
    assert_eq!(restore.text.scan_replace("deploying staging with SECRET_2"), "deploying staging with SECRET_2");
    assert_eq!(restore.text.scan_replace("dev is SECRET_3"), format!("dev is {DEV}"));

    // A cap reset on the re-created session keeps drawing from the same numbering.
    drop(a);
    assert!(store.drop_session(&k));
    let c = store.session(&k);
    let (_, emitted_c) = send(&c, user("one more sk-test-CANARY-four4444"));
    assert_eq!(emitted_c, ["SECRET_4"]);
}

/// Over the total budget, the least recently used idle session loses its oldest judgments, not its
/// whole cache: four sessions of 100 judgments in room for about 375.
#[test]
fn over_the_total_budget_the_least_recently_used_judgments_go_not_whole_caches() {
    let entry = aam_core::pipeline::ENTRY_BYTES;
    let limits = StoreLimits {
        total_bytes: 375 * entry,
        ..StoreLimits::default()
    };
    let (store, _) = new_store(limits);
    let names = ["1", "2", "3", "4"];
    for name in names {
        let s = store.session(&key("local", name));
        let blocks: Vec<Value> = (0..100).map(|i| json!({"type": "text", "text": format!("{name} text {i}")})).collect();
        exchange(&s, json!([{"role": "user", "content": blocks}]), "");
    }
    // The next lookup keeps the budget.
    store.session(&key("local", "4"));
    let lens: Vec<usize> = names.iter().map(|n| store.session(&key("local", n)).cache_len()).collect();
    assert!(store.bytes() <= 375 * entry, "{}", store.bytes());
    assert!(lens[0] > 50 && lens[0] < 100, "the oldest session keeps its newest judgments: {lens:?}");
    assert_eq!(&lens[1..], &[100, 100, 100], "{lens:?}");
    assert_eq!(store.len(), 4, "no session evicted");
    assert!(store.store_stats().caches_trimmed >= 1);
}

/// Reserved placeholder numbers are memory: each is charged to its session
/// (`category.len() + 32`, as a member category is), so the store's holder and total budgets see
/// them, and an evicted key's numbering counts until the budget drops its reserved numbers (the
/// oldest first; the numbering keeps its counters and is tainted for literals, so a name it can
/// no longer skip is never restored into a tool call).
#[test]
fn reserved_numbers_count_toward_the_session_and_the_stores_budgets() {
    let category = "L".repeat(200);
    // 4,096 distinct long categories: about 950 KB of reserved numbers.
    let planted = |tag: &str| (0..4096).map(|i| format!("{category}{tag}{i}_1")).collect::<Vec<_>>().join(" ");
    let (store, _) = new_store(StoreLimits::default());
    let s = store.session(&key("local", "1"));
    let before = s.approx_bytes();
    exchange(&s, user(&planted("A")), "");
    let charged = s.approx_bytes() - before;
    assert!(charged >= 4096 * (200 + 32), "{charged}");
    assert!(store.bytes() >= charged, "{}", store.bytes());

    // One holder minting sessions: its budget holds, evicted numberings included.
    let budget = 2 * 1024 * 1024;
    let limits = StoreLimits { holder_bytes: budget, ..StoreLimits::default() };
    let (store, _) = new_store(limits);
    for n in 0..5 {
        let s = store.session(&key("mallory", &n.to_string()));
        exchange(&s, user(&planted(&n.to_string())), "");
    }
    store.session(&key("mallory", "next"));
    assert!(store.bytes() <= budget, "{} over {budget}", store.bytes());
    // The oldest key lost its reserved numbers under the budget: re-created, it is tainted for
    // literals (and keeps its counters).
    let first = store.session(&key("mallory", "0"));
    assert!(first.literals_tainted());
}

/// The reserved numbers count toward the store's budgets, never toward the session's own cap,
/// which cannot free them: a 1 MiB session with a full set of long-category
/// literals keeps its maps, and keeps restoring the names it issued.
#[test]
fn a_small_session_cap_never_resets_for_its_reserved_numbers() {
    let limits = StoreLimits { session_bytes: 1024 * 1024, ..StoreLimits::default() };
    let config = PipelineConfig { session_bytes: 1024 * 1024, ..PipelineConfig::default() };
    let (store, _) = store_with(limits, config);
    let s = store.session(&key("local", "small"));
    let category = "L".repeat(230);
    let planted: String = (0..4096).map(|i| format!("{category}{i}_1")).collect::<Vec<_>>().join(" ");
    exchange(&s, user(&planted), "");
    assert!(s.approx_bytes() > 1024 * 1024, "the store sees them: {}", s.approx_bytes());
    let history = |turns: usize| {
        let mut m = vec![json!({"role": "user", "content": "use sk-test-CANARY-7f3a9b2c"})];
        for _ in 1..turns {
            m.push(json!({"role": "assistant", "content": "ok"}));
            m.push(json!({"role": "user", "content": "again"}));
        }
        Value::Array(m)
    };
    for turns in 1..=3 {
        assert_eq!(exchange(&s, history(turns), "use SECRET_1"), "use sk-test-CANARY-7f3a9b2c", "turn {turns}");
    }
    assert_eq!(s.stats().sessions_reset, 0);
}
