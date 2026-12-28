//! Every way a judged request can end gives back what it held: its share of
//! the in-flight budgets (the principal's and the total), its judging
//! permit and its concurrency slot. Limits where one full-weight request
//! fills both budgets, with one judging permit and one concurrent request
//! per principal; each exit path is followed by a check that the gateway
//! holds nothing ([`Gateway::in_flight`]) and by a full-weight request that
//! must be judged (200).

mod common;

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aam_core::engine::{EngineError, Judgment, Policy, Stage};
use aam_core::{Engine, EngineConfig, Pipeline, PipelineConfig, Role};
use axum::body::Body;
use axum::http::{Request, Response};
use common::*;
use futures_util::StreamExt;
use quis::gateway::{self, config, Gateway};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ALICE: &str = "CANARY-token-alice-0123456789abcdef0123456789";
const MARKER: &str = "example-login-2026-01-01";

/// `Fake`, slow on `SLOW` (2.5 s), panicking on `PANIC-while-judging`.
struct Sleepy;

impl Stage for Sleepy {
    fn judge(&self, text: &str, role: Role, policy: &Policy) -> Result<Judgment, EngineError> {
        if text.contains("SLOW") {
            std::thread::sleep(Duration::from_millis(2500));
        }
        if text.contains("PANIC-while-judging") {
            panic!("a stage failed");
        }
        Fake.judge(text, role, policy)
    }
}

fn env(name: &str) -> Option<String> {
    (name == "ORG_KEY").then(|| "sk-test-EXAMPLE-org-upstream-key-0123".to_string())
}

fn sse_event(data: &str) -> bytes::Bytes {
    bytes::Bytes::from(format!("event: x\ndata: {data}\n\n"))
}

/// A mock upstream driven by words in the body: `LONG` (a stream of pings, a
/// second apart, for 30 s), `MIDERR` (a stream that breaks), `ERR429`,
/// `ERR500`, `LATE` (the reply's body a second after its head); else a
/// message.
async fn upstream() -> String {
    let app = axum::Router::new().fallback(|req: Request<Body>| async move {
        let body = axum::body::to_bytes(req.into_body(), usize::MAX).await.unwrap();
        let text = String::from_utf8_lossy(&body).into_owned();
        let message = json!({"id": "m", "type": "message", "role": "assistant", "model": "c",
            "content": [{"type": "text", "text": "ok"}], "stop_reason": "end_turn", "usage": {}});
        let sse = |s: futures_util::stream::BoxStream<'static, Result<bytes::Bytes, std::io::Error>>| {
            Response::builder().header("content-type", "text/event-stream").body(Body::from_stream(s)).unwrap()
        };
        if text.contains("LONG") {
            let start = r#"{"type":"message_start","message":{"id":"m","type":"message","role":"assistant","model":"c","content":[],"usage":{}}}"#;
            let pings = futures_util::stream::iter(0..30).then(|_| async {
                tokio::time::sleep(Duration::from_secs(1)).await;
                Ok(sse_event(r#"{"type":"ping"}"#))
            });
            return sse(futures_util::stream::once(async move { Ok(sse_event(start)) }).chain(pings).boxed());
        }
        if text.contains("MIDERR") {
            let s = futures_util::stream::iter([Ok(sse_event(r#"{"type":"ping"}"#)), Err(std::io::Error::other("boom"))])
                .then(|c| async move {
                    tokio::time::sleep(Duration::from_millis(50)).await;
                    c
                });
            return sse(s.boxed());
        }
        for (word, status) in [("ERR429", 429), ("ERR500", 500)] {
            if text.contains(word) {
                return Response::builder()
                    .status(status)
                    .header("content-type", "application/json")
                    .body(Body::from(r#"{"type":"error","error":{"type":"api_error","message":"no"}}"#))
                    .unwrap();
            }
        }
        if text.contains("LATE") {
            let late = futures_util::stream::once(async move {
                tokio::time::sleep(Duration::from_secs(1)).await;
                Ok::<_, std::io::Error>(bytes::Bytes::from(message.to_string()))
            });
            return Response::builder().header("content-type", "application/json").body(Body::from_stream(late)).unwrap();
        }
        Response::builder().header("content-type", "application/json").body(Body::from(message.to_string())).unwrap()
    });
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let origin = format!("http://{}", listener.local_addr().unwrap());
    tokio::spawn(async move { axum::serve(listener, app).await.unwrap() });
    origin
}

struct Gw {
    port: u16,
    url: String,
    gateway: Arc<Gateway>,
    client: reqwest::Client,
}

async fn start(limits: &str) -> Gw {
    let dir = tempfile::tempdir().unwrap();
    let tokens = dir.path().join("tokens");
    let hash: String = Sha256::digest(ALICE.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(&tokens, format!("{hash} alice@example.com\n")).unwrap();
    std::fs::set_permissions(&tokens, std::fs::Permissions::from_mode(0o600)).unwrap();
    let origin = upstream().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let text = format!(
        "listen: {{address: '127.0.0.1:{port}'}}\nauth: {{mode: tokens, tokens_file: tokens}}\n\
         upstream: {{kind: anthropic-compatible, base_url: '{origin}', auth: {{api_key: '${{ORG_KEY}}'}}}}\n\
         policy: {{subscription_markers: [{MARKER}]}}\n{limits}\n"
    );
    let loaded = config::parse(&text, dir.path(), &env).unwrap();
    let settings = loaded.settings.unwrap();
    let conn = gateway::ConnLimits::from(&settings.limits);
    let engine = Engine::with_stages(&EngineConfig::default(), Box::new(Sleepy)).unwrap();
    let pipeline = Pipeline::new(engine, PipelineConfig::default());
    let state = Arc::new(Gateway::new(&loaded.listen, settings, &pipeline).unwrap());
    tokio::spawn(gateway::serve(listener, state.clone(), None, conn, std::future::pending()));
    std::mem::forget(dir);
    Gw {
        port,
        url: format!("http://127.0.0.1:{port}/v1/messages"),
        gateway: state,
        client: reqwest::Client::builder().no_proxy().build().unwrap(),
    }
}

fn user(text: &str) -> Value {
    json!({"model": "claude-test", "max_tokens": 16, "messages": [{"role": "user", "content": text}]})
}

impl Gw {
    fn post(&self) -> reqwest::RequestBuilder {
        self.client.post(&self.url).bearer_auth(ALICE)
    }

    /// Everything given back, sooner or later (an abandoned judgment may
    /// still be running).
    async fn idle(&self, after: &str) {
        let started = Instant::now();
        while self.gateway.in_flight() != gateway::InFlight::default() {
            assert!(started.elapsed() < Duration::from_secs(60), "after [{after}], still held: {:?}", self.gateway.in_flight());
            tokio::time::sleep(Duration::from_millis(10)).await;
        }
    }

    /// A request of exactly `max_request_bytes`: 4 × its length is all of
    /// both budgets but the room for its parse, so any leak left behind
    /// shows (as [`Gw::idle`] fails or this one waits).
    async fn full_weight(&self, after: &str) {
        let mut body = user("fill");
        let pad = 65536 - body.to_string().len();
        body["messages"][0]["content"] = json!(format!("fill{}", " ".repeat(pad)));
        let body = body.to_string();
        assert_eq!(body.len(), 65536);
        let r = self.post().header("content-type", "application/json").body(body).send().await.unwrap();
        let status = r.status();
        let _ = r.bytes().await;
        assert_eq!(status, 200, "a full-weight request after [{after}]");
        self.idle(after).await;
    }

    /// The head of a request declaring `len` bytes, on a fresh connection.
    async fn head(&self, len: usize) -> tokio::net::TcpStream {
        let mut c = tokio::net::TcpStream::connect(("127.0.0.1", self.port)).await.unwrap();
        let head = format!(
            "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{}\r\nAuthorization: Bearer {ALICE}\r\n\
             Content-Type: application/json\r\nContent-Length: {len}\r\n\r\n",
            self.port
        );
        c.write_all(head.as_bytes()).await.unwrap();
        c
    }
}

/// An exit-path probe as a test: it fails if any path
/// leaks budget, a judging permit or a concurrency slot.
#[tokio::test(flavor = "multi_thread")]
async fn every_exit_path_gives_everything_back() {
    let gw = start(
        "limits: {max_request_bytes: 64KiB, principal_inflight_memory: 264KiB, inflight_memory: 264KiB, \
         judging_concurrency: 1, queue_timeout: 1s, max_concurrent_per_principal: 1, body_timeout: 1s, \
         upload_timeout: 2s}",
    )
    .await;
    gw.full_weight("start").await;

    // Judged and forwarded: a reply, a stream, a reply whose body comes late.
    for (what, body) in [
        ("a reply", user("hi")),
        ("a stream", json!({"model": "m", "max_tokens": 1, "stream": true, "messages": [{"role": "user", "content": "s"}]})),
        ("a late reply", user("LATE")),
    ] {
        let r = gw.post().json(&body).send().await.unwrap();
        assert_eq!(r.status(), 200, "{what}");
        r.bytes().await.unwrap();
        gw.full_weight(what).await;
    }

    // Upstream errors, and a stream that breaks.
    for (what, body) in [
        ("upstream 500", user("ERR500")),
        ("upstream 429", user("ERR429")),
        ("a stream that breaks", json!({"model": "m", "max_tokens": 1, "stream": true, "messages": [{"role": "user", "content": "MIDERR"}]})),
    ] {
        let r = gw.post().json(&body).send().await.unwrap();
        let _ = r.bytes().await;
        gw.full_weight(what).await;
    }

    // The client goes away mid-upload.
    {
        let mut c = gw.head(65536).await;
        c.write_all(&[b'{'; 1000]).await.unwrap();
        tokio::time::sleep(Duration::from_millis(200)).await;
    }
    gw.full_weight("disconnect mid-upload").await;

    // The body stalls (408), and a trickle outlasts the upload timeout (408).
    for (what, gap) in [("a stalled body", Duration::from_millis(1500)), ("a trickle", Duration::from_millis(300))] {
        let mut c = gw.head(65536).await;
        let mut buf = vec![0u8; 1024];
        let started = Instant::now();
        let answer = loop {
            let _ = c.write_all(b" ").await;
            if let Ok(n) = tokio::time::timeout(gap, c.read(&mut buf)).await {
                break String::from_utf8_lossy(&buf[..n.unwrap_or(0)]).into_owned();
            }
            assert!(started.elapsed() < Duration::from_secs(60), "{what}: no answer");
        };
        assert!(answer.starts_with("HTTP/1.1 408"), "{what}: {answer}");
        gw.full_weight(what).await;
    }

    // The client goes away mid-judging: what the judgment holds stays held
    // (a full-weight request waits, then 503) until it ends, then comes back.
    {
        let gone = tokio::time::timeout(Duration::from_millis(400), gw.post().json(&user("SLOW")).send()).await;
        assert!(gone.is_err());
        let r = gw.post().json(&user("x".repeat(60_000).as_str())).send().await.unwrap();
        assert_eq!(r.status(), 503, "still held by the abandoned judgment");
        tokio::time::sleep(Duration::from_millis(1500)).await;
    }
    gw.full_weight("disconnect mid-judging").await;

    // The client goes away mid-stream.
    {
        let body = json!({"model": "m", "max_tokens": 1, "stream": true, "messages": [{"role": "user", "content": "LONG"}]});
        let mut r = gw.post().json(&body).send().await.unwrap();
        assert!(r.chunk().await.unwrap().is_some());
        drop(r);
        tokio::time::sleep(Duration::from_millis(300)).await;
    }
    gw.full_weight("disconnect mid-stream").await;

    // Refusals, before and after judging.
    let deep = format!(
        "{{\"model\":\"m\",\"max_tokens\":1,\"messages\":[{{\"role\":\"user\",\"content\":\"x\"}}],\"x\":{}{}}}",
        "[".repeat(150),
        "]".repeat(150)
    );
    let mut tool = user("t");
    tool["tools"] = json!([{"type": "web_search_20250305", "name": "web_search"}]);
    let signed = json!({"model": "m", "max_tokens": 1, "messages": [
        {"role": "assistant", "content": [{"type": "compaction", "content": format!("Summary {CANARY}"), "signature": "EuYB"}]},
        {"role": "user", "content": "go"}]});
    let mut values = user("v");
    values["x"] = json!(vec![1; 30_000]);
    for (what, rb, status) in [
        ("a server tool", gw.post().json(&tool), 400),
        ("too deep", gw.post().header("content-type", "application/json").body(deep), 400),
        ("not JSON", gw.post().header("content-type", "application/json").body("{nope"), 400),
        ("too many values for the budget", gw.post().json(&values), 413),
        ("a signed compaction (forwarded unchanged)", gw.post().json(&signed), 200),
        ("an injection", gw.post().json(&user(INJECTION)), 200),
        ("a panicking stage (fails closed: a rejection)", gw.post().json(&user("PANIC-while-judging")), 200),
        ("gzip", gw.post().header("content-encoding", "gzip").body("x"), 415),
        ("declared too large", gw.post().header("content-type", "application/json").body(vec![b' '; 70_000]), 413),
        ("a subscription marker", gw.post().header("anthropic-beta", MARKER).json(&user("x")), 403),
        ("a bad credential", gw.client.post(&gw.url).bearer_auth("CANARY-nobody-0123456789").json(&user("x")), 401),
    ] {
        let r = rb.send().await.unwrap();
        let got = r.status().as_u16();
        let text = r.text().await.unwrap_or_default();
        assert_eq!(got, status, "{what}: {text}");
        gw.full_weight(what).await;
    }
}

/// A reply's budget is given back once the judged body has gone upstream,
/// not when the whole reply has been read: a reply whose body comes late
/// holds only its concurrency slot meanwhile.
#[tokio::test(flavor = "multi_thread")]
async fn a_reply_does_not_hold_the_budget() {
    let gw = start("limits: {max_request_bytes: 64KiB, principal_inflight_memory: 264KiB, inflight_memory: 264KiB}").await;
    let pending = tokio::spawn({
        let rb = gw.post().json(&user("LATE"));
        async move { rb.send().await.unwrap().bytes().await.unwrap() }
    });
    // The upstream's head has come; its body comes at 1 s.
    tokio::time::sleep(Duration::from_millis(500)).await;
    let now = gw.gateway.in_flight();
    assert!(!pending.is_finished());
    assert_eq!(now, gateway::InFlight { requests: 1, ..gateway::InFlight::default() });
    assert!(String::from_utf8_lossy(&pending.await.unwrap()).contains("ok"));
    gw.idle("a late reply").await;
}
