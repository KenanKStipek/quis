//! One principal cannot run the gateway out of memory: request bodies are
//! capped (`limits.max_request_bytes`, the Messages API's own 32 MB), an
//! in-flight byte budget (per principal and in total) is taken from
//! `Content-Length` before the body is read, a body with too many JSON
//! containers or too deep a nesting is refused before it is parsed, and
//! bodies are parsed only once a judging permit is held. Its own test binary:
//! the memory measurement must not see other tests' allocations.

mod common;

use std::os::unix::fs::PermissionsExt;
use std::sync::Arc;
use std::time::{Duration, Instant};

use aam_core::engine::{EngineError, Judgment, Policy, Stage};
use aam_core::{Engine, EngineConfig, Pipeline, PipelineConfig, Role};
use common::*;
use quis::gateway::{self, config, Gateway};
use serde_json::json;
use sha2::{Digest, Sha256};
use tokio::io::{AsyncReadExt, AsyncWriteExt};

const ALICE: &str = "CANARY-token-alice-0123456789abcdef0123456789";
const BOB: &str = "CANARY-token-bob-0123456789abcdef0123456789ab";

struct Slow;

impl Stage for Slow {
    fn judge(&self, text: &str, role: Role, policy: &Policy) -> Result<Judgment, EngineError> {
        if text.contains("SLOW") {
            std::thread::sleep(Duration::from_millis(2500));
        }
        Fake.judge(text, role, policy)
    }
}

fn env(name: &str) -> Option<String> {
    (name == "ORG_KEY").then(|| "sk-test-EXAMPLE-org-upstream-key-0123".to_string())
}

/// A gateway with `limits`; its port and the mock.
async fn start(limits: &str, slow: bool) -> (u16, Mock) {
    let (port, mock, _) = start_gateway(limits, slow).await;
    (port, mock)
}

/// A gateway with `limits`; its port, the mock and the gateway itself.
async fn start_gateway(limits: &str, slow: bool) -> (u16, Mock, Arc<Gateway>) {
    let dir = tempfile::tempdir().unwrap();
    let tokens = dir.path().join("tokens");
    let hash = |t: &str| -> String { Sha256::digest(t.as_bytes()).iter().map(|b| format!("{b:02x}")).collect() };
    std::fs::write(&tokens, format!("{} alice@example.com\n{} bob@example.com\n", hash(ALICE), hash(BOB))).unwrap();
    std::fs::set_permissions(&tokens, std::fs::Permissions::from_mode(0o600)).unwrap();
    let (mock_origin, mock) = start_mock().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let text = format!(
        "listen: {{address: '127.0.0.1:{port}'}}\nauth: {{mode: tokens, tokens_file: tokens}}\n\
         upstream: {{kind: anthropic-compatible, base_url: '{mock_origin}', auth: {{api_key: '${{ORG_KEY}}'}}}}\n{limits}\n"
    );
    let loaded = config::parse(&text, dir.path(), &env).unwrap();
    let pipeline = if slow {
        Arc::new(Pipeline::new(
            Engine::with_stages(&EngineConfig::default(), Box::new(Slow)).unwrap(),
            PipelineConfig::default(),
        ))
    } else {
        fake_pipeline()
    };
    let state = Arc::new(Gateway::new(&loaded.listen, loaded.settings.unwrap(), &pipeline).unwrap());
    tokio::spawn(gateway::serve(listener, state.clone(), None, gateway::ConnLimits::default(), std::future::pending()));
    std::mem::forget(dir);
    (port, mock, state)
}

/// The process's resident memory now, in MiB.
#[cfg(target_os = "macos")]
fn rss_mib() -> f64 {
    // SAFETY: proc_pidinfo fills a zeroed struct we own, of the size we pass.
    let mut info: libc::proc_taskinfo = unsafe { std::mem::zeroed() };
    let size = std::mem::size_of::<libc::proc_taskinfo>() as libc::c_int;
    let n = unsafe { libc::proc_pidinfo(libc::getpid(), libc::PROC_PIDTASKINFO, 0, (&raw mut info).cast(), size) };
    assert_eq!(n, size);
    info.pti_resident_size as f64 / (1024.0 * 1024.0)
}

#[cfg(not(target_os = "macos"))]
fn rss_mib() -> f64 {
    let statm = std::fs::read_to_string("/proc/self/statm").unwrap();
    let pages: f64 = statm.split_whitespace().nth(1).unwrap().parse().unwrap();
    // SAFETY: sysconf has no preconditions.
    pages * unsafe { libc::sysconf(libc::_SC_PAGESIZE) } as f64 / (1024.0 * 1024.0)
}

/// Samples the resident size every 2 ms until stopped; the highest seen.
struct Peak {
    stop: Arc<std::sync::atomic::AtomicBool>,
    thread: std::thread::JoinHandle<f64>,
}

impl Peak {
    fn start() -> Self {
        let stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let s = stop.clone();
        let thread = std::thread::spawn(move || {
            let mut peak = rss_mib();
            while !s.load(std::sync::atomic::Ordering::Relaxed) {
                peak = peak.max(rss_mib());
                std::thread::sleep(Duration::from_millis(2));
            }
            peak.max(rss_mib())
        });
        Peak { stop, thread }
    }

    fn stop(self) -> f64 {
        self.stop.store(true, std::sync::atomic::Ordering::Relaxed);
        self.thread.join().unwrap()
    }
}

/// `[{},{},…]` of about `mib` MiB inside an otherwise valid request.
fn tiny_objects(mib: usize) -> String {
    let n = mib * 1024 * 1024 / 3;
    let mut body = String::with_capacity(n * 3 + 64);
    body.push_str("{\"model\":\"m\",\"max_tokens\":1,\"x\":[");
    for i in 0..n {
        if i > 0 {
            body.push(',');
        }
        body.push_str("{}");
    }
    body.push_str("],\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}]}");
    body
}

/// Send raw HTTP: the request head, then `body`; the response's status line
/// and the time it took to arrive.
async fn raw(port: u16, head: &str, body: &[u8]) -> (String, Duration) {
    let mut c = tokio::net::TcpStream::connect(("127.0.0.1", port)).await.unwrap();
    let started = Instant::now();
    c.write_all(head.as_bytes()).await.unwrap();
    c.write_all(body).await.unwrap();
    let mut buf = vec![0u8; 4096];
    let n = tokio::time::timeout(Duration::from_secs(20), c.read(&mut buf)).await.expect("an answer").unwrap();
    let text = String::from_utf8_lossy(&buf[..n]).into_owned();
    (text, started.elapsed())
}

fn head(port: u16, token: &str, length: usize) -> String {
    format!(
        "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {token}\r\n\
         Content-Type: application/json\r\nContent-Length: {length}\r\n\r\n"
    )
}

/// The tests that measure resident memory run one at a time.
static MEASURING: tokio::sync::Mutex<()> = tokio::sync::Mutex::const_new(());

#[tokio::test(flavor = "multi_thread")]
async fn large_bodies_are_refused_and_memory_stays_bounded() {
    let _alone = MEASURING.lock().await;
    let client = reqwest::Client::new();

    // The case: 60 MiB of `[{},{},…]`. Over the 32 MiB default:
    // refused from Content-Length, never read.
    let (port, mock) = start("", false).await;
    let body = tiny_objects(60);
    let before = rss_mib();
    let peak = Peak::start();
    let r = client
        .post(format!("http://127.0.0.1:{port}/v1/messages"))
        .bearer_auth(ALICE)
        .header("content-type", "application/json")
        .body(body.clone())
        .send()
        .await;
    // The gateway may close the connection while the client still writes.
    if let Ok(r) = r {
        assert_eq!(r.status(), 413);
        let e: serde_json::Value = r.json().await.unwrap();
        assert_eq!(e["error"]["type"], "request_too_large");
    }
    let grew = peak.stop() - before;
    eprintln!("refused by size: resident memory rose at most {grew:.0} MiB");
    assert!(grew < 200.0, "one refused 60 MiB body grew the peak by {grew:.0} MiB");

    // Refused from the declared length alone: the body is never awaited.
    let (answer, took) = raw(port, &head(port, ALICE, 33 << 20), b"{").await;
    assert!(answer.starts_with("HTTP/1.1 413"), "{answer}");
    assert!(took < Duration::from_secs(30), "{took:?}");

    // Without Content-Length (chunked): read up to the cap, then refused.
    let stream = futures_util::stream::iter(body.into_bytes().chunks(1 << 20).map(|c| Ok::<_, std::io::Error>(c.to_vec())).collect::<Vec<_>>());
    let r = client
        .post(format!("http://127.0.0.1:{port}/v1/messages"))
        .bearer_auth(ALICE)
        .header("content-type", "application/json")
        .body(reqwest::Body::wrap_stream(stream))
        .send()
        .await;
    if let Ok(r) = r {
        assert_eq!(r.status(), 413);
    }
    assert!(mock.requests().is_empty());

    // Under the size cap but over the container cap: refused before parsing.
    // (A parsed `[{},…]` of this size took ×24 its bytes.)
    let (port, mock) = start("limits: {max_request_bytes: 64MiB, principal_inflight_memory: 256MiB}", false).await;
    let body = tiny_objects(60);
    let before = rss_mib();
    let peak = Peak::start();
    let r = client
        .post(format!("http://127.0.0.1:{port}/v1/messages"))
        .bearer_auth(ALICE)
        .header("content-type", "application/json")
        .body(body)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 413);
    let e: serde_json::Value = r.json().await.unwrap();
    assert!(e["error"]["message"].as_str().unwrap().contains("JSON containers"), "{e}");
    let grew = peak.stop() - before;
    eprintln!("refused by the container cap: resident memory rose at most {grew:.0} MiB");
    assert!(grew < 400.0, "a 60 MiB body of tiny objects grew the peak by {grew:.0} MiB");
    assert!(mock.requests().is_empty());

    // Too deep: refused before parsing too.
    let deep = format!("{{\"model\":\"m\",\"max_tokens\":1,\"messages\":{}{}}}", "[".repeat(200), "]".repeat(200));
    let r = client
        .post(format!("http://127.0.0.1:{port}/v1/messages"))
        .bearer_auth(ALICE)
        .header("content-type", "application/json")
        .body(deep)
        .send()
        .await
        .unwrap();
    assert_eq!(r.status(), 400);
    let e: serde_json::Value = r.json().await.unwrap();
    assert!(e["error"]["message"].as_str().unwrap().contains("nested"), "{e}");
    // And the gateway still serves.
    let ok = client
        .post(format!("http://127.0.0.1:{port}/v1/messages"))
        .bearer_auth(ALICE)
        .json(&json!({"model": "m", "max_tokens": 1, "messages": [{"role": "user", "content": "still up"}]}))
        .send()
        .await
        .unwrap();
    assert_eq!(ok.status(), 200);
}

/// The in-flight budget is taken from Content-Length before the body is read:
/// a request over a principal's (or the total) budget gets 503 with an
/// integer retry-after within the queue timeout, even though its body has not
/// arrived — and another principal is not affected by the first one's budget.
#[tokio::test(flavor = "multi_thread")]
async fn the_inflight_budget_is_taken_before_the_body_is_read() {
    let limits = "limits: {max_request_bytes: 256KiB, principal_inflight_memory: 1MiB, inflight_memory: 2MiB, \
                  queue_timeout: 1s, judging_concurrency: 4}";
    let (port, _mock) = start(limits, true).await;
    // Alice: one slow request of ~200 KiB in flight (weighed ×4: 800 KiB).
    let slow = format!(
        "{{\"model\":\"m\",\"max_tokens\":1,\"messages\":[{{\"role\":\"user\",\"content\":\"SLOW {}\"}}]}}",
        "x".repeat(200 * 1024)
    );
    let held = tokio::spawn({
        let slow = slow.clone();
        async move { raw(port, &head(port, ALICE, slow.len()), slow.as_bytes()).await }
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    // Alice's second: the head only, its body never sent. Over her budget: 503 at the queue timeout.
    let (answer, took) = raw(port, &head(port, ALICE, 200 * 1024), b"{\"model\":").await;
    assert!(answer.starts_with("HTTP/1.1 503"), "{answer}");
    assert!(answer.to_ascii_lowercase().contains("retry-after: "), "{answer}");
    assert!(took < Duration::from_secs(30), "answered without waiting for the body: {took:?}");
    // Bob is within his own budget and the total: judged.
    let quick = "{\"model\":\"m\",\"max_tokens\":1,\"messages\":[{\"role\":\"user\",\"content\":\"quick\"}]}";
    let (answer, _) = raw(port, &head(port, BOB, quick.len()), quick.as_bytes()).await;
    assert!(answer.starts_with("HTTP/1.1 200"), "{answer}");
    assert!(held.await.unwrap().0.starts_with("HTTP/1.1 200"));

    // The total budget: two principals' slow requests fill it.
    let limits = "limits: {max_request_bytes: 256KiB, principal_inflight_memory: 1MiB, inflight_memory: 1MiB, \
                  queue_timeout: 1s, judging_concurrency: 4}";
    let (port, _mock) = start(limits, true).await;
    let held = tokio::spawn({
        let slow = slow.clone();
        async move { raw(port, &head(port, ALICE, slow.len()), slow.as_bytes()).await }
    });
    tokio::time::sleep(Duration::from_millis(400)).await;
    let (answer, _) = raw(port, &head(port, BOB, 200 * 1024), b"{").await;
    assert!(answer.starts_with("HTTP/1.1 503"), "the total budget is full: {answer}");
    assert!(held.await.unwrap().0.starts_with("HTTP/1.1 200"));
}

/// The judged path's own checks see the client's transport headers, whatever
/// the upstream gets: a compressed body is refused (415), a declared size over
/// the cap too (413), before anything is read or forwarded.
#[tokio::test(flavor = "multi_thread")]
async fn transport_headers_reach_the_judged_paths_checks() {
    let (port, mock) = start("", false).await;
    let head_gzip = format!(
        "POST /v1/messages HTTP/1.1\r\nHost: 127.0.0.1:{port}\r\nAuthorization: Bearer {ALICE}\r\n\
         Content-Type: application/json\r\nContent-Encoding: gzip\r\nContent-Length: 4\r\n\r\n"
    );
    let (answer, _) = raw(port, &head_gzip, b"\x1f\x8b\x08\x00").await;
    assert!(answer.starts_with("HTTP/1.1 415"), "{answer}");
    let (answer, took) = raw(port, &head(port, ALICE, 33 << 20), b"{").await;
    assert!(answer.starts_with("HTTP/1.1 413"), "{answer}");
    assert!(took < Duration::from_secs(30), "{took:?}");
    assert!(mock.requests().is_empty());
}

/// `{…,"x":[<item>,<item>,…]}`, just under `mib` MiB, inside an otherwise
/// valid request: one container, millions of values.
fn scalars(item: &str, mib: usize) -> Vec<u8> {
    let mut body = String::from("{\"model\":\"m\",\"max_tokens\":1,\"messages\":[{\"role\":\"user\",\"content\":\"hi\"}],\"x\":[");
    let target = (mib << 20) - 64;
    body.push_str(item);
    while body.len() + item.len() + 3 < target {
        body.push(',');
        body.push_str(item);
    }
    body.push_str("]}");
    body.into_bytes()
}

/// A body of scalars is a single container, yet parsing
/// it took ~36 × its bytes (1.9 GiB for 32 MiB of `1,`). Every value is
/// counted (each scalar, each string, object keys included, each container),
/// and a body over `limits.max_json_values` (2 M) is refused before it is
/// parsed. Resident memory stays within ~100 MiB, the test's own body
/// included.
#[tokio::test(flavor = "multi_thread")]
async fn scalar_heavy_bodies_are_refused_before_parsing() {
    let _alone = MEASURING.lock().await;
    let (port, mock) = start("", false).await;
    let client = reqwest::Client::new();
    for item in ["1", "\"a\""] {
        let before = rss_mib();
        let peak = Peak::start();
        let body = bytes::Bytes::from(scalars(item, 32));
        let r = client
            .post(format!("http://127.0.0.1:{port}/v1/messages"))
            .bearer_auth(ALICE)
            .header("content-type", "application/json")
            .body(body)
            .send()
            .await
            .unwrap();
        let status = r.status();
        let e: serde_json::Value = r.json().await.unwrap_or_default();
        let grew = peak.stop() - before;
        eprintln!("32 MiB of `{item},`: {status}, resident memory rose at most {grew:.0} MiB");
        assert_eq!(status, 413, "32 MiB of `{item},`: {e}");
        assert_eq!(e["error"]["type"], "request_too_large");
        assert!(e["error"]["message"].as_str().unwrap().contains("JSON values"), "{e}");
        assert!(grew < 100.0, "32 MiB of `{item},` grew the resident size by {grew:.0} MiB");
    }
    assert!(mock.requests().is_empty());
}

/// `limits.max_json_values` refuses a body with more values before it is
/// parsed, whatever the budgets would allow.
#[tokio::test(flavor = "multi_thread")]
async fn the_value_cap_is_a_limit() {
    let (port, mock) = start("limits: {max_json_values: 1000}", false).await;
    let client = reqwest::Client::new();
    let body = |n: usize| {
        // 14 values besides the n numbers.
        json!({"model": "m", "max_tokens": 1, "messages": [{"role": "user", "content": "hi"}], "x": vec![1; n]})
    };
    let r = client.post(format!("http://127.0.0.1:{port}/v1/messages")).bearer_auth(ALICE).json(&body(990)).send().await.unwrap();
    assert_eq!(r.status(), 413);
    let e: serde_json::Value = r.json().await.unwrap();
    assert!(e["error"]["message"].as_str().unwrap().contains("JSON values"), "{e}");
    assert!(mock.requests().is_empty());
    let r = client.post(format!("http://127.0.0.1:{port}/v1/messages")).bearer_auth(ALICE).json(&body(900)).send().await.unwrap();
    assert_eq!(r.status(), 200);
}

/// Values and containers in `v`, object keys counted as values.
fn count(v: &serde_json::Value) -> (usize, usize) {
    match v {
        serde_json::Value::Array(items) => items.iter().map(count).fold((1, 1), |(a, b), (c, d)| (a + c, b + d)),
        serde_json::Value::Object(map) => map.values().map(count).fold((1 + map.len(), 1), |(a, b), (c, d)| (a + c, b + d)),
        _ => (1, 0),
    }
}

/// Wait until the gateway holds nothing for any request.
async fn idle(gw: &Gateway) {
    let started = Instant::now();
    while gw.in_flight() != gateway::InFlight::default() {
        assert!(started.elapsed() < Duration::from_secs(60), "still held: {:?}", gw.in_flight());
        tokio::time::sleep(Duration::from_millis(10)).await;
    }
}

/// What parsing will really take is charged to the in-flight budgets (the
/// principal's and the total) before the body is parsed: `PARSED_VALUE_BYTES`
/// a value and 320 more a container, on top of 4 × the body's length. So the budgets
/// bound the parsed bodies, not just the raw ones.
#[tokio::test(flavor = "multi_thread")]
async fn a_bodys_values_are_charged_before_it_is_parsed() {
    let limits = "limits: {max_request_bytes: 2MiB, principal_inflight_memory: 64MiB, inflight_memory: 64MiB}";
    let (port, _mock, gw) = start_gateway(limits, true).await;
    let mut body = json!({"model": "m", "max_tokens": 1, "messages": [{"role": "user", "content": "SLOW"}]});
    body["x"] = json!(vec![1; 50_000]);
    body["y"] = json!(vec![json!({"k": "v"}); 1000]);
    let body = body.to_string();
    let (values, containers) = count(&serde_json::from_str(&body).unwrap());
    assert_eq!((values, containers), (14 + 50_000 + 2 + 3000, 5 + 1000));
    let kib = |n: usize| n.div_ceil(1024) * 1024;
    let charge = kib(4 * body.len()) + kib(values * quis::server::PARSED_VALUE_BYTES + containers * 320);
    let len = body.len();
    let held = tokio::spawn(async move { raw(port, &head(port, ALICE, len), body.as_bytes()).await });
    // The judgment takes 2.5 s: the charge is held meanwhile.
    tokio::time::sleep(Duration::from_millis(1000)).await;
    let now = gw.in_flight();
    assert_eq!((now.bytes, now.principal_bytes), (charge, charge), "4 × {len} bytes, {values} values, {containers} containers");
    assert!(held.await.unwrap().0.starts_with("HTTP/1.1 200"));
    idle(&gw).await;
}
