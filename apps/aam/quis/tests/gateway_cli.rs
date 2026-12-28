//! `quis gateway` as a process: what it refuses to start with, what it says at
//! start, blocked mode, `--record-shapes`, a clean stop. The real engine
//! judges; the upstream is a mock in this test process.

mod common;

use std::io::Read;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::process::{Child, Command, Stdio};
use std::sync::{Arc, Mutex};
use std::time::{Duration, Instant};

use sha2::{Digest, Sha256};

const TOKEN: &str = "CANARY-token-alice-0123456789abcdef0123456789";

/// A port nothing listens on now. Another process may take it before the gateway binds it: see
/// [`start_on_a_free_port`].
fn free_port() -> u16 {
    std::net::TcpListener::bind("127.0.0.1:0").unwrap().local_addr().unwrap().port()
}

/// The gateway started with the config `setup_for(port)` writes, on a free port, and `args` after
/// `--config`, once `needle` is on its stderr: (it, its port, its stderr so far). A port another
/// process took between [`free_port`] and the gateway's bind (it says "cannot listen on …: address
/// in use" and exits) is tried again with another, at most five times.
fn start_on_a_free_port(home: &Path, setup_for: &dyn Fn(u16) -> std::path::PathBuf, args: &[&str], env: &[(&str, &str)], needle: &str) -> (Running, u16, String) {
    for _ in 0..5 {
        let port = free_port();
        let config = setup_for(port);
        let mut full = vec!["gateway", "--config", config.to_str().unwrap()];
        full.extend_from_slice(args);
        let gw = Running::start(home, &full, env);
        if let Some(err) = gw.wait_for_unless_taken(needle) {
            return (gw, port, err);
        }
    }
    panic!("five free ports were taken before the gateway could bind one");
}

/// A gateway directory: tokens file, gateway.yaml with `extra`, optional judging config.
fn setup(dir: &Path, port: u16, upstream: &str, extra: &str, aam: Option<&str>) -> std::path::PathBuf {
    let hash: String = Sha256::digest(TOKEN.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    let tokens = dir.join("tokens");
    std::fs::write(&tokens, format!("{hash} alice@example.com\n")).unwrap();
    std::fs::set_permissions(&tokens, std::fs::Permissions::from_mode(0o600)).unwrap();
    let mut yaml = format!(
        "listen: {{address: '127.0.0.1:{port}'}}\nauth: {{mode: tokens, tokens_file: tokens}}\n\
         upstream: {{kind: anthropic-compatible, base_url: '{upstream}', auth: {{api_key: '${{ORG_KEY}}'}}}}\n{extra}\n"
    );
    if let Some(aam) = aam {
        std::fs::write(dir.join("aam.yaml"), aam).unwrap();
        yaml.push_str("aam_config: aam.yaml\n");
    }
    let path = dir.join("gateway.yaml");
    std::fs::write(&path, yaml).unwrap();
    path
}

struct Running {
    child: Child,
    stderr: Arc<Mutex<String>>,
}

impl Running {
    fn start(home: &Path, args: &[&str], env: &[(&str, &str)]) -> Running {
        let mut cmd = Command::new(env!("CARGO_BIN_EXE_quis"));
        cmd.args(args)
            .env_clear()
            .env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
            .env("HOME", home)
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("ORG_KEY", "sk-test-EXAMPLE-org-upstream-key-0123")
            .stdin(Stdio::null())
            .stdout(Stdio::null())
            .stderr(Stdio::piped());
        for (k, v) in env {
            cmd.env(k, v);
        }
        let mut child = cmd.spawn().unwrap();
        let mut pipe = child.stderr.take().unwrap();
        let stderr = Arc::new(Mutex::new(String::new()));
        let sink = stderr.clone();
        std::thread::spawn(move || {
            let mut buf = [0u8; 4096];
            while let Ok(n) = pipe.read(&mut buf) {
                if n == 0 {
                    break;
                }
                sink.lock().unwrap().push_str(&String::from_utf8_lossy(&buf[..n]));
            }
        });
        Running { child, stderr }
    }

    /// Wait (up to 60 s: a fresh binary may be scanned on its first run) for `needle` on stderr;
    /// `None` once the gateway says its port is taken.
    fn wait_for_unless_taken(&self, needle: &str) -> Option<String> {
        let deadline = Instant::now() + Duration::from_secs(60);
        loop {
            let text = self.stderr.lock().unwrap().clone();
            if text.contains(needle) {
                return Some(text);
            }
            if text.contains("cannot listen on") && text.contains("address in use") {
                return None;
            }
            assert!(Instant::now() < deadline, "no {needle:?} on stderr:\n{text}");
            std::thread::sleep(Duration::from_millis(50));
        }
    }

    /// SIGTERM to this child only; its exit code and full stderr.
    fn stop(mut self) -> (i32, String) {
        // SAFETY: kill(2) on the pid of a child this test spawned and has not reaped.
        unsafe { libc::kill(self.child.id() as i32, libc::SIGTERM) };
        let status = self.child.wait().unwrap();
        std::thread::sleep(Duration::from_millis(100));
        (status.code().unwrap_or(-1), self.stderr.lock().unwrap().clone())
    }
}

impl Drop for Running {
    fn drop(&mut self) {
        if let Ok(None) = self.child.try_wait() {
            let _ = self.child.kill();
            let _ = self.child.wait();
        }
    }
}

/// (status, body) of a request, on `rt`.
fn call(rt: &tokio::runtime::Runtime, rb: reqwest::RequestBuilder) -> (u16, String) {
    rt.block_on(async {
        let r = rb.send().await.unwrap();
        (r.status().as_u16(), r.text().await.unwrap())
    })
}

fn client() -> reqwest::Client {
    reqwest::Client::builder().no_proxy().build().unwrap()
}

fn run_to_end(home: &Path, args: &[&str]) -> (i32, String) {
    let out = Command::new(env!("CARGO_BIN_EXE_quis"))
        .args(args)
        .env_clear()
        .env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
        .env("HOME", home)
        .env("ORG_KEY", "sk-test-EXAMPLE-org-upstream-key-0123")
        .output()
        .unwrap();
    (out.status.code().unwrap_or(-1), String::from_utf8_lossy(&out.stderr).into_owned())
}

#[test]
fn it_refuses_to_start_without_a_usable_listener() {
    let dir = tempfile::tempdir().unwrap();
    let (code, err) = run_to_end(dir.path(), &["gateway"]);
    assert_eq!(code, 11, "{err}");
    assert!(err.contains("--config gateway.yaml is required"), "{err}");

    let path = dir.path().join("gateway.yaml");
    for (yaml, needle) in [
        ("listen: {address: 0.0.0.0:8443, public_hosts: [gw.example.com]}\n", "listen.tls is not set"),
        ("auth: {mode: tokens}\n", "listen.address is required"),
        ("listen: [sk-test-CANARY-0123456789abcdef0123456789]\n", "gateway config listen"),
        ("listen: {address: '127.0.0.1:1', tls: {cert: missing.pem, key: missing.pem}}\n", "listen.tls.cert"),
    ] {
        std::fs::write(&path, yaml).unwrap();
        let (code, err) = run_to_end(dir.path(), &["gateway", "--config", path.to_str().unwrap()]);
        assert_eq!(code, 11, "{yaml}: {err}");
        assert!(err.contains(needle) && err.contains("cannot start"), "{yaml}: {err}");
        assert!(!err.contains("CANARY"), "{err}");
    }
}

#[test]
fn it_starts_serves_and_stops_cleanly() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let (origin, mock) = rt.block_on(common::start_mock());
    let dir = tempfile::tempdir().unwrap();
    let shapes = dir.path().join("shapes");
    let (gw, port, err) = start_on_a_free_port(
        dir.path(),
        &|port| setup(dir.path(), port, &origin, "models: [{id: claude-test}]", None),
        &["--record-shapes", shapes.to_str().unwrap()],
        &[("HTTPS_PROXY", "http://user:CANARY@proxy.example.com:3128"), ("SSL_CERT_FILE", "/nonexistent")],
        "quis gateway: ready",
    );
    assert!(err.contains("ignoring HTTPS_PROXY, SSL_CERT_FILE from the environment"), "{err}");
    assert!(err.contains("auth: tokens file") && err.contains("upstream: anthropic-compatible"), "{err}");
    assert!(err.contains("server tools: refused") && err.contains("recording request shapes"), "{err}");
    assert!(!err.contains("CANARY") && !err.contains("EXAMPLE-org"), "{err}");

    let base = format!("http://127.0.0.1:{port}");
    let client = client();
    assert_eq!(call(&rt, client.get(format!("{base}/readyz"))).0, 200);
    let body = serde_json::json!({"model": "claude-test", "max_tokens": 5,
        "messages": [{"role": "user", "content": "hello from the cli test"}]});
    let (status, text) = call(&rt, client.post(format!("{base}/v1/messages")).bearer_auth(TOKEN).json(&body));
    assert_eq!(status, 200, "{text}");
    assert_eq!(mock.requests().len(), 1);
    assert_eq!(std::fs::read_dir(&shapes).unwrap().count(), 1, "one shape recorded");

    let (code, err) = gw.stop();
    assert_eq!(code, 0, "{err}");
    assert!(err.contains("quis gateway: 1 session · checked"), "{err}");
    // The request line: counts and hashes only.
    let line = err.lines().find(|l| l.contains("quis::gateway") && l.contains("route=")).expect("a request line");
    assert!(line.contains("status=200") && line.contains("principal=") && !line.contains("alice"), "{line}");
}

#[test]
fn a_circuit_with_aliases_is_refused_before_loading_and_the_gateway_starts_blocked() {
    // The pre-load check, as every command reads a circuit: a place and a kind, never the text.
    let rt = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let segment = include_str!("../../aam-core/circuits/segment.v1.yml");
    let circuit = format!("{segment}s0: &CANARY {}\ns1: [{}]\n", "x".repeat(1_000), ["*CANARY"; 10].join(", "));
    std::fs::write(dir.path().join("aliased.yml"), circuit).unwrap();
    let (gw, port, err) =
        start_on_a_free_port(dir.path(), &|port| setup(dir.path(), port, "http://127.0.0.1:9", "", Some("circuit:\n  mode: on\n  path: aliased.yml\n")), &[], &[], "NOT ready");
    assert!(err.contains("starts blocked") && err.contains("circuit.path: line ") && err.contains("an anchor or an alias"), "{err}");
    assert!(!err.contains("CANARY"), "{err}");
    let body = serde_json::json!({"model": "c", "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]});
    let (_, text) = call(&rt, client().post(format!("http://127.0.0.1:{port}/v1/messages")).bearer_auth(TOKEN).json(&body));
    assert!(text.contains("config.invalid"), "{text}");
    drop(gw.stop());
}

#[test]
fn an_invalid_judging_config_starts_blocked_and_fail_open_is_loud() {
    let rt = tokio::runtime::Runtime::new().unwrap();
    let dir = tempfile::tempdir().unwrap();
    let (gw, port, err) = start_on_a_free_port(
        dir.path(),
        &|port| setup(dir.path(), port, "http://127.0.0.1:9", "", Some("custom_terms:\n  - {value: sk-test-CANARY-term, category: lower}\n")),
        &[],
        &[],
        "NOT ready",
    );
    assert!(err.contains("starts blocked") && err.contains("custom_terms[0].category"), "{err}");
    assert!(!err.contains("CANARY"), "{err}");
    let base = format!("http://127.0.0.1:{port}");
    let client = client();
    assert_eq!(call(&rt, client.get(format!("{base}/readyz"))).0, 503);
    let body = serde_json::json!({"model": "c", "max_tokens": 5, "messages": [{"role": "user", "content": "hi"}]});
    let (_, text) = call(&rt, client.post(format!("{base}/v1/messages")).bearer_auth(TOKEN).json(&body));
    assert!(text.contains("config.invalid"), "{text}");
    drop(gw.stop());

    // `fail_mode: open` lets prompts pass only without the hosted gate: said where there is one.
    let hybrid = "fail_mode: open\nremote:\n  url: http://127.0.0.1:9\n  sync: false\n";
    for (aam, env, warned) in [("fail_mode: open\n", &[][..], false), (hybrid, &[("QUIS_API_KEY", "am_test_key")][..], true)] {
        let (gw, _, err) = start_on_a_free_port(dir.path(), &|port| setup(dir.path(), port, "http://127.0.0.1:9", "", Some(aam)), &[], env, "quis gateway: ready");
        assert_eq!(err.contains("WARNING: fail_mode: open"), warned, "{err}");
        drop(gw.stop());
    }
}
