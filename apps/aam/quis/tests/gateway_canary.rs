//! The gateway canary test (docs/aam-plugin.md §6): two
//! principals at maximum logging, canaries in prompt text, tokens, identity
//! headers, emails and session ids. None appears in any log line or any file
//! (shape recordings included), and neither principal's text appears in the
//! other's upstream requests. A tokens gateway and a trusted-proxy gateway.

mod common;

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::Path;
use std::sync::{Arc, Mutex};

use common::{fake_pipeline, start_mock, CANARY, INJECTION};
use quis::gateway::{self, config, shapes, Gateway};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const ALICE_TOKEN: &str = "CANARY-token-alice-0123456789abcdef0123456789";
const BOB_TOKEN: &str = "CANARY-token-bob-0123456789abcdef0123456789ab";
const ALICE_TEXT: &str = "CANARY-alice-plain-words";
const BOB_TEXT: &str = "CANARY-bob-plain-words";
const FRONT_SECRET: &str = "CANARY-front-gateway-secret-0123456789abcdef";
/// Lower-case snake_case canaries: they read like API type names, which the
/// upper-case ones never do.
const LOWER: &[&str] = &["project_bluebird_merger", "jane_doe_diagnosis_hiv", "lower_canary_metadata", "lower_canary_schema"];

#[derive(Clone, Default)]
struct Capture(Arc<Mutex<Vec<u8>>>);

impl Write for Capture {
    fn write(&mut self, buf: &[u8]) -> std::io::Result<usize> {
        self.0.lock().unwrap().extend_from_slice(buf);
        Ok(buf.len())
    }
    fn flush(&mut self) -> std::io::Result<()> {
        Ok(())
    }
}

fn files_under(dir: &Path, out: &mut Vec<(String, Vec<u8>)>) {
    for entry in std::fs::read_dir(dir).unwrap() {
        let entry = entry.unwrap();
        let path = entry.path();
        if entry.file_type().unwrap().is_dir() {
            files_under(&path, out);
        } else {
            out.push((path.display().to_string(), std::fs::read(&path).unwrap_or_default()));
        }
    }
}

fn env(name: &str) -> Option<String> {
    match name {
        "ORG_KEY" => Some("sk-test-EXAMPLE-org-upstream-key-0123".into()),
        "FRONT_SECRET" => Some(FRONT_SECRET.into()),
        _ => None,
    }
}

async fn start(auth: &str, mock_origin: &str, conf: &Path, shapes_dir: &Path) -> String {
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let text = format!(
        "listen: {{address: '127.0.0.1:{port}'}}\n{auth}\n\
         upstream: {{kind: anthropic-compatible, base_url: '{mock_origin}', auth: {{api_key: '${{ORG_KEY}}'}}}}\n\
         models: [{{id: claude-test}}]\n"
    );
    let loaded = config::parse(&text, conf, &env).unwrap();
    let state = Gateway::new(&loaded.listen, loaded.settings.unwrap(), &fake_pipeline())
        .unwrap()
        .with_shapes(shapes::Recorder::new(shapes_dir).unwrap());
    tokio::spawn(gateway::serve(listener, Arc::new(state), None, gateway::ConnLimits::default(), std::future::pending()));
    format!("http://127.0.0.1:{port}")
}

/// Every judged shape a Claude Code session sends, carrying `text`.
fn bodies(text: &str) -> Vec<(&'static str, Value)> {
    let doc = format!("TOKEN={CANARY} {INJECTION} {text}");
    vec![
        ("/v1/messages?beta=true", json!({"model": "claude-test", "max_tokens": 5,
            "metadata": {"user_id": "u", "type": LOWER[2]},
            "system": [{"type": "text", "text": format!("system {text}")}],
            "tools": [{"name": "mcp__s__t", "description": format!("{text} {INJECTION}"), "input_schema": {"type": "object",
                "properties": {"k": {"type": LOWER[3]}}}}],
            "messages": [
                {"role": "user", "content": format!("deploy with {CANARY} {text}")},
                {"role": "assistant", "content": [{"type": "tool_use", "id": "t", "name": "read",
                    "input": {"path": text, "type": LOWER[0], "metadata": {"type": LOWER[1]}}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": [
                    {"type": "text", "text": doc}]}]},
                {"role": "system", "content": [{"type": "text", "text": format!("note {text}")},
                    {"type": "tool_addition", "tool": {"type": "tool_definition", "definition": {
                        "name": "mcp__s__u", "description": format!("{CANARY} {text}"), "input_schema": {"type": "object"}}}}]},
                {"role": "assistant", "content": [{"type": "compaction", "content": format!("summary {CANARY} {text}")}]},
                {"role": "user", "content": format!("go on {text}")}]})),
        ("/v1/messages", json!({"model": "claude-test", "max_tokens": 5, "stream": true,
            "messages": [{"role": "user", "content": format!("stream {CANARY} {text}")}]})),
        ("/v1/messages", json!({"model": "claude-test", "max_tokens": 5,
            "messages": [{"role": "user", "content": format!("{CANARY} {INJECTION} {text}")}]})),
        ("/v1/messages/count_tokens", json!({"model": "claude-test",
            "messages": [{"role": "user", "content": format!("count {CANARY} {text}")}]})),
        ("/v1/messages", json!({"model": "claude-test", "max_tokens": 5,
            "tools": [{"type": "web_search_20250305", "name": "web_search"}],
            "messages": [{"role": "user", "content": format!("search {CANARY} {text}")}]})),
    ]
}

#[tokio::test(flavor = "multi_thread")]
async fn two_principals_at_maximum_logging_leak_nothing() {
    // The operator's files live outside the sandbox: they are inputs.
    let conf = tempfile::tempdir().unwrap();
    // Sandbox the process's writable locations before anything else runs.
    let root = tempfile::tempdir().unwrap();
    for (var, dir) in [("HOME", "home"), ("TMPDIR", "tmp"), ("XDG_CONFIG_HOME", "config")] {
        let d = root.path().join(dir);
        std::fs::create_dir_all(&d).unwrap();
        std::env::set_var(var, &d);
    }
    let capture = Capture::default();
    let sink = capture.clone();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_target(true)
        .with_writer(move || sink.clone())
        .init();

    let hash = |t: &str| -> String { Sha256::digest(t.as_bytes()).iter().map(|b| format!("{b:02x}")).collect() };
    let tokens = conf.path().join("tokens");
    std::fs::write(&tokens, format!("{} alice@example.com\n{} bob@example.com\n", hash(ALICE_TOKEN), hash(BOB_TOKEN))).unwrap();
    std::fs::set_permissions(&tokens, std::fs::Permissions::from_mode(0o600)).unwrap();
    let shapes_dir = root.path().join("tmp/shapes");

    let (mock_origin, mock) = start_mock().await;
    let by_token = start("auth: {mode: tokens, tokens_file: tokens}", &mock_origin, conf.path(), &shapes_dir).await;
    let by_proxy = start(
        "auth: {mode: trusted-proxy, trusted_proxy: {secret: '${FRONT_SECRET}'}}",
        &mock_origin,
        conf.path(),
        &shapes_dir,
    )
    .await;

    let client = reqwest::Client::new();
    let mut replies = String::new();
    let people = [
        ("alice", ALICE_TOKEN, ALICE_TEXT, "CANARY-session-alice", "CANARY-idp-sub-alice"),
        ("bob", BOB_TOKEN, BOB_TEXT, "CANARY-session-bob", "CANARY-idp-sub-bob"),
    ];
    for (who, token, text, session, sub) in people {
        for (path, body) in bodies(text) {
            for (origin, by_identity) in [(&by_token, false), (&by_proxy, true)] {
                let mut rb = client
                    .post(format!("{origin}{path}"))
                    .header("x-claude-code-session-id", session)
                    .header("anthropic-version", "2023-06-01")
                    .header("cookie", format!("sid={token}"))
                    .json(&body);
                rb = if by_identity {
                    rb.header("x-api-key", FRONT_SECRET)
                        .header("x-claude-gateway-user-id", sub)
                        .header("x-claude-gateway-user-email", format!("{who}@example.com"))
                        .header("x-litellm-end-user-id", format!("{who}@example.com"))
                } else {
                    rb.bearer_auth(token)
                };
                let resp = rb.send().await.unwrap();
                let status = resp.status().as_u16();
                assert!(status == 200 || status == 400, "{path}: {status}");
                replies.push_str(&resp.text().await.unwrap());
            }
        }
        // Refused callers log too: a wrong token, a forged identity, a browser.
        for rb in [
            client.post(format!("{by_token}/v1/messages")).bearer_auth(format!("{token}-wrong")),
            client.post(format!("{by_proxy}/v1/messages")).header("x-claude-gateway-user-id", sub),
            client.post(format!("{by_token}/v1/messages")).bearer_auth(token).header("origin", "https://evil.example.com"),
        ] {
            let r = rb.json(&json!({"messages": [{"role": "user", "content": text}]})).send().await.unwrap();
            assert!(r.status() == 401 || r.status() == 403);
        }
        let models = client.get(format!("{by_token}/v1/models?q={text}")).bearer_auth(token).send().await.unwrap();
        assert_eq!(models.status(), 200);
    }

    // The maps were real: each principal got the original back.
    assert!(replies.contains(&format!("Echo: {CANARY} done")), "nothing was restored");
    assert!(replies.contains("Archangel Michael blocked this prompt"));
    assert!(replies.contains("Input tag 'web_search_20250305'"));

    // Upstream: no original, credential or identity — and neither principal's
    // words in the other's requests.
    let upstream = mock.requests();
    assert!(!upstream.is_empty());
    for r in &upstream {
        let body = String::from_utf8_lossy(&r.body).into_owned();
        let headers = format!("{:?}", r.headers);
        for leak in [CANARY, ALICE_TOKEN, BOB_TOKEN, FRONT_SECRET, "example.com", "idp-sub"] {
            assert!(!body.contains(leak) && !headers.contains(leak), "upstream {} carried {leak}", r.uri);
        }
        let session = r.headers.get("x-claude-code-session-id").map(|v| v.to_str().unwrap().to_string()).unwrap_or_default();
        if session.contains("alice") {
            assert!(!body.contains(BOB_TEXT), "bob's words in alice's request");
        } else {
            assert!(session.contains("bob"));
            assert!(!body.contains(ALICE_TEXT), "alice's words in bob's request");
        }
    }

    // No log line from any target carries a value.
    let logs = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("TRACE") || logs.contains("DEBUG"), "trace capture was not on");
    assert!(logs.contains("quis::gateway") && logs.contains("principal="), "{logs}");
    assert!(logs.contains(r#"categories=["SECRET"]"#), "placeholder categories are logged: {logs}");
    for leak in [
        CANARY, ALICE_TOKEN, BOB_TOKEN, ALICE_TEXT, BOB_TEXT, FRONT_SECRET, "CANARY", INJECTION, "example.com", "alice", "bob",
        "idp-sub", "session-", LOWER[0], LOWER[1], LOWER[2], LOWER[3],
    ] {
        assert!(!logs.contains(leak), "{leak:?} reached the logs:\n{logs}");
    }
    // The two principals' hashes differ (the lines can be told apart).
    let principals: std::collections::BTreeSet<&str> = logs
        .lines()
        .filter_map(|l| l.split("principal=").nth(1))
        .filter_map(|r| r.split_whitespace().next())
        .filter(|p| *p != "-" && *p != "\"-\"")
        .collect();
    assert!(principals.len() >= 4, "two principals on each of two gateways: {principals:?}");

    // Files: only the shape recordings, and they carry no value.
    let mut files = Vec::new();
    files_under(root.path(), &mut files);
    assert!(!files.is_empty(), "shapes were recorded");
    for (name, content) in &files {
        assert!(name.contains("/tmp/shapes/"), "unexpected file {name}");
        let text = String::from_utf8_lossy(content);
        for leak in ["CANARY", "example.com", "alice", "bob", "deploy", "ignore", "mcp__", "claude-test"].iter().chain(LOWER) {
            assert!(!text.contains(leak), "{leak:?} in {name}:\n{text}");
        }
    }

    // Control: the capture really sees every target at trace.
    tracing::trace!(target: "some::other::crate", "control {}", "CANARY-control");
    assert!(String::from_utf8(capture.0.lock().unwrap().clone()).unwrap().contains("CANARY-control"));
}
