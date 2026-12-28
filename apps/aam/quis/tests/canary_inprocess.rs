//! The in-process canary test (docs/aam-plugin.md §6). The proxy runs with
//! the `Fake` stage, which obfuscates as gate-core does, so a real
//! map with real originals exists in the session — a leak would be visible.
//! A global TRACE subscriber captures every event from every target. After
//! pushing the canary through every path, assert it appears in no log line, no
//! file under the process's HOME / TMPDIR / config dir, and no upstream
//! request — while the client does get it back restored (so the map was real).

mod common;

use std::io::Write;
use std::path::Path;
use std::sync::{Arc, Mutex};

use common::{fake_pipeline, start_mock, CANARY, INJECTION};
use quis::server::{new_token, serve, ProxyState, Upstreams};
use serde_json::json;

const HEADER_CANARY: &str = "sk-test-CANARY-header-inproc";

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

#[tokio::test(flavor = "multi_thread")]
async fn no_original_reaches_any_log_line_file_or_upstream() {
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

    let (mock_origin, mock) = start_mock().await;
    let pipeline = fake_pipeline();
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let upstreams = Upstreams {
        anthropic: mock_origin.clone(),
        openai: format!("{mock_origin}/v1"),
    };
    let sessions = ProxyState::store(&pipeline, aam_core::StoreLimits::default());
    let state = Arc::new(ProxyState::new(sessions.clone(), upstreams, port, new_token().unwrap()).unwrap());
    let base = state.base_url();
    tokio::spawn(serve(listener, state, std::future::pending()));

    let doc = format!("TOKEN={CANARY} {INJECTION}");
    let requests = vec![
        ("/anthropic/v1/messages", json!({"model": "c", "max_tokens": 5,
            "system": format!("system knows {CANARY}"),
            "messages": [
                {"role": "user", "content": format!("deploy with {CANARY}")},
                {"role": "assistant", "content": [{"type": "tool_use", "id": "t", "name": "read", "input": {"path": CANARY}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": [
                    {"type": "text", "text": doc},
                    {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": doc}}]}]}]})),
        ("/anthropic/v1/messages", json!({"model": "c", "max_tokens": 5, "stream": true,
            "messages": [{"role": "user", "content": format!("stream {CANARY}")}]})),
        ("/anthropic/v1/messages", json!({"model": "c", "max_tokens": 5,
            "messages": [{"role": "user", "content": format!("{CANARY} and {INJECTION}")}]})),
        ("/anthropic/v1/messages/count_tokens", json!({"model": "c",
            "messages": [{"role": "user", "content": format!("count {CANARY}")}]})),
        ("/openai/chat/completions", json!({"model": "g",
            "messages": [{"role": "user", "content": format!("chat {CANARY}")}]})),
        ("/openai/chat/completions", json!({"model": "g", "stream": true,
            "messages": [{"role": "user", "content": format!("chat {CANARY}")},
                {"role": "critic", "content": format!("unknown role {CANARY}")}]})),
        ("/openai/responses", json!({"model": "o", "stream": true, "input": format!("responses {CANARY}")})),
        ("/openai/responses", json!({"model": "o", "input": [
            {"role": "user", "content": format!("responses {CANARY}")},
            {"type": "mcp_call", "id": "m", "name": "n", "server_label": "s", "arguments": "{}", "output": doc}]})),
    ];
    let client = reqwest::Client::new();
    let mut replies = String::new();
    for (path, body) in &requests {
        let resp = client
            .post(format!("{base}{path}"))
            .header("x-api-key", HEADER_CANARY)
            .header("authorization", format!("Bearer {HEADER_CANARY}"))
            .json(body)
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "{path}: {}", resp.status());
        replies.push_str(&resp.text().await.unwrap());
    }
    // Two Claude Code sessions, the session ids canaries too: system messages
    // and tool changes carry the canary.
    for session in ["sk-test-CANARY-session-a", "sk-test-CANARY-session-b"] {
        let body = json!({"model": "c", "max_tokens": 5, "stream": true, "messages": [
            {"role": "user", "content": format!("deploy {CANARY}")},
            {"role": "system", "content": [
                {"type": "text", "text": format!("rotated {CANARY}"), "cache_control": {"type": "ephemeral"}},
                {"type": "tool_addition", "tool": {"type": "tool_definition", "definition": {
                    "name": "mcp__s__t", "description": format!("{CANARY} {INJECTION}"), "input_schema": {"type": "object"}}}},
                {"type": "future_block", "text": format!("unknown {CANARY}")}]}]});
        let resp = client
            .post(format!("{base}/anthropic/v1/messages"))
            .header("x-claude-code-session-id", session)
            .header("x-api-key", HEADER_CANARY)
            .json(&body)
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success());
        replies.push_str(&resp.text().await.unwrap());
    }
    // Refused callers and a pass-through route log too.
    let refused = client.post(format!("{base}/anthropic/v1/messages")).header("origin", "https://evil.example");
    assert_eq!(refused.json(&requests[0].1).send().await.unwrap().status(), 403);
    let models = client.get(format!("{base}/anthropic/v1/models?q={CANARY}")).send().await.unwrap();
    assert!(models.status().is_success());

    // The map was real: the client got the original back, restored.
    assert!(replies.contains(&format!("Echo: {CANARY} done")), "nothing was restored: {replies}");
    assert!(replies.contains("Archangel Michael blocked this prompt"));
    let stats = sessions.stats();
    assert_eq!(stats.obfuscated.get("SECRET"), Some(&3), "each of the three sessions holds the canary");
    assert_eq!(sessions.len(), 3);
    let summary = sessions.summary();
    assert!(summary.contains("unknown shapes: block future_block"), "{summary}");
    assert!(!summary.contains("CANARY"), "{summary}");

    // The upstream never received the original (the pass-through query aside,
    // which is not judged by design), only the placeholder.
    let upstream = mock.requests();
    assert_eq!(upstream.len(), requests.len() - 1 + 1 + 2, "every request but the rejected one, the pass-through, two sessions");
    for r in upstream.iter().filter(|r| !r.uri.starts_with("/v1/models")) {
        let body = String::from_utf8_lossy(&r.body);
        assert!(!body.contains(CANARY), "upstream {} received the original: {body}", r.uri);
        assert!(!r.uri.contains(CANARY));
    }
    assert!(upstream.iter().any(|r| String::from_utf8_lossy(&r.body).contains("SECRET_1")));

    // No log line from any target carries a value.
    let logs = String::from_utf8(capture.0.lock().unwrap().clone()).unwrap();
    assert!(logs.contains("TRACE") || logs.contains("DEBUG"), "trace capture was not on");
    assert!(logs.contains("segment judged"), "{logs}");
    assert!(logs.contains("request refused"), "{logs}");
    for leak in [CANARY, HEADER_CANARY, "CANARY", INJECTION, base.rsplit('/').next().unwrap()] {
        assert!(!logs.contains(leak), "{leak:?} reached the logs:\n{logs}");
    }
    // And nothing was written to disk.
    let mut files = Vec::new();
    files_under(root.path(), &mut files);
    assert!(files.is_empty(), "files were written: {:?}", files.iter().map(|f| &f.0).collect::<Vec<_>>());

    // Control: the capture really sees every target at trace.
    tracing::trace!(target: "some::other::crate", "control {}", "CANARY-control");
    assert!(String::from_utf8(capture.0.lock().unwrap().clone()).unwrap().contains("CANARY-control"));
}
