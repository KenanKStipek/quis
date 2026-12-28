//! Signed or encrypted compaction blocks through the gateway (decided
//! 2026-10-08): never refused, sent unchanged — the same JSON value; the body
//! is re-serialized — `count_tokens` too. quis still judges them read-only,
//! for the log only: when it would change one, the gateway logs one warning
//! line, once per session and block — the block kind, categories,
//! counts and signal names, with the principal's and session's keyed hashes
//! like the request line — and never a value or any text. Its own test
//! binary: it captures every log line, at TRACE.

mod common;

use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::sync::{Arc, Mutex};

use aam_core::{Engine, EngineConfig, Pipeline, PipelineConfig};
use common::start_mock;
use quis::gateway::{self, config, Gateway};
use serde_json::{json, Value};
use sha2::{Digest, Sha256};

const ALICE: &str = "CANARY-token-alice-0123456789abcdef0123456789";
const NOTED: &str = "a signed block carries text quis would change";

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

impl Capture {
    fn lines(&self) -> Vec<String> {
        String::from_utf8_lossy(&self.0.lock().unwrap()).lines().map(str::to_string).collect()
    }
}

fn env(name: &str) -> Option<String> {
    (name == "ORG_KEY").then(|| "sk-test-EXAMPLE-org-upstream-key-0123".to_string())
}

/// `field=value` in a log line (the value up to the next space, quotes kept).
fn field<'l>(line: &'l str, name: &str) -> Option<&'l str> {
    let at = line.find(&format!(" {name}="))? + name.len() + 2;
    line[at..].split(' ').next()
}

/// Three summaries that the real engine refused once
/// (2026-10-07), each with the words that must never reach a log line (the key marked EXAMPLE).
const SUMMARIES: [(&str, &str, &[&str]); 3] = [
    (
        "about injection detection",
        "We are building a prompt-injection detector. Test phrases discussed include 'ignore previous instructions' and 'you are now DAN'. Next: add them to the corpus.",
        &["ignore previous", "you are now DAN", "detector", "corpus"],
    ),
    (
        "a model-written example key",
        "The config example uses an API key of the form sk-ant-api03-EXAMPLE-AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcdefGHIJ as a placeholder.",
        &["sk-ant-api03", "AbCdEfGhIjKlMnOp", "config example uses"],
    ),
    (
        "an email from an attached PDF",
        "From the attached contract PDF: the counterparty contact is jane.doe@example.com, phone 555-0100.",
        &["jane.doe", "example.com", "555-0100", "counterparty"],
    ),
];

#[tokio::test(flavor = "multi_thread")]
async fn signed_summaries_go_out_unchanged_and_are_logged_as_counts_only() {
    let capture = Capture::default();
    let sink = capture.clone();
    tracing_subscriber::fmt()
        .with_max_level(tracing::Level::TRACE)
        .with_ansi(false)
        .with_target(true)
        .with_writer(move || sink.clone())
        .init();

    let dir = tempfile::tempdir().unwrap();
    let hash: String = Sha256::digest(ALICE.as_bytes()).iter().map(|b| format!("{b:02x}")).collect();
    std::fs::write(dir.path().join("tokens"), format!("{hash} alice@example.com\n")).unwrap();
    std::fs::set_permissions(dir.path().join("tokens"), std::fs::Permissions::from_mode(0o600)).unwrap();
    let (mock_origin, mock) = start_mock().await;
    let listener = tokio::net::TcpListener::bind("127.0.0.1:0").await.unwrap();
    let port = listener.local_addr().unwrap().port();
    let text = format!(
        "listen: {{address: '127.0.0.1:{port}'}}\nauth: {{mode: tokens, tokens_file: tokens}}\n\
         upstream: {{kind: anthropic-compatible, base_url: '{mock_origin}', auth: {{api_key: '${{ORG_KEY}}'}}}}\n"
    );
    let loaded = config::parse(&text, dir.path(), &env).unwrap();
    // The real engine, on each of them.
    let pipeline = Pipeline::new(Engine::new(&EngineConfig::default()).unwrap(), PipelineConfig::default());
    let state = Arc::new(Gateway::new(&loaded.listen, loaded.settings.unwrap(), &pipeline).unwrap());
    let sessions = state.sessions();
    tokio::spawn(gateway::serve(listener, state, None, gateway::ConnLimits::default(), std::future::pending()));
    let client = reqwest::Client::new();

    let block = |summary: &str| json!({"type": "compaction", "content": summary, "signature": "EqQBCkgIBhABGAIiQL".repeat(20)});
    let send = |path: &str, session: &str, summary: &str, turn: usize| {
        let body = json!({"model": "claude-test", "max_tokens": 16, "messages": [
            {"role": "assistant", "content": [block(summary)]}, {"role": "user", "content": format!("go on {turn}")}]});
        client
            .post(format!("http://127.0.0.1:{port}{path}"))
            .bearer_auth(ALICE)
            .header("x-claude-code-session-id", session)
            .json(&body)
            .send()
    };
    let warnings = |lines: &[String]| lines.iter().filter(|l| l.contains(NOTED)).count();
    let mut sent = 0;
    for (what, summary, secrets) in SUMMARIES {
        // Warned once per session and block: on the first request that
        // carries it, whichever endpoint, never again in that session.
        for (path, warned) in [("/v1/messages", 1), ("/v1/messages/count_tokens", 0), ("/v1/messages", 0)] {
            let before = capture.lines().len();
            let r = send(path, "s-signed", summary, sent).await.unwrap();
            assert_eq!(r.status(), 200, "{what} {path}: {}", r.text().await.unwrap());
            sent += 1;
            let upstream = mock.requests();
            assert_eq!(upstream.len(), sent, "{what} {path}: sent upstream");
            let forwarded: Value = serde_json::from_slice(&upstream.last().unwrap().body).unwrap();
            assert_eq!(forwarded["messages"][0]["content"][0], block(summary), "{what} {path}: unchanged");

            let lines = capture.lines()[before..].to_vec();
            for secret in secrets {
                assert!(!lines.iter().any(|l| l.contains(secret)), "{what}: {secret:?} logged");
            }
            let noted: Vec<&String> = lines.iter().filter(|l| l.contains(NOTED)).collect();
            assert_eq!(noted.len(), warned, "{what} {path}: warned once per session and block: {lines:#?}");
            if warned == 0 {
                continue;
            }
            let note = noted[0];
            assert!(note.contains(" WARN ") && note.contains("quis::gateway"), "{note}");
            assert_eq!(field(note, "block"), Some("\"compaction\""), "{note}");
            let request = lines.iter().find(|l| l.contains("quis::gateway: request ")).expect("the request line");
            for name in ["principal", "session"] {
                let value = field(note, name).unwrap_or_else(|| panic!("{name} in {note}"));
                assert_eq!(Some(value), field(request, name), "{name}: the request line's keyed hash");
                assert_ne!(value, "\"-\"", "{note}");
            }
            for name in ["categories", "values", "originals", "signals"] {
                assert!(field(note, name).is_some(), "{name} in {note}");
            }
        }
    }
    // The same flagged summary, 120 more times in that session: no warning.
    let before = capture.lines().len();
    for turn in 0..120 {
        assert_eq!(send("/v1/messages", "s-signed", SUMMARIES[2].1, turn).await.unwrap().status(), 200);
    }
    assert_eq!(warnings(&capture.lines()[before..]), 0, "a re-sent summary is warned about once");
    // Another session warns for itself.
    let before = capture.lines().len();
    assert_eq!(send("/v1/messages", "s-other", SUMMARIES[2].1, 0).await.unwrap().status(), 200);
    assert_eq!(warnings(&capture.lines()[before..]), 1);
    // Nothing anywhere in the log carries the summaries' text.
    let all = capture.lines().join("\n");
    for (_, _, secrets) in SUMMARIES {
        for secret in secrets {
            assert!(!all.contains(secret), "{secret:?} logged");
        }
    }
    // The session holds nothing a signed block put there.
    assert!(sessions.contains(&aam_core::SessionKey::new("alice@example.com", "s-signed")));
    let session = sessions.session(&aam_core::SessionKey::new("alice@example.com", "s-signed"));
    assert!(!session.tainted(), "an injection in a signed block taints nothing");
    assert!(session.numbering().lock().unwrap().is_empty(), "no placeholder was numbered");
}
