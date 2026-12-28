//! `judge --stream` against writers that close part-way (the library API, so the
//! moment the output closes is exact) and against a gate that breaks the
//! one-verdict-per-stream rule.

mod client;

use std::io::{self, Write};

use client::mock::{MockServer, Reply};
use quis_cli::api::Client;
use quis_cli::judge::{run_stream, Options};
use quis_cli::render::Style;

fn sse(event: &str, data: serde_json::Value) -> String {
    format!("event: {event}\ndata: {data}\n\n")
}

fn signal() -> String {
    sse(
        "signal",
        serde_json::json!({"category": "pattern", "name": "pattern.x", "span": [0, 3], "score": 0.5}),
    )
}

fn verdict(action: &str) -> String {
    sse(
        "verdict",
        serde_json::json!({
            "action": action, "risk_score": 0.9, "signals": [],
            "output_prompt": if action == "reject" { serde_json::Value::Null } else { "x".into() },
            "policy_id": "default", "policy_version": "1"
        }),
    )
}

fn done() -> String {
    sse("done", serde_json::json!({}))
}

fn options(json: bool) -> Options {
    Options {
        json,
        style: Style::PLAIN,
        policy_id: None,
        target_model: None,
        map_sink: None,
    }
}

/// Accepts `budget` writes, then fails like a closed pipe. `emit` is one write
/// per line or frame, so the budget counts what the run printed.
struct ClosesAfterWrites {
    budget: usize,
    taken: String,
}

impl Write for ClosesAfterWrites {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        if self.budget == 0 {
            return Err(io::ErrorKind::BrokenPipe.into());
        }
        self.budget -= 1;
        self.taken.push_str(&String::from_utf8_lossy(buf));
        Ok(buf.len())
    }
    fn flush(&mut self) -> io::Result<()> {
        Ok(())
    }
}

fn run(chunks: Vec<String>, json: bool, budget: usize) -> (u8, String, String) {
    let server = MockServer::start(move |_| Reply::Sse(chunks.clone()));
    let client = Client::new(&server.url, Some("sk-test-CANARY-key".into())).unwrap();
    let mut out = ClosesAfterWrites {
        budget,
        taken: String::new(),
    };
    let mut err = Vec::new();
    let code = run_stream(&client, "doc".into(), &options(json), &mut out, &mut err);
    (code, out.taken, String::from_utf8(err).unwrap())
}

#[test]
fn a_delivered_verdict_keeps_its_exit_code_when_only_done_is_lost() {
    // JSON: signal, verdict, done are three writes; the pipe closes before `done`.
    let (code, out, err) = run(vec![signal(), verdict("reject"), done()], true, 2);
    assert_eq!(
        code, 1,
        "the reader saw the verdict; losing `done` costs nothing"
    );
    assert!(out.contains("\"event\":\"verdict\"") && !out.contains("\"event\":\"done\""));
    assert!(err.is_empty(), "{err}");
}

#[test]
fn a_closed_stream_in_human_mode_before_the_verdict_exits_16() {
    // Human: the signal line is write 1; the blank line before the frame fails.
    let (code, out, err) = run(vec![signal(), verdict("allow"), done()], false, 1);
    assert_eq!(code, 16, "an unseen verdict is not an allow");
    assert!(
        out.contains("pattern.x") && !out.contains("ARCHANGEL"),
        "{out}"
    );
    assert!(err.is_empty(), "nothing further is printed: {err}");
}

#[test]
fn a_closed_stream_in_human_mode_after_the_frame_is_still_the_verdict() {
    // Human: signal, blank line, frame; nothing is printed for `done`.
    let (code, out, _) = run(vec![signal(), verdict("reject"), done()], false, 3);
    assert_eq!(code, 1);
    assert!(out.contains("ARCHANGEL"), "{out}");
}

#[test]
fn a_second_verdict_is_ignored_and_cannot_change_the_exit_code() {
    let (code, out, err) = run(
        vec![verdict("allow"), verdict("reject"), done()],
        true,
        usize::MAX,
    );
    assert_eq!(code, 0, "{out}");
    assert_eq!(out.matches("\"event\":\"verdict\"").count(), 1, "{out}");
    assert!(!out.contains("reject"), "{out}");
    assert!(err.is_empty(), "{err}");

    // Human mode: one frame.
    let (code, out, _) = run(
        vec![verdict("allow"), verdict("reject"), done()],
        false,
        usize::MAX,
    );
    assert_eq!(code, 0);
    assert_eq!(out.matches("ARCHANGEL").count(), 1, "{out}");
}
