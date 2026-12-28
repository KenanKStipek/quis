//! Invariant #3, fail closed: a verdict nobody received is not an allow. If stdout
//! closes (`| head -1`) before a stream's verdict, or before stdin is exhausted,
//! the run exits with code 16 and prints nothing further.

#![cfg(unix)]

mod client;

use std::io::{BufRead, BufReader, Read, Write};
use std::process::Stdio;

use client::mock::{MockServer, Reply};
use client::Sandbox;

const OUTPUT_CLOSED: i32 = 16;

/// Start `cmd` with its stdout piped, read one line, close the pipe, and report
/// how the child ended: (exit code, the line read, stderr).
fn read_one_line_then_close(
    mut cmd: std::process::Command,
    stdin: Option<String>,
) -> (i32, String, String) {
    cmd.stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    let mut stdin_pipe = child.stdin.take().unwrap();
    let feeder = std::thread::spawn(move || {
        if let Some(text) = stdin {
            // The child stops reading once its output is gone; ignore EPIPE.
            let _ = stdin_pipe.write_all(text.as_bytes());
        }
    });
    let mut first = String::new();
    {
        let mut out = BufReader::new(child.stdout.take().unwrap());
        out.read_line(&mut first).unwrap();
        // `out` drops here: the reader is gone.
    }
    let mut stderr = String::new();
    child
        .stderr
        .take()
        .unwrap()
        .read_to_string(&mut stderr)
        .unwrap();
    let status = child.wait().unwrap();
    feeder.join().unwrap();
    (status.code().unwrap_or(-1), first, stderr)
}

fn signal_event(i: usize) -> String {
    let data = serde_json::json!({
        "category": "pattern", "name": format!("pattern.n{i}"), "span": [0, 3], "score": 0.5
    });
    format!("event: signal\ndata: {data}\n\n")
}

#[test]
fn stream_with_stdout_closed_before_the_verdict_exits_16_and_prints_nothing_more() {
    let server = MockServer::start(|_| {
        // One big first chunk: far more than a pipe holds, so the CLI is still
        // writing signals when the reader leaves. The verdict follows later.
        let signals: String = (0..6000).map(signal_event).collect();
        let verdict = serde_json::json!({
            "action": "allow", "risk_score": 0.0, "signals": [],
            "output_prompt": "x", "policy_id": "default", "policy_version": "1"
        });
        Reply::Sse(vec![
            signals,
            format!("event: verdict\ndata: {verdict}\n\n"),
            "event: done\ndata: {}\n\n".to_string(),
        ])
    });
    let sb = Sandbox::new();
    let doc = sb.dir.path().join("doc.md");
    std::fs::write(&doc, "hello").unwrap();
    let mut cmd = sb.command();
    cmd.args([
        "judge",
        "--stream",
        doc.to_str().unwrap(),
        "--json",
        "--api-url",
        &server.url,
    ])
    .env("QUIS_API_KEY", "sk-test-CANARY-key");
    let (code, first, stderr) = read_one_line_then_close(cmd, None);
    assert!(first.contains("\"event\":\"signal\""), "{first}");
    assert_eq!(code, OUTPUT_CLOSED, "an unseen verdict is not an allow");
    assert!(stderr.is_empty(), "nothing further is printed: {stderr}");
}

#[test]
fn stdin_with_stdout_closed_before_it_is_exhausted_exits_16_and_prints_nothing_more() {
    let sb = Sandbox::new();
    // Every line is clean, so a run that ignored the closed output would exit 0.
    let input = "What is the capital of France?\n".repeat(4000);
    let mut cmd = sb.command();
    cmd.args(["judge", "-", "--json"]);
    let (code, first, stderr) = read_one_line_then_close(cmd, Some(input));
    assert!(first.contains("\"action\":\"allow\""), "{first}");
    assert_eq!(code, OUTPUT_CLOSED, "unjudged lines are not an allow");
    assert!(stderr.is_empty(), "nothing further is printed: {stderr}");
}

#[test]
fn a_single_verdict_with_stdout_closed_exits_16() {
    let sb = Sandbox::new();
    // A pipe whose read end is closed before the child starts: its first write always fails.
    let (reader, writer) = std::io::pipe().unwrap();
    drop(reader);
    let mut cmd = sb.command();
    cmd.args(["judge", "hello", "--json"])
        .stdin(Stdio::null())
        .stdout(writer)
        .stderr(Stdio::piped());
    let child = cmd.spawn().unwrap();
    drop(cmd);
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(OUTPUT_CLOSED));
    assert!(out.stderr.is_empty());
}

#[test]
fn restore_with_stdout_closed_exits_16() {
    let sb = Sandbox::new();
    let map = sb.dir.path().join("map.json");
    std::fs::write(&map, "{\"SECRET_1\":\"x\"}").unwrap();
    let mut cmd = sb.command();
    cmd.args(["restore", "--map", map.to_str().unwrap()])
        .stdin(Stdio::piped())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped());
    let mut child = cmd.spawn().unwrap();
    drop(child.stdout.take());
    child
        .stdin
        .take()
        .unwrap()
        .write_all(b"SECRET_1 and more text")
        .unwrap();
    let out = child.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(OUTPUT_CLOSED));
}
