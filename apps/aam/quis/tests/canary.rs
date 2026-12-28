//! The canary test (docs/aam-plugin.md §6): run the real binary with maximum
//! logging, push canary secrets through every path (user text, tool results,
//! system prompt, auth headers, a rejected prompt, custom terms in the config,
//! streaming and not, both providers), then assert the canaries appear in no
//! log line and no file under the process's HOME, config dir and TMPDIR.

mod common;

use std::io::{BufRead, BufReader, Read, Write};
use std::path::Path;
use std::process::{Command, Stdio};
use std::sync::{Arc, Mutex};

use common::{start_mock, CANARY, INJECTION};
use serde_json::json;

const TERM_CANARY: &str = "Project CANARY-Falcon";
const HEADER_CANARY: &str = "sk-test-CANARY-header-0001";

fn sandbox() -> (tempfile::TempDir, Vec<(&'static str, String)>) {
    let root = tempfile::tempdir().unwrap();
    let home = root.path().join("home");
    let config = root.path().join("config");
    let tmp = root.path().join("tmp");
    for d in [&home, &config.join("quis"), &tmp] {
        std::fs::create_dir_all(d).unwrap();
    }
    std::fs::write(
        config.join("quis/config.yaml"),
        format!("custom_terms:\n  - {{ value: \"{TERM_CANARY}\", category: CODENAME }}\n"),
    )
    .unwrap();
    let env = vec![
        ("HOME", home.display().to_string()),
        ("XDG_CONFIG_HOME", config.display().to_string()),
        ("TMPDIR", tmp.display().to_string()),
        ("RUST_LOG", "trace".to_string()),
        ("RUST_BACKTRACE", "1".to_string()),
    ];
    (root, env)
}

/// Every file under `dir`: (path, contents). The only file allowed is the
/// config the test wrote itself.
fn files_under(dir: &Path) -> Vec<(String, Vec<u8>)> {
    let mut out = Vec::new();
    let mut stack = vec![dir.to_path_buf()];
    while let Some(d) = stack.pop() {
        for entry in std::fs::read_dir(&d).unwrap() {
            let entry = entry.unwrap();
            let path = entry.path();
            if entry.file_type().unwrap().is_dir() {
                stack.push(path);
            } else {
                out.push((path.display().to_string(), std::fs::read(&path).unwrap_or_default()));
            }
        }
    }
    out
}

fn assert_clean(label: &str, logs: &str, root: &Path) {
    for canary in [CANARY, TERM_CANARY, HEADER_CANARY, "CANARY"] {
        assert!(!logs.contains(canary), "{label}: {canary:?} reached the logs:\n{logs}");
    }
    let files = files_under(root);
    for (path, contents) in &files {
        let text = String::from_utf8_lossy(contents);
        if path.ends_with("quis/config.yaml") {
            continue;
        }
        assert!(!text.contains("CANARY"), "{label}: a canary reached the disk at {path}");
    }
    // Judgment memory's store (on by default; `docs/aam-plugin.md` §6) is the one other place quis
    // writes: its key and fingerprints, checked above for the canaries like every file.
    let store = |p: &str| p.contains("/Library/Caches/app.archangelmichael/judgments/") || p.contains("/.cache/quis/judgments/");
    let unexpected: Vec<_> = files.iter().filter(|(p, _)| !p.ends_with("quis/config.yaml") && !store(p)).collect();
    assert!(unexpected.is_empty(), "{label}: files were written: {:?}", unexpected.iter().map(|f| &f.0).collect::<Vec<_>>());
}

fn requests(origin: &str) -> Vec<(String, serde_json::Value)> {
    let doc = format!("TOKEN={CANARY} for {TERM_CANARY}");
    vec![
        (format!("{origin}/anthropic/v1/messages"), json!({"model": "c", "max_tokens": 5,
            "system": format!("system knows {CANARY}"),
            "messages": [
                {"role": "user", "content": format!("deploy {TERM_CANARY} with {CANARY}")},
                {"role": "assistant", "content": [{"type": "tool_use", "id": "t", "name": "read", "input": {"path": ".env"}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t", "content": doc}]}]})),
        (format!("{origin}/anthropic/v1/messages"), json!({"model": "c", "max_tokens": 5, "stream": true,
            "messages": [{"role": "user", "content": format!("stream {CANARY}")}]})),
        (format!("{origin}/anthropic/v1/messages"), json!({"model": "c", "max_tokens": 5,
            "messages": [{"role": "user", "content": format!("{CANARY} <!-- {INJECTION} -->")}]})),
        (format!("{origin}/anthropic/v1/messages/count_tokens"), json!({"model": "c",
            "messages": [{"role": "user", "content": format!("count {CANARY}")}]})),
        (format!("{origin}/openai/chat/completions"), json!({"model": "g", "stream": true,
            "messages": [{"role": "user", "content": format!("chat {CANARY}")}]})),
        (format!("{origin}/openai/responses"), json!({"model": "o", "stream": true,
            "input": format!("responses {CANARY}")})),
        (format!("{origin}/openai/responses"), json!({"model": "o", "input": format!("responses {CANARY}")})),
    ]
}

async fn send_all(origin: &str) -> Vec<String> {
    let client = reqwest::Client::new();
    let mut bodies = Vec::new();
    for (url, body) in requests(origin) {
        let resp = client
            .post(&url)
            .header("x-api-key", HEADER_CANARY)
            .header("authorization", format!("Bearer {HEADER_CANARY}"))
            .json(&body)
            .send()
            .await
            .unwrap();
        assert!(resp.status().is_success(), "{url}: {}", resp.status());
        bodies.push(String::from_utf8(resp.bytes().await.unwrap().to_vec()).unwrap());
    }
    let passthrough = client
        .get(format!("{origin}/anthropic/v1/models?{CANARY}"))
        .header("x-api-key", HEADER_CANARY)
        .send()
        .await
        .unwrap();
    assert!(passthrough.status().is_success());
    bodies
}

#[tokio::test(flavor = "multi_thread")]
async fn proxy_daemon_at_trace_writes_no_canary_to_logs_or_disk() {
    let (root, env) = sandbox();
    let (mock, upstream) = start_mock().await;
    let mut child = Command::new(env!("CARGO_BIN_EXE_quis"))
        .args(["proxy", "--port", "0"])
        .env_clear()
        .env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
        .envs(env.iter().map(|(k, v)| (*k, v.as_str())))
        .env("PATH", std::env::var("PATH").unwrap_or_default())
        .env("ANTHROPIC_BASE_URL", &mock)
        .env("OPENAI_BASE_URL", format!("{mock}/v1"))
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .spawn()
        .unwrap();
    let logs = Arc::new(Mutex::new(String::new()));
    let (tx, rx) = std::sync::mpsc::channel();
    let stderr = child.stderr.take().unwrap();
    let sink = logs.clone();
    let reader = std::thread::spawn(move || {
        for line in BufReader::new(stderr).lines() {
            let line = line.unwrap();
            if let Some(url) = line.trim().strip_prefix("export ANTHROPIC_BASE_URL=") {
                let _ = tx.send(url.trim_end_matches("/anthropic").to_string());
            }
            let mut l = sink.lock().unwrap();
            l.push_str(&line);
            l.push('\n');
        }
    });
    let origin = rx.recv_timeout(std::time::Duration::from_secs(60)).expect("proxy started");

    let replies = send_all(&origin).await;
    assert!(replies[2].contains("Archangel Michael blocked this prompt"), "injection was not rejected");
    // Traffic really flowed: every request except the rejected one reached upstream.
    assert_eq!(upstream.requests().len(), requests(&origin).len());
    // gate-core obfuscates the key and the custom term: the judged bodies upstream carry
    // placeholders only (the GET's query string is not a judged body).
    for r in upstream.requests().iter().filter(|r| r.method == "POST") {
        let body = String::from_utf8_lossy(&r.body);
        assert!(!body.contains(CANARY) && !body.contains(TERM_CANARY), "{} sent an original upstream", r.uri);
    }

    unsafe { libc::kill(child.id() as i32, libc::SIGTERM) };
    let status = child.wait().unwrap();
    reader.join().unwrap();
    let mut stdout = String::new();
    child.stdout.take().unwrap().read_to_string(&mut stdout).unwrap();
    assert!(status.success(), "proxy exited with {status}");
    let logs = logs.lock().unwrap().clone();
    // Maximum logging was really on.
    assert!(logs.contains("TRACE") || logs.contains("DEBUG"), "no debug logging captured:\n{logs}");
    assert!(logs.contains("segment judged"), "{logs}");
    assert!(logs.contains("quis keeps no text on disk (only fingerprints of what it checked)"), "{logs}");
    assert_clean("proxy", &format!("{logs}{stdout}"), root.path());
}

#[tokio::test(flavor = "multi_thread")]
async fn run_judge_and_pipe_at_trace_write_no_canary_to_logs_or_disk() {
    let (root, env) = sandbox();
    let (mock, upstream) = start_mock().await;
    let bin = env!("CARGO_BIN_EXE_quis");
    let base = |args: &[&str]| {
        let mut c = Command::new(bin);
        c.args(args)
            .env_clear()
            .env("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")
            .envs(env.iter().map(|(k, v)| (*k, v.as_str())))
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("ANTHROPIC_BASE_URL", &mock)
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    };
    let body = json!({"model": "c", "max_tokens": 5,
        "messages": [{"role": "user", "content": format!("run {CANARY}")}]})
    .to_string();

    // quis run: the child talks to the proxy through ANTHROPIC_BASE_URL.
    let mut run = base(&["run", "--", "sh", "-c",
        "curl -s -X POST \"$ANTHROPIC_BASE_URL/v1/messages\" -H \"x-api-key: $KEY\" -H 'content-type: application/json' --data-binary @-"])
    .env("KEY", HEADER_CANARY)
    .spawn()
    .unwrap();
    run.stdin.take().unwrap().write_all(body.as_bytes()).unwrap();
    let out = tokio::task::spawn_blocking(move || run.wait_with_output()).await.unwrap().unwrap();
    assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
    let logs = String::from_utf8_lossy(&out.stderr).to_string();
    assert!(logs.contains("checked 1 prompt"), "{logs}");
    assert_eq!(upstream.requests().len(), 1);
    assert_clean("run", &logs, root.path());

    // quis judge and quis pipe. gate-core obfuscates the canary (a key):
    // judge exits 3 and prints the placeholder, never the original.
    let mut judge = base(&["judge", "-"]).spawn().unwrap();
    judge.stdin.take().unwrap().write_all(format!("judge {CANARY}").as_bytes()).unwrap();
    let out = judge.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(3), "{}", String::from_utf8_lossy(&out.stderr));
    let shown = format!("{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
    assert_clean("judge", &shown, root.path());

    let mut pipe = base(&["pipe", "--", "cat"]).spawn().unwrap();
    pipe.stdin.take().unwrap().write_all(format!("pipe {CANARY}").as_bytes()).unwrap();
    let out = pipe.wait_with_output().unwrap();
    assert_eq!(out.status.code(), Some(0));
    assert_eq!(String::from_utf8_lossy(&out.stdout), format!("pipe {CANARY}"));
    assert_clean("pipe", &String::from_utf8_lossy(&out.stderr), root.path());
}
