//! `judge --emit-map <fd|path>`: the only way an obfuscation map leaves the CLI
//! (docs/aam-plugin.md §6).

#![cfg(unix)]

mod client;

use std::io::Read;
use std::os::fd::{AsRawFd, FromRawFd};
use std::os::unix::process::CommandExt;

use client::mock::MockServer;
use client::Sandbox;

fn obfuscating_gate() -> MockServer {
    let body = serde_json::json!({
        "action": "obfuscate", "risk_score": 0.6,
        "signals": [{"category":"sensitive","name":"sensitive.secret","span":[4,30],"score":0.6}],
        "output_prompt": "use SECRET_1 now",
        "obfuscation_map": {"SECRET_1": "sk-test-CANARY-map"},
        "policy_id": "aam.user", "policy_version": "1"
    })
    .to_string();
    MockServer::json(200, &body)
}

fn pipe() -> (std::fs::File, std::fs::File) {
    let mut fds = [0i32; 2];
    assert_eq!(unsafe { libc::pipe(fds.as_mut_ptr()) }, 0);
    unsafe {
        (
            std::fs::File::from_raw_fd(fds[0]),
            std::fs::File::from_raw_fd(fds[1]),
        )
    }
}

#[test]
fn a_pipe_on_an_fd_receives_the_map_and_stdout_and_stderr_never_do() {
    let server = obfuscating_gate();
    let sb = Sandbox::new();
    let (mut reader, writer) = pipe();
    let write_fd = writer.as_raw_fd();
    let mut cmd = sb.command();
    cmd.args([
        "judge",
        "--remote",
        "use sk-test-CANARY-map now",
        "--json",
        "--emit-map",
        "3",
        "--api-url",
        &server.url,
    ])
    .env("QUIS_API_KEY", "sk-test-CANARY-key");
    unsafe {
        cmd.pre_exec(move || {
            if libc::dup2(write_fd, 3) < 0 {
                return Err(std::io::Error::last_os_error());
            }
            Ok(())
        });
    }
    let run = client::finish(cmd, None);
    drop(writer);
    assert_eq!(run.code, 3, "{}", run.stderr);

    let mut map = String::new();
    reader.read_to_string(&mut map).unwrap();
    assert_eq!(map, "{\"SECRET_1\":\"sk-test-CANARY-map\"}\n");

    assert!(!run.stdout.contains("CANARY"), "{}", run.stdout);
    assert!(!run.stdout.contains("obfuscation_map"));
    assert!(
        run.stderr.is_empty(),
        "a pipe is not a file on disk: {}",
        run.stderr
    );
}

#[test]
fn a_path_gets_a_0600_file_and_a_warning() {
    use std::os::unix::fs::PermissionsExt;
    let server = obfuscating_gate();
    let sb = Sandbox::new();
    let path = sb.dir.path().join("map.json");
    let run = sb.run_with(
        &[
            "judge",
            "--remote",
            "use sk-test-CANARY-map now",
            "--emit-map",
            path.to_str().unwrap(),
            "--api-url",
            &server.url,
        ],
        None,
        &[("QUIS_API_KEY", "sk-test-CANARY-key")],
    );
    assert_eq!(run.code, 3, "{}", run.stderr);
    assert_eq!(
        client::read(&path),
        "{\"SECRET_1\":\"sk-test-CANARY-map\"}\n"
    );
    assert_eq!(
        std::fs::metadata(&path).unwrap().permissions().mode() & 0o777,
        0o600
    );
    assert!(run.stderr.contains("holds the real values now"), "{}", run.stderr);
    assert!(!run.stderr.contains("CANARY") && !run.stdout.contains("CANARY"));
}

#[test]
fn every_verdict_on_stdin_gets_its_own_line_and_a_clean_one_gets_an_empty_map() {
    let sb = Sandbox::new();
    let path = sb.dir.path().join("maps.ndjson");
    let run = sb.run(
        &["judge", "-", "--json", "--emit-map", path.to_str().unwrap()],
        Some("What is the capital of France?\nWhat is two plus two?\n"),
    );
    assert_eq!(run.code, 0, "{}", run.stderr);
    assert_eq!(client::read(&path), "{}\n{}\n");
}

#[test]
fn bad_targets_are_usage_errors_before_anything_is_judged() {
    let sb = Sandbox::new();
    for target in ["0", "1", "2", "88"] {
        let run = sb.run(&["judge", "hello", "--emit-map", target], None);
        assert_eq!(run.code, 11, "{target}: {}", run.stderr);
        assert!(run.stdout.is_empty(), "{target}");
    }
}
