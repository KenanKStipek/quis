//! quis never makes macOS show a keychain dialog, and no test reaches the Keychain (the incident of
//! 2026-11-17: "Keychain Not Found — A keychain cannot be found to store "aam-jm/1"", raised by
//! `security add-generic-password` from a `quis sidecar` the Claude Code mod's scenarios started
//! with a scratch `HOME`, where there is no default keychain).
//!
//! The guard: the sidecar and the hook run with a scratch `HOME` and a tripwire standing exactly
//! where `/usr/bin/security` would be run (`QUIS_TEST_SECURITY_PROGRAM`, the debug build's only
//! seam; a debug build without it never names a program at all). With the harnesses' off switch
//! (`QUIS_JUDGMENT_MEMORY_KEYCHAIN=0`) the tripwire is never run; without it, quis asks only the
//! question that never shows UI (`default-keychain -d user`), finds no default keychain under the
//! scratch `HOME`, and keeps the key in the 0600 file: never a `find-`, `add-` or
//! `delete-generic-password`. `quis memory status` says which and why. A release build's choice
//! under the switch is pinned in `quis::memory`'s unit tests.

use std::io::{BufRead, BufReader, Read, Write};
use std::path::{Path, PathBuf};
use std::process::{Command, Stdio};

use serde_json::{json, Value};

const SESSION: &str = "5f3c0d4e-0000-4000-8000-00000000c1a1";

struct Scratch {
    root: tempfile::TempDir,
}

impl Scratch {
    fn new() -> Scratch {
        let root = tempfile::tempdir().unwrap();
        std::fs::create_dir_all(root.path().join("home/tmp")).unwrap();
        Scratch { root }
    }

    fn home(&self) -> PathBuf {
        self.root.path().join("home")
    }

    fn store(&self) -> PathBuf {
        if cfg!(target_os = "macos") {
            self.home().join("Library/Caches/app.archangelmichael/judgments")
        } else {
            self.home().join(".cache/quis/judgments")
        }
    }

    /// A tripwire `security`: every run logged; it answers as `security` does under a scratch
    /// `HOME` (no default keychain) and fails anything else.
    fn tripwire(&self) -> (PathBuf, PathBuf) {
        let program = self.root.path().join("security");
        let log = self.root.path().join("security.log");
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\necho \"$@\" >> '{}'\ncase \"$1\" in\n\
                 default-keychain) echo 'security: SecKeychainCopyDomainDefault user: A default keychain could not be found.' >&2; exit 1;;\n\
                 *) exit 1;;\nesac\n",
                log.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        (program, log)
    }

    /// A stub `security` with a usable default keychain (a file of the user's in the scratch
    /// root): it keeps the item in a file. Returns the program and the item.
    fn keychain_stub(&self) -> (PathBuf, PathBuf) {
        let program = self.root.path().join("security-usable");
        let item = self.root.path().join("item");
        let keychain = self.root.path().join("login.keychain-db");
        std::fs::write(&keychain, b"kych").unwrap();
        std::fs::write(
            &program,
            format!(
                "#!/bin/sh\nitem='{item}'\ncase \"$1\" in\n\
                 default-keychain) printf '    \"%s\"\\n' '{keychain}';;\n\
                 -i) read -r cmd a acct s svc w hex kc; printf %s \"$hex\" > \"$item\";;\n\
                 find-generic-password) [ -f \"$item\" ] || exit 44; if [ \"$6\" = -w ]; then cat \"$item\"; echo; fi;;\n\
                 delete-generic-password) [ -f \"$item\" ] || exit 44; rm \"$item\";;\n\
                 *) exit 1;;\nesac\n",
                item = item.display(),
                keychain = keychain.display()
            ),
        )
        .unwrap();
        std::fs::set_permissions(&program, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
        (program, item)
    }

    fn quis(&self, args: &[&str], env: &[(&str, &str)]) -> Command {
        let mut c = Command::new(env!("CARGO_BIN_EXE_quis"));
        c.args(args)
            .env_clear()
            .env("PATH", std::env::var("PATH").unwrap_or_default())
            .env("HOME", self.home())
            .env("TMPDIR", self.home().join("tmp"))
            .env("QUIS_LOG", "debug")
            .envs(env.iter().copied())
            .stdin(Stdio::piped())
            .stdout(Stdio::piped())
            .stderr(Stdio::piped());
        c
    }

    /// A sidecar begins the session and judges a document (judgment memory is on for it).
    fn sidecar(&self, env: &[(&str, &str)]) -> String {
        let mut child = self.quis(&["sidecar"], env).spawn().unwrap();
        let mut stdin = child.stdin.take().unwrap();
        let mut stdout = BufReader::new(child.stdout.take().unwrap());
        let mut line = String::new();
        stdout.read_line(&mut line).unwrap(); // hello
        for (id, request) in [
            (1, json!({"v": 2, "id": 1, "op": "begin", "deadline_ms": 10_000, "session": SESSION})),
            (2, json!({"v": 2, "id": 2, "op": "judge_document", "deadline_ms": 10_000, "texts": ["please refactor the parser"], "model": "claude-opus-5-5"})),
        ] {
            stdin.write_all(format!("{request}\n").as_bytes()).unwrap();
            stdin.flush().unwrap();
            line.clear();
            stdout.read_line(&mut line).unwrap();
            let v: Value = serde_json::from_str(&line).unwrap_or_else(|e| panic!("{e}: {line}"));
            assert_eq!(v["id"], id, "{v}");
            assert!(v.get("error").is_none(), "{v}");
        }
        drop(stdin);
        let mut rest = String::new();
        let _ = stdout.read_to_string(&mut rest);
        let out = child.wait_with_output().unwrap();
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    /// The hook judges a prompt (judgment memory is on for it).
    fn hook(&self, env: &[(&str, &str)]) -> String {
        let mut child = self.quis(&["hook", "UserPromptSubmit"], env).spawn().unwrap();
        let input = json!({"session_id": SESSION, "transcript_path": "/tmp/t.jsonl", "cwd": "/tmp", "hook_event_name": "UserPromptSubmit",
                           "permission_mode": "default", "prompt": "please refactor the parser"});
        child.stdin.take().unwrap().write_all(input.to_string().as_bytes()).unwrap();
        let out = child.wait_with_output().unwrap();
        assert!(out.status.success(), "{}", String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stderr).into_owned()
    }

    fn memory(&self, action: &str, env: &[(&str, &str)]) -> String {
        let out = self.quis(&["memory", action], env).stdin(Stdio::null()).output().unwrap();
        assert!(out.status.success(), "{}{}", String::from_utf8_lossy(&out.stdout), String::from_utf8_lossy(&out.stderr));
        String::from_utf8_lossy(&out.stdout).into_owned()
    }
}

fn calls(log: &Path) -> Vec<String> {
    std::fs::read_to_string(log).map(|t| t.lines().map(str::to_string).collect()).unwrap_or_default()
}

/// The harnesses' switch: not one run of `security`, by the sidecar, the hook or `quis memory`.
#[test]
fn with_the_off_switch_the_sidecar_and_the_hook_never_run_security() {
    let scratch = Scratch::new();
    let (tripwire, log) = scratch.tripwire();
    let env = [("QUIS_TEST_SECURITY_PROGRAM", tripwire.to_str().unwrap()), ("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")];
    let stderr = scratch.sidecar(&env);
    assert!(stderr.contains("judgment memory open"), "{stderr}");
    let stderr = scratch.hook(&env);
    assert!(!stderr.contains("judgment memory is off"), "{stderr}");
    assert!(scratch.store().join("key").is_file(), "the key is in the file");
    let status = scratch.memory("status", &env);
    assert!(status.contains("Key: in a file in that folder that only you can read."), "{status}");
    // Only macOS has one to speak of.
    assert_eq!(status.contains("The login Keychain is not used: QUIS_JUDGMENT_MEMORY_KEYCHAIN is 0."), cfg!(target_os = "macos"), "{status}");
    scratch.memory("clear", &env);
    assert!(!scratch.store().join("key").exists());
    assert_eq!(calls(&log), Vec::<String>::new(), "security was run");
}

/// Without the switch, under a scratch HOME: only the question that never shows UI, then the file,
/// silently. Never an item call, so macOS never offers to make a keychain.
#[test]
fn under_a_scratch_home_only_the_no_ui_question_is_asked() {
    let scratch = Scratch::new();
    let (tripwire, log) = scratch.tripwire();
    let env = [("QUIS_TEST_SECURITY_PROGRAM", tripwire.to_str().unwrap())];
    let stderr = scratch.sidecar(&env);
    assert!(stderr.contains("judgment memory open"), "{stderr}");
    assert!(!stderr.contains("WARN"), "silently: {stderr}");
    scratch.hook(&env);
    assert!(scratch.store().join("key").is_file(), "the key is in the file");
    let status = scratch.memory("status", &env);
    assert!(status.contains("Key: in a file in that folder that only you can read."), "{status}");
    assert!(status.contains("The login Keychain is not used: there is no default keychain for this user (under this HOME)."), "{status}");
    scratch.memory("clear", &env);
    let calls = calls(&log);
    assert!(!calls.is_empty(), "the tripwire stands where security would run");
    assert!(calls.iter().all(|c| c == "default-keychain -d user"), "an item call: {calls:?}");
}

/// A key file made while the Keychain couldn't be used: status says so, and the next run moves it
/// into the (now usable) Keychain; a key file left beside the Keychain's key is said and removed.
#[test]
fn a_key_file_from_a_session_without_the_keychain_is_explained_and_reconciled() {
    let scratch = Scratch::new();
    let (stub, item) = scratch.keychain_stub();
    let usable = [("QUIS_TEST_SECURITY_PROGRAM", stub.to_str().unwrap()), ("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "1")];
    let without = [("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0")];
    scratch.sidecar(&without);
    let file = std::fs::read(scratch.store().join("key")).unwrap();
    let status = scratch.memory("status", &usable);
    assert!(status.contains("Key: in a file in that folder that only you can read."), "{status}");
    assert!(status.contains("It was made while the login Keychain could not be used; the next run moves it into the Keychain."), "{status}");
    scratch.sidecar(&usable);
    assert!(!scratch.store().join("key").exists(), "moved");
    assert_eq!(std::fs::read_to_string(&item).unwrap(), file.iter().map(|b| format!("{b:02x}")).collect::<String>(), "the same key");
    let status = scratch.memory("status", &usable);
    assert!(status.contains("Key: in the login Keychain."), "{status}");
    assert!(!status.contains("key file"), "{status}");
    // A key file again (a session without the Keychain), beside the Keychain's key.
    scratch.sidecar(&without);
    let status = scratch.memory("status", &usable);
    assert!(status.contains("Key: in the login Keychain."), "{status}");
    assert!(status.contains("A key file left from a session without the Keychain is still in the folder; the next run removes it."), "{status}");
    scratch.sidecar(&usable);
    assert!(!scratch.store().join("key").exists(), "removed");
}

fn alive(pid: i32) -> bool {
    // SAFETY: signal 0 only checks that the process exists.
    unsafe { libc::kill(pid, 0) == 0 }
}

/// The hook waits up to 120 ms for a key in a usable keychain, 50 ms otherwise; when it gives up,
/// the `security` run in flight goes with its children before the hook exits (none is orphaned
/// waiting on a keychain prompt), and no key file is made in its place.
#[test]
fn the_hook_waits_longer_for_a_keychain_and_leaves_no_security_running() {
    let scratch = Scratch::new();
    let root = scratch.root.path();
    // Stuck in its first run (the stub's check; aam-core's key_abandon test pins a stuck item call).
    let stuck = root.join("security-stuck");
    std::fs::write(
        &stuck,
        format!(
            "#!/bin/sh\ncase \"$1\" in\n\
             default-keychain) echo $$ > '{root}/sh.pid'; sleep 30 & echo $! > '{root}/sleep.pid'; wait;;\n\
             *) exit 1;;\nesac\n",
            root = root.display()
        ),
    )
    .unwrap();
    std::fs::set_permissions(&stuck, std::os::unix::fs::PermissionsExt::from_mode(0o700)).unwrap();
    let env = [("QUIS_TEST_SECURITY_PROGRAM", stuck.to_str().unwrap()), ("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "1")];
    let started = std::time::Instant::now();
    let stderr = scratch.hook(&env);
    assert!(started.elapsed() < std::time::Duration::from_secs(25), "the hook waited for what sleeps 30 s: {:?}", started.elapsed());
    assert!(stderr.contains("judgment memory not opened in time") && stderr.contains("budget_ms=120"), "{stderr}");
    // A stub not killed would write its pids within this; one killed early wrote fewer (or none).
    std::thread::sleep(std::time::Duration::from_millis(500));
    let pids: Vec<i32> = ["sh.pid", "sleep.pid"].iter().filter_map(|f| std::fs::read_to_string(root.join(f)).ok()?.trim().parse().ok()).collect();
    let waiting = std::time::Instant::now();
    while pids.iter().any(|p| alive(*p)) {
        assert!(waiting.elapsed() < std::time::Duration::from_secs(20), "a security run outlived the hook: {pids:?}");
        std::thread::sleep(std::time::Duration::from_millis(10));
    }
    assert!(!scratch.store().join("key").exists(), "no key file in the abandoned key's place");
    // Without a keychain, the budget is still 50 ms.
    let stderr = scratch.hook(&[("QUIS_JUDGMENT_MEMORY_KEYCHAIN", "0"), ("QUIS_TEST_MEMORY_DELAY_MS", "3000")]);
    assert!(stderr.contains("judgment memory not opened in time") && stderr.contains("budget_ms=50"), "{stderr}");
}

/// The lines of the statement that uses quis at line `at`: back to the end of the previous
/// statement, forward to where the command runs (`.spawn()`, `.output()`, `.status()`, or a helper
/// that runs it: `launcher(`, `Self::spawn(`) or the end of its block.
fn statement(lines: &[&str], at: usize) -> (usize, usize) {
    let indent = |l: &str| l.len() - l.trim_start().len();
    let mut start = at;
    while start > 0 {
        let previous = lines[start - 1].trim_end();
        if previous.ends_with(';') || previous.ends_with('{') || previous.ends_with('}') {
            break;
        }
        start -= 1;
    }
    let mut end = at;
    while end + 1 < lines.len() {
        let l = lines[end];
        if [".spawn()", ".output()", ".status()", "launcher(", "Self::spawn("].iter().any(|run| l.contains(run)) {
            break;
        }
        if end > at && !l.trim().is_empty() && indent(l) < indent(lines[start]) {
            break;
        }
        end += 1;
    }
    (start, end)
}

/// Every test here that runs quis turns the Keychain off: each statement that builds or runs a
/// quis command (from `CARGO_BIN_EXE_quis` to where it runs) sets the switch, and each command that
/// clears its environment sets it right after, so even a release-like profile (the latency and
/// circuit checks run optimised, where the debug build's seams are gone) never runs
/// `/usr/bin/security` or reads the person's item.
#[test]
fn every_test_that_runs_quis_sets_the_off_switch() {
    const SWITCH: &str = "env(\"QUIS_JUDGMENT_MEMORY_KEYCHAIN\", \"0\")";
    let dir = Path::new(env!("CARGO_MANIFEST_DIR")).join("tests");
    let mut files = vec![dir.clone()];
    let mut missing = Vec::new();
    while let Some(path) = files.pop() {
        if path.is_dir() {
            files.extend(std::fs::read_dir(&path).unwrap().map(|e| e.unwrap().path()));
            continue;
        }
        if path.extension().is_none_or(|e| e != "rs") || path.ends_with("keychain_quiet.rs") {
            continue;
        }
        let text = std::fs::read_to_string(&path).unwrap();
        if !text.contains("CARGO_BIN_EXE_quis") {
            continue;
        }
        if !text.contains(SWITCH) {
            missing.push(format!("{}: never sets the switch", path.display()));
        }
        let lines: Vec<&str> = text.lines().collect();
        for (i, line) in lines.iter().enumerate() {
            // A constant runs nothing: each command made with it clears its environment, which the next rule holds.
            if line.trim_start().starts_with("const ") {
                continue;
            }
            if line.contains("CARGO_BIN_EXE_quis") && !line.trim_start().starts_with("assert") && !line.contains("std::fs::read(") {
                let (start, end) = statement(&lines, i);
                // `launcher(` (claude_plugin.rs) sets the switch itself, after its own env_clear().
                if !lines[start..=end].iter().any(|l| l.contains(SWITCH) || l.contains("launcher(")) {
                    missing.push(format!("{}:{}: runs quis without the switch", path.display(), i + 1));
                }
            }
            if let Some(at) = line.find(".env_clear()") {
                let after = format!("{}{}", &line[at..], lines.get(i + 1).copied().unwrap_or(""));
                if !after.contains(SWITCH) {
                    missing.push(format!("{}:{}: env_clear() without the switch", path.display(), i + 1));
                }
            }
        }
    }
    assert!(missing.is_empty(), "{missing:#?}");
}
