//! A panic must never read as an allow, and must never print its payload (it can
//! hold prompt text).
//!
//! The panic hook is process-wide and the test harness captures what the default
//! hook prints, so the assertion on what reaches fd 2 would pass vacuously in
//! process. Each case therefore re-runs the test binary on itself with
//! `--nocapture` (the `*_child` tests, which do nothing unless asked) and the
//! parent inspects the child's real stderr.

#![cfg(unix)]

use std::process::Command;

use clap::Parser;
use quis_cli::app::{guarded, run_cli_with, run_command_with};
use quis_cli::cli::Cli;
use quis_cli::exit::{CliError, ENGINE, INTERNAL};
use quis_cli::render::ColorChoice;

const CHILD_ENV: &str = "MICHAEL_TEST_PANIC_CHILD";

fn is_child() -> bool {
    std::env::var_os(CHILD_ENV).is_some()
}

/// Run the child test `name` in a fresh process; return its stderr.
fn run_child(name: &str) -> String {
    let out = Command::new(std::env::current_exe().unwrap())
        .args([name, "--exact", "--nocapture", "--test-threads=1"])
        .env(CHILD_ENV, "1")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr).into_owned();
    assert!(
        out.status.success(),
        "the child failed:\n{}\n{stderr}",
        String::from_utf8_lossy(&out.stdout)
    );
    stderr
}

fn assert_no_payload(stderr: &str) {
    assert!(
        !stderr.contains("CANARY") && !stderr.contains("panicked") && !stderr.contains("slice"),
        "no payload, no default hook output: {stderr}"
    );
}

#[test]
fn run_cli_with_an_engine_panic_exits_15_with_a_fixed_message() {
    let stderr = run_child("run_cli_child");
    assert!(stderr.starts_with("quis:"), "{stderr}");
    assert_no_payload(&stderr);
}

#[test]
fn run_command_with_an_engine_panic_prints_nothing_of_the_payload() {
    // The mount point a host binary uses.
    let stderr = run_child("run_command_child");
    assert!(stderr.is_empty(), "{stderr}");
}

#[test]
fn a_direct_guarded_call_is_quiet_and_a_non_engine_panic_is_internal() {
    let stderr = run_child("guarded_child");
    assert!(stderr.is_empty(), "{stderr}");
}

#[test]
fn run_cli_child() {
    if !is_child() {
        return;
    }
    let code = run_cli_with(["quis", "judge", "use sk-test-CANARY-1"], &|req| {
        panic!("could not slice {:?}", req.prompt)
    });
    assert_eq!(code, ENGINE);
    assert_eq!(code, 15);
}

#[test]
fn run_command_child() {
    if !is_child() {
        return;
    }
    let cli = Cli::try_parse_from(["quis", "judge", "use sk-test-CANARY-2"]).unwrap();
    let err = run_command_with(cli.command, ColorChoice::Auto, &|_| None, &|req| {
        panic!("could not slice {:?}", req.prompt)
    })
    .unwrap_err();
    assert_eq!(err.code(), ENGINE);
    assert_eq!(err.code(), 15);
}

#[test]
fn guarded_child() {
    if !is_child() {
        return;
    }
    let err = guarded(|| -> Result<u8, CliError> { panic!("bug sk-test-CANARY-3") }).unwrap_err();
    assert_eq!(err.code(), INTERNAL);
}
