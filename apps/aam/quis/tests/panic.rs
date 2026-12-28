//! A panic while judging never prints prompt text (docs/aam-plugin.md §6).
//! The test re-runs itself as a child process with the quis panic hook and
//! `RUST_LOG=trace`, feeds a canary through a stage that panics with the text
//! in its message, and asserts the child's stderr carries the fixed message but
//! no canary. The same panic inside a client command prints nothing at all.
//! Each child also slices inside a multi-byte character, the realistic panic;
//! whether std quotes the string there depends on the toolchain (1.94 does,
//! 1.99 does not), so no assertion relies on that message's format.

use std::process::Command;

use aam_core::engine::{EngineError, Judgment, Policy, Stage};
use aam_core::providers::transform_request;
use aam_core::{Endpoint, Engine, EngineConfig, Outcome, Pipeline, PipelineConfig, Role};
use serde_json::json;

const CANARY: &str = "sk-test-CANARY-panic-9a8b";

struct Slicer;

impl Stage for Slicer {
    fn judge(&self, text: &str, _: Role, _: &Policy) -> Result<Judgment, EngineError> {
        // "é" is two bytes: cutting at its second byte panics. Whether std's
        // message quotes `text` depends on the toolchain, so the stage panics
        // with the text itself when the cut does not.
        let at = text.find('é').expect("test text has an é") + 1;
        let _ = std::panic::catch_unwind(|| text[..at].len());
        panic!("judging {text}")
    }
}

#[test]
fn a_panicking_stage_prints_no_prompt_text() {
    if std::env::var_os("QUIS_PANIC_CHILD").is_some() {
        quis::panic::install_hook();
        quis::logging::init("warn");
        let engine = Engine::with_stages(&EngineConfig::default(), Box::new(Slicer)).unwrap();
        let pipeline = Pipeline::new(engine, PipelineConfig::default());
        let mut body = json!({"model": "m", "messages": [
            {"role": "user", "content": format!("café key {CANARY}")}]});
        match transform_request(Endpoint::AnthropicMessages, &mut body, &pipeline) {
            Outcome::Reject { signals } => assert_eq!(signals, vec!["engine.error".to_string()]),
            Outcome::Forward { .. } => panic!("a panicking engine must fail closed"),
        }
        // A panic outside the engine too (e.g. in a walker): same hook.
        let text = format!("é{CANARY}");
        let _ = std::panic::catch_unwind(|| -> usize { panic!("walking {text}") });
        // Inside a client command (`quis-cli`'s guarded): the quiet hook on
        // top of the chain prints nothing; the command reports exit 17.
        let caught = quis_cli::app::guarded(|| -> Result<usize, _> { panic!("in a command {text}") });
        assert_eq!(caught.unwrap_err().code(), quis_cli::exit::INTERNAL);
        eprintln!("child done");
        return;
    }
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "a_panicking_stage_prints_no_prompt_text", "--nocapture", "--test-threads=1"])
        .env("QUIS_PANIC_CHILD", "1")
        .env("RUST_LOG", "trace")
        .env("RUST_BACKTRACE", "full")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    let stdout = String::from_utf8_lossy(&out.stdout);
    assert!(out.status.success(), "child failed:\n{stdout}\n{stderr}");
    assert!(stderr.contains("child done"), "{stderr}");
    // The stage's cut and its panic, and the walker's panic.
    assert_eq!(stderr.matches("quis: internal error (panic at ").count(), 3, "{stderr}");
    assert!(stderr.contains("engine error"), "the failure is logged as a count-only engine error: {stderr}");
    for leak in [CANARY, "CANARY", "café", "byte index"] {
        assert!(!stderr.contains(leak), "{leak:?} reached stderr:\n{stderr}");
        assert!(!stdout.contains(leak), "{leak:?} reached stdout:\n{stdout}");
    }
}

/// Control: without the hook, a panic whose message carries the text prints
/// it — so the test above would catch a missing or broken hook.
#[test]
fn without_the_hook_the_default_panic_message_prints_the_text() {
    if std::env::var_os("QUIS_PANIC_CONTROL").is_some() {
        let text = format!("é{CANARY}");
        let _ = std::panic::catch_unwind(|| -> usize { panic!("judging {text}") });
        return;
    }
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "without_the_hook_the_default_panic_message_prints_the_text", "--nocapture"])
        .env("QUIS_PANIC_CONTROL", "1")
        .output()
        .unwrap();
    assert!(String::from_utf8_lossy(&out.stderr).contains(CANARY));
}

/// A panic while a local judge loads its configuration (config file, custom-term probe) is
/// caught like any other panic in a client command: exit 17, a fixed message, never the
/// payload, and never the default 101.
#[test]
fn a_panic_while_loading_the_judges_settings_exits_17_quietly() {
    if std::env::var_os("QUIS_PANIC_SETTINGS_CHILD").is_some() {
        use clap::Parser;
        quis::panic::install_hook();
        let cli = quis::cli::Cli::try_parse_from(["quis", "judge", "hello"]).unwrap();
        let quis::cli::Command::Client(command) = cli.command else { unreachable!() };
        let text = format!("é{CANARY}");
        let code = quis::commands::client::exec_with(command, &cli.global, &|_| {
            let _ = std::panic::catch_unwind(|| text[..1].len());
            panic!("loading {text}")
        });
        eprintln!("child exit {code}");
        return;
    }
    let out = Command::new(std::env::current_exe().unwrap())
        .args(["--exact", "a_panic_while_loading_the_judges_settings_exits_17_quietly", "--nocapture", "--test-threads=1"])
        .env("QUIS_PANIC_SETTINGS_CHILD", "1")
        .env("RUST_BACKTRACE", "full")
        .output()
        .unwrap();
    let stderr = String::from_utf8_lossy(&out.stderr);
    assert!(stderr.contains("child exit 17"), "{stderr}");
    assert!(stderr.contains("an error in the program stopped it"), "{stderr}");
    for leak in [CANARY, "CANARY", "byte index"] {
        assert!(!stderr.contains(leak), "{leak:?} reached stderr:\n{stderr}");
    }
}
