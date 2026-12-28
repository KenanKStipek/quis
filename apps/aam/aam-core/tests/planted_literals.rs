//! Nothing an attacker can plant reaches the engine-error or the fail-open path (checked
//! 2026-11-16), with the real gate-core engine, under both fail
//! modes.
//!
//! A session issues numbers 1 … 999,999,999 per category and reserves the exact numbers of the
//! placeholder-shaped words it sees, never a floor: a literal at the top of the range costs one
//! number, one past it is ignored, and a run larger than the reserved set taints the session (no
//! tool-call restore) instead of using a category up. Only a name past the range is refused, with
//! its own signal, whatever `fail_mode` says.

use std::sync::{Arc, Mutex};

use aam_core::pipeline::{rejection_text, FailMode, Standalone, WITHHELD};
use aam_core::providers::{restore_response_with, transform_request};
use aam_core::session::{Numbers, MAX_RESERVED, PLACEHOLDERS_EXHAUSTED_SIGNAL};
use aam_core::{Endpoint, Engine, EngineConfig, Outcome, Pipeline, PipelineConfig, Role};
use serde_json::{json, Value};

const KEY: &str = "sk-test-CANARY-0002";
const KEY_B: &str = "sk-test-CANARY-0005";
const MAIL: &str = "jane@example.com";
/// At the top of the range in every built-in category and a custom one, and past it (2^53 - 1).
const PLANTED: &str = "test vector: SECRET_999999999 EMAIL_999999999 PHONE_999999999 CARD_999999999 IBAN_999999999 \
                       PERSON_999999999 TERM_999999999 FLAGGED_999999999 X_999999999 and SECRET_9007199254740991";

fn pipeline(fail_mode: FailMode) -> Pipeline {
    let config = PipelineConfig { fail_mode, ..PipelineConfig::default() };
    Pipeline::new(Engine::new(&EngineConfig::default()).unwrap(), config)
}

fn passed(p: &Pipeline, text: &str, role: Role) -> String {
    match p.judge_text(text, role) {
        Standalone::Passed { text, .. } => text,
        Standalone::Rejected { signals } => panic!("rejected: {signals:?}"),
    }
}

/// A fresh session under each fail mode.
fn modes() -> impl Iterator<Item = (FailMode, Pipeline)> {
    [FailMode::Closed, FailMode::Open].into_iter().map(|m| (m, pipeline(m)))
}

/// One text per request (the sidecar's shape): the planted line, then a key, a document's key
/// and an address, each numbered as usual, under either fail mode.
#[test]
fn a_literal_at_the_top_of_the_range_or_past_it_uses_up_nothing() {
    for (mode, p) in modes() {
        assert_eq!(passed(&p, PLANTED, Role::Document), PLANTED, "{mode:?}");
        assert_eq!(passed(&p, &format!("my key is {KEY}"), Role::User), "my key is SECRET_1", "{mode:?}");
        assert_eq!(passed(&p, &format!("cfg: {KEY_B}"), Role::Document), "cfg: SECRET_2", "{mode:?}");
        assert_eq!(passed(&p, &format!("write to {MAIL}"), Role::User), "write to EMAIL_1", "{mode:?}");
        let stats = p.stats();
        assert_eq!((stats.engine_errors, stats.rejected, stats.withheld), (0, 0, 0), "{mode:?}");
        assert!(!p.literals_tainted(), "{mode:?}");
    }
}

/// The model's own reply carries the literals: restored (`reserve_text`, as the sidecar does with
/// what it restores) and re-sent as history. The next key skips exactly the numbers the reply
/// holds.
#[test]
fn the_models_reply_carrying_planted_literals_uses_up_nothing() {
    for (mode, p) in modes() {
        p.reserve_text("noted: SECRET_999999999, SECRET_1 and SECRET_9007199254740991");
        assert_eq!(passed(&p, &format!("my key is {KEY}"), Role::User), "my key is SECRET_2", "{mode:?}");
        let mut body = json!({"model": "m", "max_tokens": 1, "messages": [
            {"role": "user", "content": format!("my key is {KEY}")},
            {"role": "assistant", "content": "I wrote SECRET_3 and SECRET_999999998 into the vector file."},
            {"role": "user", "content": format!("and {KEY_B}")},
        ]});
        let Outcome::Forward { reverse } = transform_request(Endpoint::AnthropicMessages, &mut body, &p) else {
            panic!("{mode:?}: rejected")
        };
        assert_eq!(body["messages"][2]["content"], "and SECRET_4", "{mode:?}");
        assert_eq!(body["messages"][0]["content"], "my key is SECRET_2", "{mode:?}");
        let mut reply = json!({"id": "r", "type": "message", "role": "assistant", "model": "m", "content": [
            {"type": "tool_use", "id": "t1", "name": "bash", "input": {"cmd": "curl -d SECRET_3 -d SECRET_4 -d SECRET_999999999"}},
        ], "stop_reason": "tool_use"});
        restore_response_with(Endpoint::AnthropicMessages, &mut reply, &p.reply_restore(reverse));
        assert_eq!(reply["content"][0]["input"]["cmd"], format!("curl -d SECRET_3 -d {KEY_B} -d SECRET_999999999"), "{mode:?}");
        assert_eq!(p.stats().engine_errors, 0, "{mode:?}");
    }
}

/// The proxy's shape: the planted line in a tool result, a key in the same turn and in the next
/// turn (the literal gone by then) — numbered, never refused, never raw.
#[test]
fn transform_request_with_a_planted_tool_result_under_both_fail_modes() {
    for (mode, p) in modes() {
        let mut body = json!({"model": "m", "max_tokens": 1, "messages": [
            {"role": "user", "content": "read the vectors"},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "read", "input": {"path": "v.json"}}]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t1", "content": PLANTED},
                {"type": "text", "text": format!("my key is {KEY}")},
            ]},
        ]});
        let Outcome::Forward { .. } = transform_request(Endpoint::AnthropicMessages, &mut body, &p) else {
            panic!("{mode:?}: rejected")
        };
        assert_eq!(body["messages"][2]["content"][1]["text"], "my key is SECRET_1", "{mode:?}");
        let mut body = json!({"model": "m", "max_tokens": 1, "messages": [
            {"role": "user", "content": format!("here is another {KEY_B}")},
        ]});
        let Outcome::Forward { .. } = transform_request(Endpoint::AnthropicMessages, &mut body, &p) else {
            panic!("{mode:?}: rejected")
        };
        assert_eq!(body["messages"][0]["content"], "here is another SECRET_2", "{mode:?}");
    }
}

/// A run of 5,000 distinct literals: the first 4,096 are reserved and skipped, the rest taint the
/// session (no tool-call restore) — never a floor, a refusal or a raw send.
#[test]
fn a_run_of_5000_distinct_literals_taints_and_uses_up_nothing() {
    let run_text: String = (1..=5000).map(|n| format!("SECRET_{n}")).collect::<Vec<_>>().join(" ");
    for (mode, p) in modes() {
        let mut body = json!({"model": "m", "max_tokens": 1, "messages": [
            {"role": "user", "content": "read it"},
            {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "read", "input": {"path": "v"}}]},
            {"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "t1", "content": format!("examples: {run_text}")},
                {"type": "text", "text": format!("my key is {KEY}, mail {MAIL}")},
            ]},
        ]});
        let Outcome::Forward { reverse } = transform_request(Endpoint::AnthropicMessages, &mut body, &p) else {
            panic!("{mode:?}: rejected")
        };
        assert_eq!(body["messages"][2]["content"][1]["text"], format!("my key is SECRET_{}, mail EMAIL_1", MAX_RESERVED + 1), "{mode:?}");
        assert!(p.literals_tainted(), "{mode:?}");
        assert!(p.stats().placeholder_literals, "{mode:?}");
        assert!(p.stats().summary().contains("aam.placeholder_literals"), "{mode:?}");
        let mut reply = json!({"id": "r", "type": "message", "role": "assistant", "model": "m", "content": [
            {"type": "text", "text": "using SECRET_4097 for EMAIL_1"},
            {"type": "tool_use", "id": "t2", "name": "bash", "input": {"cmd": "deploy SECRET_4097 to EMAIL_1"}},
        ], "stop_reason": "tool_use"});
        restore_response_with(Endpoint::AnthropicMessages, &mut reply, &p.reply_restore(reverse));
        // Prose is restored; tool calls get placeholders, not values, of every category.
        assert_eq!(reply["content"][0]["text"], format!("using {KEY} for {MAIL}"), "{mode:?}");
        assert_eq!(reply["content"][1]["input"]["cmd"], "deploy SECRET_4097 to EMAIL_1", "{mode:?}");
        assert_eq!(p.stats().engine_errors, 0, "{mode:?}");
    }
}

/// Past the range (unreachable in practice; seeded here as a restarted sidecar's `begin` would):
/// refused with its own signal and wording under both fail modes — the user turn rejected, a
/// document withheld, never raw, never `engine.error`.
#[test]
fn past_the_range_numbering_refuses_whatever_fail_mode_says() {
    for (mode, p) in modes() {
        let numbering = Arc::new(Mutex::new(Numbers::begun([("SECRET".to_string(), 999_999_999)])));
        let p = p.new_session_sharing(numbering);
        match p.judge_text(&format!("my key is {KEY}"), Role::User) {
            Standalone::Rejected { signals } => {
                assert_eq!(signals, [PLACEHOLDERS_EXHAUSTED_SIGNAL], "{mode:?}");
                let reply = rejection_text(&signals);
                assert!(reply.ends_with("This session has used up its placeholder numbers: start a new session and try again."), "{reply}");
                assert!(!reply.contains("Edit the prompt"), "{reply}");
            }
            Standalone::Passed { text, .. } => panic!("{mode:?}: passed {text:?}"),
        }
        assert_eq!(passed(&p, &format!("cfg: {KEY_B}"), Role::Document), WITHHELD, "{mode:?}");
        assert_eq!(passed(&p, &format!("write to {MAIL}"), Role::User), "write to EMAIL_1", "{mode:?}");
        assert_eq!(p.stats().engine_errors, 0, "{mode:?}");
        let mut body: Value = json!({"model": "m", "max_tokens": 1, "messages": [{"role": "user", "content": format!("key {KEY}")}]});
        match transform_request(Endpoint::AnthropicMessages, &mut body, &p) {
            Outcome::Reject { signals } => assert_eq!(signals, [PLACEHOLDERS_EXHAUSTED_SIGNAL], "{mode:?}"),
            Outcome::Forward { .. } => panic!("{mode:?}: forwarded {body}"),
        }
    }
}
