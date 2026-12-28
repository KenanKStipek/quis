//! The `names` setting (docs/aam-plugin.md §7): personal names are an
//! experimental opt-in, off by default. Off changes nothing; on gives gate-core's
//! measured behaviour (`signals.names: on`): PERSON placeholders under
//! `aam.user` and `aam.document`, restored in the reply.

use aam_core::providers::{restore_response, transform_request};
use aam_core::{Endpoint, Engine, EngineConfig, Outcome, Pipeline, PipelineConfig, Role};
use serde_json::json;

const PROMPT: &str = "Can you email Jennifer about the launch?";

fn pipeline(names: bool) -> Pipeline {
    let config = EngineConfig {
        names,
        ..EngineConfig::default()
    };
    Pipeline::new(Engine::new(&config).unwrap(), PipelineConfig::default())
}

#[test]
fn names_are_off_by_default() {
    assert!(!EngineConfig::default().names);
    let engine = Engine::new(&EngineConfig::default()).unwrap();
    for role in [Role::User, Role::Document] {
        let j = engine.judge(PROMPT, role).unwrap();
        assert_eq!(j.output, PROMPT);
        assert!(j.map.is_empty());
        assert!(!j.signals.iter().any(|s| s == "sensitive.person"), "{:?}", j.signals);
        assert!(!engine.policy(role).signal_toggles.names);
    }
    // Everything else is still obfuscated.
    let j = engine.judge("mail jane@example.com, Jennifer", Role::User).unwrap();
    assert_eq!(j.output, "mail EMAIL_1, Jennifer");
}

#[test]
fn names_on_gives_person_placeholders() {
    let engine = Engine::new(&EngineConfig {
        names: true,
        ..EngineConfig::default()
    })
    .unwrap();
    for role in [Role::User, Role::Document] {
        assert!(engine.policy(role).signal_toggles.names);
        let j = engine.judge(PROMPT, role).unwrap();
        assert_eq!(j.output, "Can you email PERSON_1 about the launch?");
        assert_eq!(j.map.get("PERSON_1").map(String::as_str), Some("Jennifer"));
        assert!(j.signals.iter().any(|s| s == "sensitive.person"), "{:?}", j.signals);
    }
    // The policy id and version are the built-in ones: names change the toggle only.
    assert_eq!(engine.policy_key(Role::User), ("aam.user".to_string(), gate_core::builtin_policy("aam.user").unwrap().version));
}

#[test]
fn names_round_trip_through_a_request_and_its_reply() {
    // Off: the prompt reaches the model as typed, and nothing is restored.
    let off = pipeline(false);
    let mut body = json!({"model": "m", "messages": [{"role": "user", "content": PROMPT}]});
    let Outcome::Forward { reverse } = transform_request(Endpoint::AnthropicMessages, &mut body, &off) else {
        panic!("a clean prompt is forwarded");
    };
    assert_eq!(body["messages"][0]["content"], PROMPT);
    assert!(reverse.is_empty());

    // On: the model sees PERSON_1, the user sees Jennifer.
    let on = pipeline(true);
    let mut body = json!({"model": "m", "messages": [{"role": "user", "content": PROMPT}]});
    let Outcome::Forward { reverse } = transform_request(Endpoint::AnthropicMessages, &mut body, &on) else {
        panic!("names are obfuscated, not rejected");
    };
    assert_eq!(body["messages"][0]["content"], "Can you email PERSON_1 about the launch?");
    let mut reply = json!({"type": "message", "role": "assistant", "content": [
        {"type": "text", "text": "Drafted a note to PERSON_1."}]});
    restore_response(Endpoint::AnthropicMessages, &mut reply, &reverse);
    assert_eq!(reply["content"][0]["text"], "Drafted a note to Jennifer.");
    assert_eq!(on.stats().obfuscated.get("PERSON"), Some(&1));
}
