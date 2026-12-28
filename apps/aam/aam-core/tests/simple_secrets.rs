//! A simple secret, a word or a short number, is hidden where a word names it and in the assistant's own words, and not
//! remembered for the rest of the session, also when the hosted gate named it; a custom term is remembered, whatever its
//! category. (What the shared vectors hold, `requests.json`, isn't repeated here.)

use std::collections::BTreeMap;
use std::sync::Arc;

use aam_core::engine::{Action, CustomTerm, EngineConfig};
use aam_core::hosted::{HostedError, HostedGate, HostedItem, HostedSignal, HostedVerdict};
use aam_core::{providers::transform_request, Emitted, Endpoint, Engine, Outcome, Pipeline, PipelineConfig, Session};
use serde_json::{json, Value};

/// What goes out of one request: a tool's result, then what the model said, then the newest turn.
fn sent(p: &Pipeline, result: &str, said: &str, turn: &str) -> [String; 3] {
    let mut body = json!({"model": "claude-opus-5-5", "max_tokens": 1, "messages": [
        {"role": "user", "content": "go"},
        {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "Read", "input": {}}]},
        {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": result}]},
        {"role": "assistant", "content": said},
        {"role": "user", "content": turn},
    ]});
    assert!(matches!(transform_request(Endpoint::AnthropicMessages, &mut body, p), Outcome::Forward { .. }));
    let text = |v: &Value| v.as_str().map_or_else(|| v[0]["text"].as_str().unwrap().to_string(), String::from);
    [text(&body["messages"][2]["content"][0]["content"]), text(&body["messages"][3]["content"]), text(&body["messages"][4]["content"])]
}

/// Names `function` where a sentence says that it is the code word, which no local rule knows.
struct Gate;

impl HostedGate for Gate {
    fn judge(&self, items: &[HostedItem]) -> Vec<Result<HostedVerdict, HostedError>> {
        items
            .iter()
            .map(|item| {
                let at = item.prompt.find("code word is function").map(|i| i + "code word is ".len());
                Ok(HostedVerdict {
                    action: if at.is_some() { Action::Obfuscate } else { Action::Allow },
                    signals: at.map(|a| HostedSignal { name: "sensitive.secret.password".into(), span: Some((a, a + 8)) }).into_iter().collect(),
                    output_prompt: Some(at.map_or(item.prompt.clone(), |a| format!("{}SECRET_9{}", &item.prompt[..a], &item.prompt[a + 8..]))),
                    map: at.map(|_| ("SECRET_9".to_string(), "function".to_string())).into_iter().collect(),
                    policy_id: item.policy_id.clone(),
                    policy_version: "1".into(),
                    terms_version: 0,
                    rule_pack: None,
                    judging_version: None,
                })
            })
            .collect()
    }
}

#[test]
fn one_the_hosted_gate_named_is_not_remembered_either() {
    let engine = Engine::new(&EngineConfig::default()).unwrap().with_hosted(Arc::new(Gate), false);
    let p = Pipeline::new(engine, PipelineConfig::default());
    let got = sent(&p, "The code word is function. A function is code.", "Every function is fine.", "Rename the function.");
    assert_eq!(got, ["The code word is SECRET_1. A function is code.", "Every SECRET_1 is fine.", "Rename the function."]);
}

/// The assistant's own words are read by no rule, so there a simple value is hidden wherever it stands, or a PIN that a
/// reply repeated would go out with the next request. In what it wrote into a file or a command, where nobody remembers how
/// (`tool_echo.rs`), a number is hidden and a word that no word names stays, in every format.
#[test]
fn it_is_hidden_in_the_assistants_words_and_a_number_in_its_tool_calls() {
    let read = "The password is \"function\".\nPIN: 4711\n";
    let (said, code) = ("Your PIN is 4711, and the password function.", "function a() { return 4711 }");
    let hidden = "Your PIN is SECRET_2, and the password SECRET_1.";
    let args = json!({ "content": code }).to_string();
    let written = "function a() { return SECRET_2 }";
    let written_args = json!({ "content": written }).to_string();
    for (endpoint, mut body, words, calls) in [
        (
            Endpoint::AnthropicMessages,
            json!({"model": "claude-opus-5-5", "max_tokens": 1, "messages": [
                {"role": "user", "content": read},
                {"role": "assistant", "content": [{"type": "text", "text": said}, {"type": "tool_use", "id": "t1", "name": "Write", "input": {"content": code}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1", "content": "ok"}]},
                {"role": "assistant", "content": said},
                {"role": "user", "content": "Go on."},
            ]}),
            vec!["/messages/1/content/0/text", "/messages/3/content"],
            vec![("/messages/1/content/1/input/content", written.to_string())],
        ),
        (
            Endpoint::OpenAiChat,
            json!({"model": "gpt-5", "messages": [
                {"role": "user", "content": read},
                {"role": "assistant", "content": said, "refusal": said, "tool_calls": [{"id": "t1", "type": "function", "function": {"name": "write", "arguments": args}}]},
                {"role": "tool", "tool_call_id": "t1", "content": "ok"},
                {"role": "user", "content": "Go on."},
            ]}),
            vec!["/messages/1/content", "/messages/1/refusal"],
            vec![("/messages/1/tool_calls/0/function/arguments", written_args.clone())],
        ),
        (
            Endpoint::OpenAiResponses,
            json!({"model": "gpt-5", "input": [
                {"type": "message", "role": "user", "content": read},
                {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": said, "annotations": []}]},
                {"type": "custom_tool_call", "call_id": "t1", "name": "apply_patch", "input": code},
                {"type": "custom_tool_call_output", "call_id": "t1", "output": "ok"},
                {"type": "function_call", "call_id": "t2", "name": "write", "arguments": args},
                {"type": "function_call_output", "call_id": "t2", "output": "ok"},
                {"type": "message", "role": "user", "content": "Go on."},
            ]}),
            vec!["/input/1/content/0/text"],
            vec![("/input/2/input", written.to_string()), ("/input/4/arguments", written_args.clone())],
        ),
    ] {
        let p = Pipeline::new(Engine::new(&EngineConfig::default()).unwrap(), PipelineConfig::default());
        assert!(matches!(transform_request(endpoint, &mut body, &p), Outcome::Forward { .. }));
        for path in words {
            assert_eq!(body.pointer(path).unwrap(), hidden, "{path}");
        }
        for (path, call) in calls {
            assert_eq!(body.pointer(path).unwrap(), &call, "{path}");
        }
    }
}

#[test]
fn a_term_in_the_category_of_secrets_is_remembered() {
    let term = || CustomTerm { value: "falcon".into(), category: "SECRET".into() };
    let from_file = Engine::new(&EngineConfig { custom_terms: vec![term()], ..EngineConfig::default() }).unwrap();
    let synced = Engine::new(&EngineConfig::default()).unwrap().with_hosted(Arc::new(Gate), true);
    assert!(synced.apply_synced_terms(1, vec![term()]).unwrap());
    for engine in [from_file, synced] {
        let p = Pipeline::new(engine, PipelineConfig::default());
        let got = sent(&p, "falcon flies", "The falcon flew.", "Good.");
        assert_eq!(got, ["SECRET_1 flies", "The SECRET_1 flew.", "Good."]);
    }
}

#[test]
fn it_keeps_its_name_and_counts_its_memory_once() {
    let mut s = Session::new();
    let one = |value: &str| BTreeMap::from([("SECRET_1".to_string(), value.to_string())]);
    let mut emitted = Emitted::new();
    assert_eq!(s.absorb("PIN: SECRET_1", &one("1000"), &mut emitted).unwrap().1, ["SECRET"]);
    let bytes = s.approx_bytes();
    assert_eq!(s.forward("1000", &mut emitted), "1000");
    assert_eq!(s.forward_own_words("It is 1000.", &mut emitted), "It is SECRET_1.");
    assert!(s.absorb("PIN: SECRET_1", &one("1000"), &mut emitted).unwrap().1.is_empty(), "nothing new");
    // As a term, it is remembered from then on, under its name.
    assert_eq!(s.absorb_with_terms("max SECRET_1", &one("1000"), &mut emitted, &|v| v == "1000").unwrap().0, "max SECRET_1");
    assert_eq!((s.forward("1000", &mut emitted), s.len(), s.approx_bytes()), ("SECRET_1".into(), 1, bytes));
    // Named again by a word alone, it stays remembered.
    s.absorb("PIN: SECRET_1", &one("1000"), &mut emitted).unwrap();
    assert_eq!(s.forward("1000", &mut emitted), "SECRET_1");
}
