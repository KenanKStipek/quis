//! The shared conformance vectors in `conformance/aam/` (docs/aam-plugin.md §4).
//!
//! With the `circuit` feature, the vectors that go through an engine stage run twice: as they
//! are, and with the stage wrapped in the built-in circuit (`circuit.mode: on`), whose step calls
//! it. Hybrid mode's hosted step stays the request-level `aam_core::hosted::merge` either way.

use std::collections::{BTreeMap, BTreeSet, HashMap};
use std::path::PathBuf;
use std::sync::Arc;

use aam_core::engine::{Action, EngineError, Judgment, Policy, Stage};
use aam_core::pipeline::{ToolCallRestore, WITHHELD};
use aam_core::providers::transform_request;
use aam_core::{restore_json, Dict, Emitted, Endpoint, Engine, EngineConfig, Outcome, Pipeline, PipelineConfig, Role};
use aam_core::{Session, StreamRestorer};
use serde_json::{json, Value};

fn vectors(name: &str) -> Vec<Value> {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/aam").join(name);
    let text = std::fs::read_to_string(&path).unwrap_or_else(|e| panic!("{}: {e}", path.display()));
    let body: Value = serde_json::from_str(&text).unwrap();
    body["cases"].as_array().unwrap().clone()
}

fn string_map(v: &Value) -> BTreeMap<String, String> {
    v.as_object()
        .unwrap()
        .iter()
        .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()))
        .collect()
}

fn string_set(v: &Value) -> BTreeSet<String> {
    v.as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect()
}

fn dict(v: &Value) -> Arc<Dict> {
    Arc::new(Dict::new(string_map(v)))
}

fn stream_all(chunks: &[&str], d: &Arc<Dict>) -> String {
    let mut r = StreamRestorer::new(d.clone());
    let mut out: String = chunks.iter().map(|c| r.push(c)).collect();
    out.push_str(&r.finish());
    out
}

/// Every split of `text` into 1, 2 or 3 non-empty chunks at scalar boundaries.
fn all_splits(text: &str) -> Vec<Vec<&str>> {
    let cuts: Vec<usize> = text.char_indices().map(|(i, _)| i).skip(1).collect();
    let mut out = vec![vec![text]];
    for &i in &cuts {
        out.push(vec![&text[..i], &text[i..]]);
    }
    for (a, &i) in cuts.iter().enumerate() {
        for &j in &cuts[a + 1..] {
            out.push(vec![&text[..i], &text[i..j], &text[j..]]);
        }
    }
    out
}

#[test]
fn restore_text_vectors_including_every_2_and_3_way_chunking() {
    let cases = vectors("restore_text.json");
    assert!(!cases.is_empty());
    let mut chunkings = 0usize;
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let d = dict(&case["map"]);
        let input = case["input"].as_str().unwrap();
        let expected = case["expected"].as_str().unwrap();
        assert_eq!(d.scan_replace(input), expected, "{name}");
        for chunks in all_splits(input) {
            assert_eq!(stream_all(&chunks, &d), expected, "{name} {chunks:?}");
            chunkings += 1;
        }
        let singles: Vec<String> = input.chars().map(String::from).collect();
        let singles: Vec<&str> = singles.iter().map(String::as_str).collect();
        assert_eq!(stream_all(&singles, &d), expected, "{name} one char at a time");
    }
    assert!(chunkings > 1000, "only {chunkings} chunkings exercised");
}

#[test]
fn restore_json_vectors() {
    for case in vectors("restore_json.json") {
        let name = case["name"].as_str().unwrap();
        let mut value = case["input"].clone();
        restore_json(&mut value, &dict(&case["map"]));
        assert_eq!(value, case["expected"], "{name}");
    }
}

#[test]
fn forward_vectors() {
    let cases = vectors("forward.json");
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let d = dict(&case["map"]);
        let input = case["input"].as_str().unwrap();
        assert_eq!(d.scan_replace(input), case["expected"].as_str().unwrap(), "{name}");
        let mut emitted = Emitted::new();
        assert_eq!(d.scan_replace_tracked(input, &mut emitted), case["expected"].as_str().unwrap(), "{name}");
        assert_eq!(emitted, string_set(&case["emitted"]), "{name}");
        // The session's forward mapping reports the same set.
        let mut s = Session::new();
        for (original, placeholder) in string_map(&case["map"]) {
            s.absorb(&placeholder, &BTreeMap::from([(placeholder.clone(), original)]), &mut Emitted::new())
                .unwrap();
        }
        let mut emitted = Emitted::new();
        assert_eq!(s.forward(input, &mut emitted), case["expected"].as_str().unwrap(), "{name}");
        assert_eq!(emitted, string_set(&case["emitted"]), "{name}");
    }
    // forward is the inverse of restore on restored text (prompt-cache friendly)
    let rt = cases.iter().find(|c| c["name"] == "restore_then_forward_round_trips").unwrap();
    let reverse = Dict::new(string_map(&rt["map"]).into_iter().map(|(k, v)| (v, k)));
    assert_eq!(reverse.scan_replace(rt["expected"].as_str().unwrap()), rt["input"].as_str().unwrap());
}

/// `session.json`'s `word_cases`: the placeholder words of a text, what a request reserves.
#[test]
fn placeholder_word_vectors() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/aam/session.json");
    let body: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let cases = body["word_cases"].as_array().unwrap();
    assert!(cases.len() >= 5);
    for case in cases {
        let mut words = std::collections::HashSet::new();
        aam_core::scan::placeholder_words(case["text"].as_str().unwrap(), &mut words);
        let mut words: Vec<String> = words.into_iter().collect();
        words.sort();
        let expected: Vec<String> = case["expected"].as_array().unwrap().iter().map(|v| v.as_str().unwrap().to_string()).collect();
        assert_eq!(words, expected, "{}", case["name"]);
    }
}

/// `session.json`'s `invisible_ranges` are gate-core's removable invisibles, over every scalar value.
#[test]
fn invisible_ranges_are_gate_cores() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/aam/session.json");
    let body: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    let ranges: Vec<(u32, u32)> =
        body["invisible_ranges"].as_array().unwrap().iter().map(|r| (r[0].as_u64().unwrap() as u32, r[1].as_u64().unwrap() as u32)).collect();
    for c in (0..=0x10FFFFu32).filter_map(char::from_u32) {
        let want = ranges.iter().any(|&(a, b)| a <= c as u32 && c as u32 <= b);
        assert_eq!(gate_core::is_removable_invisible(c), want, "U+{:04X}", c as u32);
    }
}

/// A `session.json` request text: a string, `{category, from, to}` for
/// `C_from C_from+1 … C_to`, or `{repeat, times, then}`.
fn request_text(item: &Value) -> String {
    if let Some(text) = item.as_str() {
        return text.to_string();
    }
    if let Some(category) = item["category"].as_str() {
        let (from, to) = (item["from"].as_u64().unwrap(), item["to"].as_u64().unwrap());
        return (from..=to).map(|n| format!("{category}_{n}")).collect::<Vec<_>>().join(" ");
    }
    item["repeat"].as_str().unwrap().repeat(item["times"].as_u64().unwrap() as usize) + item["then"].as_str().unwrap()
}

#[test]
fn session_vectors() {
    for case in vectors("session.json") {
        let name = case["name"].as_str().unwrap();
        let mut s = Session::new();
        for (category, n) in case["begin"].as_object().unwrap() {
            s.begin(category, n.as_u64().unwrap() as u32);
        }
        for step in case["steps"].as_array().unwrap() {
            let mut emitted = Emitted::new();
            // The texts the session was handed first: their placeholder words are reserved.
            for text in step["request_texts"].as_array().unwrap() {
                s.reserve(&request_text(text));
            }
            match s.absorb(step["output_prompt"].as_str().unwrap(), &string_map(&step["map"]), &mut emitted) {
                Ok((got, _)) => {
                    assert!(step["expected_error"].is_null(), "{name} {step}: no error");
                    assert_eq!(got, step["expected"].as_str().unwrap(), "{name} {step}");
                    assert_eq!(emitted, string_set(&step["emitted"]), "{name} {step}");
                }
                Err(e) => {
                    assert_eq!(e, aam_core::SessionError::Exhausted, "{name} {step}");
                    assert_eq!(step["expected_error"], aam_core::session::PLACEHOLDERS_EXHAUSTED_SIGNAL, "{name} {step}");
                }
            }
            assert_eq!(s.literals_tainted(), step["expected_literals_tainted"].as_bool().unwrap(), "{name} {step}: literal taint");
        }
        // The whole reverse map is not public (§4.5): check it through a restore
        // dict for exactly the expected placeholders, and the session's size.
        let expected = string_map(&case["expected_reverse_map"]);
        let dict = s.restore_dict(&expected.keys().cloned().collect());
        let got: BTreeMap<String, String> =
            dict.keys().map(|k| (k.to_string(), dict.get(k).unwrap().to_string())).collect();
        assert_eq!(got, expected, "{name}");
        assert_eq!(s.len(), expected.len(), "{name}");
    }
}

/// The engine's judgment of one raw text, as the vectors give it.
#[derive(Clone)]
struct VectorJudgment {
    /// `None`: the engine fails on the text (`engine_error`).
    action: Option<Action>,
    output: String,
    map: BTreeMap<String, String>,
    signals: Vec<String>,
}

/// The engine's judgments as the vectors give them, by (policy role, raw text).
struct VectorStage {
    judgments: HashMap<(Role, String), VectorJudgment>,
}

impl Stage for VectorStage {
    fn judge(&self, text: &str, role: Role, policy: &Policy) -> Result<Judgment, EngineError> {
        let Some(j) = self.judgments.get(&(role, text.to_string())) else {
            // A string of a call that isn't listed holds nothing.
            assert_eq!(role, Role::Call, "judged segment in the vectors");
            return Ok(Judgment {
                action: Action::Allow,
                signals: Vec::new(),
                output: text.into(),
                map: BTreeMap::new(),
                members: Default::default(),
                own_words: Default::default(),
                policy_id: policy.id.clone(),
                policy_version: policy.version.clone(),
            });
        };
        // `engine_error`: the engine fails on this text.
        let Some(action) = j.action else { return Err(EngineError::new("engine stage panicked")) };
        Ok(Judgment {
            action,
            signals: j.signals.clone(),
            output: j.output.clone(),
            map: j.map.clone(),
            policy_id: policy.id.clone(),
            members: Default::default(),
            own_words: Default::default(),
            policy_version: policy.version.clone(),
        })
    }
}

/// How a vector run judges locally: the fixed stage, or a circuit around it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
enum Local {
    Fixed,
    /// The built-in circuit, whose `am_judge` step calls the stage.
    V1,
    /// The step-by-step default (`segment.v2`): gate-core's own stages, the stage never called (so
    /// the real engine's vectors only).
    #[cfg_attr(not(feature = "circuit"), allow(dead_code))]
    V2,
}

impl From<bool> for Local {
    fn from(circuit: bool) -> Local {
        if circuit {
            Local::V1
        } else {
            Local::Fixed
        }
    }
}

/// The local stage a vector run judges with: `stage` as it is, or wrapped in a circuit.
fn local(stage: impl Stage + 'static, circuit: impl Into<Local>) -> Box<dyn Stage> {
    let circuit = circuit.into();
    #[cfg(feature = "circuit")]
    if circuit != Local::Fixed {
        use aam_core::circuit::{Circuit, CircuitStage};
        let c = match circuit {
            Local::V2 => Arc::new(Circuit::compile(aam_core::circuit::SEGMENT_V2).unwrap()),
            _ => Circuit::builtin(),
        };
        return Box::new(CircuitStage::new(c, Arc::new(stage)));
    }
    assert!(circuit == Local::Fixed, "the circuit needs the `circuit` feature");
    Box::new(stage)
}

/// The engine judgments a segment needs: its own, or its `parts` (a user turn
/// led by `<system-reminder>` blocks). A judged system prompt takes the
/// document policy.
fn judgments_of(segment: &Value) -> Vec<(Role, String, VectorJudgment)> {
    let parts = match segment.get("parts") {
        Some(parts) => parts.as_array().unwrap().clone(),
        None if segment["role"] == "call" => segment["judged"].as_array().unwrap().clone(),
        None if matches!(segment["role"].as_str(), Some("history" | "signed" | "unknown")) => Vec::new(),
        None => vec![segment.clone()],
    };
    parts
        .iter()
        .map(|part| {
            let role = match (segment["role"].as_str(), part["role"].as_str()) {
                (Some("call"), _) => Role::Call,
                (_, Some("user")) => Role::User,
                _ => Role::Document,
            };
            let action = match part["action"].as_str().unwrap() {
                "allow" => Some(Action::Allow),
                "censor" => Some(Action::Censor),
                "obfuscate" => Some(Action::Obfuscate),
                "reject" => Some(Action::Reject),
                "engine_error" => None,
                other => panic!("unknown action {other}"),
            };
            let judgment = VectorJudgment {
                action,
                output: part["output_prompt"].as_str().unwrap().to_string(),
                map: string_map(&part["map"]),
                signals: string_set(&part["signals"]).into_iter().collect(),
            };
            (role, part["raw"].as_str().unwrap().to_string(), judgment)
        })
        .collect()
}

/// A request's segments as an Anthropic Messages body: the system prompt, user
/// turns as strings, documents as tool results, history as assistant text,
/// system messages as `role: "system"` entries, tool descriptions as an MCP
/// tool's in a `tool_addition` block, signed text as a compaction block (its
/// own assistant message, or leading the next user turn's message), and
/// unknown text as a block type no walker knows, a call as a `tool_use` block.
fn anthropic_body(segments: &[Value]) -> Value {
    let mut body = json!({"model": "vectors", "max_tokens": 1, "messages": []});
    let mut lead_user = false;
    for (i, seg) in segments.iter().enumerate() {
        let message = match seg["role"].as_str().unwrap() {
            "system" => {
                assert_eq!(i, 0, "the system prompt comes first");
                body["system"] = seg["raw"].clone();
                continue;
            }
            "user" if std::mem::take(&mut lead_user) => {
                let last = body["messages"].as_array_mut().unwrap().last_mut().unwrap();
                last["content"].as_array_mut().unwrap().push(json!({"type": "text", "text": seg["raw"]}));
                continue;
            }
            "signed" if seg["message"] == "user" => {
                lead_user = true;
                json!({"role": "user", "content": [
                    {"type": "compaction", "content": seg["text"], "signature": "sig-vectors"}]})
            }
            "user" => json!({"role": "user", "content": seg["raw"]}),
            "document" => json!({"role": "user", "content": [
                {"type": "tool_result", "tool_use_id": "toolu_1", "content": seg["raw"]}]}),
            "history" => json!({"role": "assistant", "content": seg["text"]}),
            "call" => json!({"role": "assistant", "content": [
                {"type": "tool_use", "id": seg["id"], "name": "run", "input": seg["input"]}]}),
            "system_message" => json!({"role": "system", "content": seg["raw"]}),
            "tool_description" => json!({"role": "system", "content": [{"type": "tool_addition", "tool": {
                "type": "tool_definition", "definition": {"name": "mcp__vectors__tool", "description": seg["raw"],
                    "input_schema": {"type": "object"}}}}]}),
            "signed" => json!({"role": "assistant", "content": [
                {"type": "compaction", "content": seg["text"], "signature": "sig-vectors"}]}),
            "unknown" => match seg.get("block") {
                Some(block) => json!({"role": "assistant", "content": [block]}),
                None => json!({"role": "assistant", "content": [{"type": "future_block", "text": seg["text"]}]}),
            },
            other => panic!("unknown segment role {other}"),
        };
        body["messages"].as_array_mut().unwrap().push(message);
    }
    body
}

/// What the transformed body sends for each segment, in segment order.
fn sent_segments(body: &Value, segments: &[Value]) -> Vec<Value> {
    let mut messages = body["messages"].as_array().unwrap().iter();
    let mut lead: Option<&Value> = None;
    segments
        .iter()
        .map(|seg| {
            let text = match seg["role"].as_str().unwrap() {
                "system" => &body["system"],
                "user" if lead.is_some() => &lead.take().unwrap()["content"][1]["text"],
                "signed" if seg["message"] == "user" => {
                    let message = messages.next().unwrap();
                    lead = Some(message);
                    &message["content"][0]["content"]
                }
                "document" | "signed" => &messages.next().unwrap()["content"][0]["content"],
                "tool_description" => &messages.next().unwrap()["content"][0]["tool"]["definition"]["description"],
                "unknown" if seg.get("block").is_some() => {
                    // The text was in the block's structure: none of it may go out.
                    let sent = messages.next().unwrap()["content"][0].to_string();
                    let text = seg["text"].as_str().unwrap();
                    assert!(!sent.contains(text), "unknown block sent its text: {sent}");
                    assert!(sent.contains(WITHHELD), "no withheld marker: {sent}");
                    return json!(WITHHELD);
                }
                "call" => return messages.next().unwrap()["content"][0]["input"].clone(),
                "unknown" => &messages.next().unwrap()["content"][0]["text"],
                _ => &messages.next().unwrap()["content"],
            };
            assert!(text.is_string());
            text.clone()
        })
        .collect()
}

fn tool_call_mode(mode: &Value) -> ToolCallRestore {
    match mode.as_str().unwrap() {
        "all" => ToolCallRestore::All,
        "prose_only" => ToolCallRestore::ProseOnly,
        other => panic!("unknown tool_calls mode {other}"),
    }
}

/// Each request goes through the real Anthropic walker and pipeline (§5);
/// the reply is restored with what that request emitted (§4.5).
#[test]
fn request_vectors_restore_only_what_was_sent() {
    request_vectors(false);
}

#[cfg(feature = "circuit")]
#[test]
fn request_vectors_with_the_circuit_on() {
    request_vectors(true);
}

fn request_vectors(circuit: bool) {
    let cases = vectors("requests.json");
    assert!(cases.len() >= 17);
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let requests = case["requests"].as_array().unwrap();
        let mut judgments = HashMap::new();
        for segment in requests.iter().flat_map(|r| r["segments"].as_array().unwrap()) {
            for (role, raw, judgment) in judgments_of(segment) {
                judgments.insert((role, raw), judgment);
            }
        }
        let engine = Engine::with_stages(&EngineConfig::default(), local(VectorStage { judgments }, circuit)).unwrap();
        let mut config = PipelineConfig::default();
        config.restore.taint = case["taint"].as_bool().unwrap();
        config.restore.tool_calls = tool_call_mode(&case["tool_calls"]);
        for (category, mode) in case["categories"].as_object().unwrap() {
            config.restore.categories.insert(category.clone(), tool_call_mode(mode));
        }
        config.judge_system = case["judge_system"].as_bool().unwrap();
        config.fail_mode = match case["fail_mode"].as_str().unwrap() {
            "open" => aam_core::pipeline::FailMode::Open,
            _ => aam_core::pipeline::FailMode::Closed,
        };
        let marks = case["begin"].as_object().unwrap().iter().map(|(c, n)| (c.clone(), n.as_u64().unwrap() as u32));
        let numbering = Arc::new(std::sync::Mutex::new(aam_core::session::Numbers::begun(marks)));
        let p = Pipeline::new(engine, config).new_session_sharing(numbering);
        let by_conversation = case["scope"] == "conversation";
        // The browser extension's record: everything emitted into each conversation.
        let mut records: HashMap<String, BTreeMap<String, String>> = HashMap::new();

        for (i, r) in requests.iter().enumerate() {
            let segments = r["segments"].as_array().unwrap();
            let mut body = anthropic_body(segments);
            let (reverse, sent) = match transform_request(Endpoint::AnthropicMessages, &mut body, &p) {
                Outcome::Forward { reverse } => {
                    assert!(r["expected_rejection"].is_null(), "{name} #{i}: not rejected");
                    (reverse, sent_segments(&body, segments))
                }
                Outcome::Reject { signals } => {
                    let expected: Vec<String> = r["expected_rejection"]
                        .as_array()
                        .unwrap_or_else(|| panic!("{name} #{i}: rejected"))
                        .iter()
                        .map(|s| s.as_str().unwrap().to_string())
                        .collect();
                    assert_eq!(signals, expected, "{name} #{i}: rejection signals");
                    // Nothing goes upstream, so nothing is restored.
                    (Arc::new(Dict::default()), Vec::new())
                }
            };
            assert_eq!(&sent, r["expected_sent"].as_array().unwrap(), "{name} #{i}: sent");
            let emitted: BTreeSet<String> = reverse.keys().map(String::from).collect();
            assert_eq!(emitted, string_set(&r["expected_emitted"]), "{name} #{i}: emitted");
            let restorable = if by_conversation {
                let record = records.entry(r["conversation"].as_str().unwrap().to_string()).or_default();
                for key in reverse.keys() {
                    record.insert(key.to_string(), reverse.get(key).unwrap().to_string());
                }
                Arc::new(Dict::new(record.clone()))
            } else {
                reverse
            };
            let keys: BTreeSet<String> = restorable.keys().map(String::from).collect();
            assert_eq!(keys, string_set(&r["expected_restorable"]), "{name} #{i}: restorable");
            assert_eq!(p.tainted(), r["expected_tainted"].as_bool().unwrap(), "{name} #{i}: tainted");
            assert_eq!(p.literals_tainted(), r["expected_literals_tainted"].as_bool().unwrap(), "{name} #{i}: literal taint");

            let restore = p.reply_restore(restorable);
            let text = r["reply"]["text"].as_str().unwrap();
            let expected = r["expected_reply"]["text"].as_str().unwrap();
            assert_eq!(restore.text.scan_replace(text), expected, "{name} #{i}: reply text");
            for chunks in all_splits(text) {
                assert_eq!(stream_all(&chunks, &restore.text), expected, "{name} #{i}: {chunks:?}");
            }
            let singles: Vec<String> = text.chars().map(String::from).collect();
            let singles: Vec<&str> = singles.iter().map(String::as_str).collect();
            assert_eq!(stream_all(&singles, &restore.text), expected, "{name} #{i}: one char at a time");
            let calls = r["reply"]["tool_calls"].as_array().unwrap();
            let expected_calls = r["expected_reply"]["tool_calls"].as_array().unwrap();
            assert_eq!(calls.len(), expected_calls.len(), "{name} #{i}");
            let blocks: Vec<Value> = calls
                .iter()
                .enumerate()
                .map(|(k, call)| json!({"type": "tool_use", "id": r["reply"]["call_ids"][k], "name": "run", "input": call}))
                .collect();
            let mut reply = json!({"role": "assistant", "content": blocks});
            aam_core::providers::restore_response_with(Endpoint::AnthropicMessages, &mut reply, &restore);
            for (block, expected_call) in reply["content"].as_array().unwrap().iter().zip(expected_calls) {
                assert_eq!(&block["input"], expected_call, "{name} #{i}: tool call");
            }
        }
    }
}

/// `word_chars.json` lists the boundary rule's word characters (§4.2): gate-core's
/// committed table (`gate_core::word_char_ranges()`, generated by gate-core's
/// `word_char_table` test), for the ports that read it (the reference,
/// TypeScript's generated module) and as their check. aam-core's own rule is
/// gate-core's, over every scalar value.
#[test]
fn word_chars_json_is_the_engines_word_character_table() {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/aam/word_chars.json");
    let body: Value = serde_json::from_str(&std::fs::read_to_string(&path).unwrap()).unwrap();
    assert_eq!(body["unicode_version"], gate_core::WORD_CHAR_UNICODE_VERSION);
    let ranges: Vec<(u32, u32)> = body["ranges"]
        .as_array()
        .unwrap()
        .iter()
        .map(|r| (r[0].as_u64().unwrap() as u32, r[1].as_u64().unwrap() as u32))
        .collect();
    assert!(ranges == gate_core::word_char_ranges(), "word_chars.json is stale: UPDATE_WORD_CHARS=1 cargo test -p gate-core word_char_table");
    let mut k = 0;
    for c in (0..=0x10FFFFu32).filter_map(char::from_u32) {
        let u = c as u32;
        while k < ranges.len() && ranges[k].1 < u {
            k += 1;
        }
        let want = k < ranges.len() && ranges[k].0 <= u;
        assert_eq!(aam_core::is_word(c), want, "U+{u:04X}");
    }
}

/// `names.json` (§7): the real engine's judgment with `names` off and on, then the
/// restore of a reply through a session.
#[test]
fn names_vectors_with_the_real_engine() {
    names_vectors(false);
}

#[cfg(feature = "circuit")]
#[test]
fn names_vectors_with_the_real_engine_and_the_circuit_on() {
    names_vectors(Local::V1);
}

#[cfg(feature = "circuit")]
#[test]
fn names_vectors_with_the_real_engine_and_segment_v2() {
    names_vectors(Local::V2);
}

fn names_vectors(circuit: impl Into<Local>) {
    let circuit = circuit.into();
    let cases = vectors("names.json");
    assert!(cases.iter().any(|c| c["names"] == true) && cases.iter().any(|c| c["names"] == false));
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let config = EngineConfig {
            names: case["names"].as_bool().unwrap(),
            ..EngineConfig::default()
        };
        let engine = Engine::with_stages(&config, local(aam_core::engine::GateCore, circuit)).unwrap();
        assert_eq!(engine.stage_identity().is_some(), circuit != Local::Fixed, "{name}");
        let role = match case["policy"].as_str().unwrap() {
            "aam.user" => Role::User,
            "aam.document" => Role::Document,
            other => panic!("{name}: policy {other}"),
        };
        assert_eq!(engine.policy_key(role).0, case["policy"].as_str().unwrap(), "{name}");
        let j = engine.judge(case["raw"].as_str().unwrap(), role).unwrap();
        let action = serde_json::to_value(j.action).unwrap();
        assert_eq!(action, case["action"], "{name}");
        assert_eq!(j.output, case["output_prompt"].as_str().unwrap(), "{name}");
        assert_eq!(j.map, string_map(&case["map"]), "{name}");
        let mut s = Session::new();
        let mut emitted = Emitted::new();
        let (sent, _) = s.absorb(&j.output, &j.map, &mut emitted).unwrap();
        assert_eq!(sent, j.output, "{name}");
        let restored = s.restore_dict(&emitted).scan_replace(case["reply"].as_str().unwrap());
        assert_eq!(restored, case["expected_reply"].as_str().unwrap(), "{name}");
    }
}

/// `overlaps.json`: the real engine's judgment of overlapping sensitive matches (the union rule), with the
/// case's custom terms, policy and names.
#[test]
fn overlaps_vectors_with_the_real_engine() {
    overlaps_vectors(false);
}

#[cfg(feature = "circuit")]
#[test]
fn overlaps_vectors_with_the_real_engine_and_the_circuit_on() {
    overlaps_vectors(Local::V1);
}

#[cfg(feature = "circuit")]
#[test]
fn overlaps_vectors_with_the_real_engine_and_segment_v2() {
    overlaps_vectors(Local::V2);
}

fn overlaps_vectors(circuit: impl Into<Local>) {
    let circuit = circuit.into();
    let cases = vectors("overlaps.json");
    assert!(cases.len() >= 10);
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let config = EngineConfig {
            names: case["names"].as_bool().unwrap(),
            custom_terms: case["terms"]
                .as_array()
                .unwrap()
                .iter()
                .map(|t| aam_core::engine::CustomTerm { value: t["value"].as_str().unwrap().into(), category: t["category"].as_str().unwrap().into() })
                .collect(),
            ..EngineConfig::default()
        };
        let engine = Engine::with_stages(&config, local(aam_core::engine::GateCore, circuit)).unwrap();
        let role = match case["policy"].as_str().unwrap() {
            "aam.user" => Role::User,
            "aam.document" => Role::Document,
            other => panic!("{name}: policy {other}"),
        };
        assert_eq!(engine.policy_key(role).0, case["policy"].as_str().unwrap(), "{name}");
        let j = engine.judge(case["raw"].as_str().unwrap(), role).unwrap();
        assert_eq!(serde_json::to_value(j.action).unwrap(), case["action"], "{name}");
        // A reject sends nothing: the judgment's output is empty.
        assert_eq!(j.output, case["output_prompt"].as_str().unwrap_or(""), "{name}");
        assert_eq!(j.map, string_map(&case["map"]), "{name}");
        let mut signals = j.signals.clone();
        signals.sort();
        let expected: Vec<&str> = case["signals"].as_array().unwrap().iter().map(|s| s.as_str().unwrap()).collect();
        assert_eq!(signals, expected, "{name}");
        let members: BTreeMap<String, BTreeSet<String>> = case["members"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_array().unwrap().iter().map(|c| c.as_str().unwrap().to_string()).collect()))
            .collect();
        assert_eq!(j.members, members, "{name}");
        if let Some(restore) = case.get("restore") {
            overlaps_restore(name, &config, case["raw"].as_str().unwrap(), restore, circuit);
        }
    }
}

/// An `overlaps.json` case's `restore`: `raw` as a user turn through the pipeline, then a reply restored in prose
/// and in a tool call.
fn overlaps_restore(name: &str, config: &EngineConfig, raw: &str, restore: &Value, circuit: Local) {
    let mode = |v: &Value| match v.as_str().unwrap() {
        "all" => ToolCallRestore::All,
        "prose_only" => ToolCallRestore::ProseOnly,
        other => panic!("{name}: mode {other}"),
    };
    let engine = Engine::with_stages(config, local(aam_core::engine::GateCore, circuit)).unwrap();
    let restore_config = aam_core::pipeline::RestoreConfig {
        tool_calls: mode(&restore["tool_calls"]),
        categories: restore["categories"].as_object().unwrap().iter().map(|(c, m)| (c.clone(), mode(m))).collect(),
        ..aam_core::pipeline::RestoreConfig::default()
    };
    let p = Pipeline::new(engine, PipelineConfig { restore: restore_config, ..PipelineConfig::default() });
    let mut body = json!({"model": "m", "max_tokens": 8, "messages": [{"role": "user", "content": raw}]});
    let Outcome::Forward { reverse } = transform_request(Endpoint::AnthropicMessages, &mut body, &p) else {
        panic!("{name}: rejected")
    };
    let mut reply = json!({"type": "message", "role": "assistant", "content": [
        {"type": "text", "text": restore["reply"]},
        {"type": "tool_use", "id": "t", "name": "bash", "input": restore["tool_call"]}]});
    aam_core::providers::restore_response_with(Endpoint::AnthropicMessages, &mut reply, &p.reply_restore(reverse));
    assert_eq!(reply["content"][0]["text"], restore["expected_reply"], "{name}");
    assert_eq!(reply["content"][1]["input"], restore["expected_tool_call"], "{name}");
}

/// `pages.json`: the real engine's judgment of a page and of the same text as a document, then both
/// through one session, where neither ever gets the other's cached judgment.
#[test]
fn pages_vectors_with_the_real_engine() {
    pages_vectors(false);
}

#[cfg(feature = "circuit")]
#[test]
fn pages_vectors_with_the_real_engine_and_the_circuit_on() {
    pages_vectors(Local::V1);
}

#[cfg(feature = "circuit")]
#[test]
fn pages_vectors_with_the_real_engine_and_segment_v2() {
    pages_vectors(Local::V2);
}

fn pages_vectors(circuit: impl Into<Local>) {
    let circuit = circuit.into();
    let cases = vectors("pages.json");
    assert!(cases.len() >= 14);
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let raw = case["raw"].as_str().unwrap();
        let engine = || Engine::with_stages(&EngineConfig::default(), local(aam_core::engine::GateCore, circuit)).unwrap();
        let pipeline = || Pipeline::new(engine(), PipelineConfig::default());
        for (role, expected) in [(Role::Document, &case["document"]), (Role::Page, &case["page"])] {
            let j = engine().judge(raw, role).unwrap();
            assert_eq!(serde_json::to_value(j.action).unwrap(), expected["action"], "{name} {role:?}");
            assert_eq!(j.output, expected["output_prompt"].as_str().unwrap(), "{name} {role:?}");
            assert_eq!(j.map, string_map(&case["map"]), "{name} {role:?}");
            let mut signals = j.signals.clone();
            signals.sort();
            assert_eq!(json!(signals), expected["signals"], "{name} {role:?}");
            // Alone in a session, each taints it or doesn't.
            let p = pipeline();
            let mut ctx = p.request(aam_core::pipeline::RequestMode::Normal);
            while ctx.next_pass() {
                let _ = if role == Role::Page { ctx.page(raw) } else { ctx.document(raw) };
            }
            drop(ctx.finish());
            assert_eq!(json!(p.tainted()), expected["tainted"], "{name} {role:?}");
        }
        let p = pipeline();
        let mut ctx = p.request(aam_core::pipeline::RequestMode::Normal);
        let mut sent = Vec::new();
        while ctx.next_pass() {
            sent = vec![ctx.document(raw), ctx.page(raw), ctx.document(raw)];
        }
        let outputs = ["document", "page", "document"].map(|k| case[k]["output_prompt"].as_str().unwrap().to_string());
        assert_eq!(sent, outputs, "{name}");
        drop(ctx.finish());
    }
}

/// `attack_sentences.json`: the real engine's judgment of each text as a document and as a user turn, and what a session
/// sends of it: a found attack takes its sentence with it, and what a person types stays as it was.
#[test]
fn attack_sentences_vectors_with_the_real_engine() {
    attack_sentences_vectors(false);
}

#[cfg(feature = "circuit")]
#[test]
fn attack_sentences_vectors_with_the_real_engine_and_segment_v2() {
    attack_sentences_vectors(Local::V2);
}

fn attack_sentences_vectors(circuit: impl Into<Local>) {
    let circuit = circuit.into();
    let cases = vectors("attack_sentences.json");
    assert!(cases.len() >= 18);
    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let raw = case["raw"].as_str().unwrap();
        let engine = || Engine::with_stages(&EngineConfig::default(), local(aam_core::engine::GateCore, circuit)).unwrap();
        for (role, expected) in [(Role::Document, &case["document"]), (Role::User, &case["user"])] {
            let j = engine().judge(raw, role).unwrap();
            assert_eq!(serde_json::to_value(j.action).unwrap(), expected["action"], "{name} {role:?}");
            assert_eq!(j.map, string_map(&expected["map"]), "{name} {role:?}");
            let mut signals = j.signals.clone();
            signals.sort();
            assert_eq!(json!(signals), case["signals"], "{name} {role:?}");
            assert_eq!(j.output, expected["output_prompt"].as_str().unwrap_or_default(), "{name} {role:?}");
        }
        let p = Pipeline::new(engine(), PipelineConfig::default());
        let mut ctx = p.request(aam_core::pipeline::RequestMode::Normal);
        let mut sent = String::new();
        while ctx.next_pass() {
            sent = ctx.document(raw);
        }
        assert_eq!(sent, case["document"]["output_prompt"].as_str().unwrap(), "{name}");
        drop(ctx.finish());
    }
}

/// `escapes.json`: where a word begins and ends, in the engine's own functions, which the scan and all else use here.
#[test]
fn escapes_vectors_edges() {
    let body = vector_file("escapes.json");
    let cases = body["edge_cases"].as_array().unwrap();
    assert!(cases.len() >= 20);
    for case in cases {
        let text = case["text"].as_str().unwrap();
        let places: Vec<usize> = text.char_indices().map(|(at, _)| at).chain([text.len()]).collect();
        let hold = |edge: &dyn Fn(usize) -> bool| -> Vec<usize> { (0..places.len()).filter(|&i| edge(places[i])).collect() };
        assert_eq!(json!(hold(&|at| gate_core::begins_word(text, at))), case["begins"], "{text:?}");
        assert_eq!(json!(hold(&|at| gate_core::ends_word(text, at))), case["ends"], "{text:?}");
    }
}

#[test]
fn escapes_vectors_with_the_real_engine() {
    escapes_vectors(false);
}

#[cfg(feature = "circuit")]
#[test]
fn escapes_vectors_with_the_real_engine_and_segment_v2() {
    escapes_vectors(Local::V2);
}

fn escapes_vectors(circuit: impl Into<Local>) {
    let circuit = circuit.into();
    let body = vector_file("escapes.json");
    let cases = body["engine_cases"].as_array().unwrap();
    assert!(cases.len() >= 12);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let term = |t: &Value| aam_core::engine::CustomTerm { value: t["value"].as_str().unwrap().into(), category: t["category"].as_str().unwrap().into() };
        let config = EngineConfig { custom_terms: case["terms"].as_array().unwrap().iter().map(term).collect(), ..EngineConfig::default() };
        let engine = Engine::with_stages(&config, local(aam_core::engine::GateCore, circuit)).unwrap();
        let raw = case["raw"].as_str().unwrap();
        let j = engine.judge(raw, Role::Document).unwrap();
        assert_eq!(serde_json::to_value(j.action).unwrap(), case["action"], "{name}");
        assert_eq!(json!(j.output), case["output_prompt"], "{name}");
        assert_eq!(j.map, string_map(&case["map"]), "{name}");
        if !j.output.contains("[REDACTED]") {
            assert_eq!(Dict::new(j.map).scan_replace(&j.output), raw, "{name}");
        }
    }
}

/// `pages.json`'s `tools`, which `aam_core::pages` copies, and every name in `tool_cases` of the hosts
/// Rust serves.
#[test]
fn pages_vectors_page_tools() {
    use aam_core::pages;
    let body = vector_file("pages.json");
    assert_eq!(json!(pages::CLAUDE_CODE_TOOLS), body["tools"]["hosts"]["claude_code"]);
    let mcp: BTreeMap<&str, &[&str]> = pages::MCP_TOOLS.iter().copied().collect();
    assert_eq!(mcp.len(), pages::MCP_TOOLS.len(), "a server twice");
    assert_eq!(json!(mcp), body["tools"]["mcp"]);
    let mut seen = [0; 2];
    for case in body["tool_cases"].as_array().unwrap() {
        let name = case["name"].as_str().unwrap();
        let page = match case["host"].as_str().unwrap() {
            "claude_code" => pages::is_claude_code_page_tool(name),
            "codex" => pages::is_codex_page_tool(case["namespace"].as_str(), name),
            _ => continue,
        };
        assert_eq!(json!(page), case["page"], "{case}");
        seen[usize::from(page)] += 1;
    }
    assert!(seen[0] >= 20 && seen[1] >= 50, "{seen:?}");
}

// --- hybrid.json (docs/aam-plugin.md §1): every implementation runs every
// section.

fn hybrid_vectors() -> Value {
    vector_file("hybrid.json")
}

fn vector_file(name: &str) -> Value {
    let path = PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/aam").join(name);
    serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap()
}

fn action_of(v: &Value) -> Action {
    serde_json::from_value(v.clone()).unwrap()
}

fn hosted_verdict(v: &Value) -> aam_core::hosted::HostedVerdict {
    aam_core::hosted::HostedVerdict {
        action: action_of(&v["action"]),
        signals: v["signals"]
            .as_array()
            .unwrap()
            .iter()
            .map(|s| aam_core::hosted::HostedSignal {
                name: s["name"].as_str().unwrap().into(),
                span: s["span"].as_array().map(|span| (span[0].as_u64().unwrap() as usize, span[1].as_u64().unwrap() as usize)),
            })
            .collect(),
        output_prompt: v["output_prompt"].as_str().map(str::to_string),
        map: string_map(&v["map"]),
        policy_id: "vectors".into(),
        policy_version: "1".into(),
        terms_version: 0,
        rule_pack: None,
        // As the result parser reads it from the wire.
        judging_version: aam_core::hosted::judging_version_of(v.get("judging_version")),
    }
}

/// A vector string, or a `{"repeat": s, "times": n}` generator for `s` repeated `n` times.
fn generated(v: &Value) -> String {
    match v.as_str() {
        Some(s) => s.to_string(),
        None => v["repeat"].as_str().unwrap().repeat(v["times"].as_u64().unwrap() as usize),
    }
}

/// A vector value with each [`generated`] generator in it replaced by its string, and each `{"concat": […]}` by its strings
/// joined.
fn expanded(v: &Value) -> Value {
    match v {
        Value::Object(m) if m.len() == 2 && m.contains_key("repeat") && m.contains_key("times") => generated(v).into(),
        Value::Object(m) if m.len() == 1 && m.contains_key("concat") => {
            m["concat"].as_array().unwrap().iter().map(|part| expanded(part).as_str().unwrap().to_string()).collect::<String>().into()
        }
        Value::Object(m) => m.iter().map(|(k, v)| (k.clone(), expanded(v))).collect::<serde_json::Map<_, _>>().into(),
        Value::Array(a) => a.iter().map(expanded).collect(),
        other => other.clone(),
    }
}

fn hosted_error(signal: &str) -> aam_core::hosted::HostedError {
    *aam_core::hosted::HostedError::ALL.iter().find(|e| e.signal() == signal).unwrap_or_else(|| panic!("{signal}"))
}

/// A virtual clock for `retry_cases`: time passes only by the attempts' `took_ms` and the waits,
/// and the jitter is the case's.
struct VectorClock {
    now: u64,
    jitter: Vec<u32>,
    waits: Vec<u64>,
}

impl aam_core::hosted::RetryClock for VectorClock {
    fn elapsed_ms(&self) -> u64 {
        self.now
    }
    fn sleep_ms(&mut self, ms: u64) {
        self.waits.push(ms);
        self.now += ms;
    }
    fn jitter(&mut self, retry: u32) -> u32 {
        self.jitter.get(retry as usize).copied().unwrap_or(0)
    }
}

/// One attempt's answer from a vector, classified as the transport classifies it; one that
/// would come after `deadline` is cut there, a timeout, as the transports cut it.
fn vector_attempt(a: &Value, pending: usize, sync: bool, deadline: u64, clock: &mut VectorClock) -> aam_core::hosted::Attempt<()> {
    use aam_core::hosted::{self as h, Attempt, Failed};
    let all = |f: Failed| Attempt { answers: vec![Err(f); pending], retry_after: None };
    let took = a["took_ms"].as_u64().unwrap_or(0);
    if took > deadline.saturating_sub(clock.now) {
        clock.now = deadline;
        return all(Failed { error: h::HostedError::Timeout, transient: false });
    }
    clock.now += took;
    if let Some(kind) = a["transport"].as_str() {
        return all(match kind {
            "reset" => Failed { error: h::HostedError::Unreachable, transient: true },
            "unreachable" => Failed { error: h::HostedError::Unreachable, transient: false },
            "timeout" => Failed { error: h::HostedError::Timeout, transient: false },
            other => panic!("{other}"),
        });
    }
    let status = a["status"].as_u64().unwrap() as u16;
    if status != 200 {
        let error = h::classify_response(status, sync, a["body"].as_str());
        let mut refused = all(Failed { error, transient: h::transient_status(status) });
        refused.retry_after = h::retry_after_ms(a["retry_after"].as_str());
        return refused;
    }
    let answers = match a["items"].as_array() {
        None => vec![Ok(()); pending],
        Some(items) => items
            .iter()
            .map(|i| match i["code"].as_str() {
                None => Ok(()),
                Some(code) => Err(Failed { error: h::error_for_code(code), transient: h::transient_code(code) }),
            })
            .collect(),
    };
    Attempt { answers, retry_after: None }
}

fn vector_clock(c: &Value) -> VectorClock {
    VectorClock {
        now: 0,
        jitter: c["jitter"].as_array().unwrap().iter().map(|j| j.as_u64().unwrap() as u32).collect(),
        waits: Vec::new(),
    }
}

fn verdict_or_signal(r: &Result<(), aam_core::hosted::HostedError>) -> &'static str {
    r.as_ref().map_or_else(|e| e.signal(), |()| "verdict")
}

/// hybrid.json's retries (decided 2026-11-14; one budget per request, fixed the same day): the
/// constants, Retry-After, one call's retry loop and a request's over a virtual clock, each
/// attempt's answer classified as the transport classifies it.
#[test]
fn hybrid_retry_vectors() {
    use aam_core::hosted as h;
    let body = hybrid_vectors();
    let k = &body["hosted_retry"];
    assert_eq!(k["retry_after_cap_ms"], h::RETRY_AFTER_CAP_MS);
    assert_eq!(k["retry_after_floor_ms"], h::RETRY_AFTER_FLOOR_MS);
    assert_eq!(k["backoff_ms"], h::RETRY_BACKOFF_MS);
    assert_eq!(k["total_ms"], h::RETRY_TOTAL_MS);
    assert_eq!(k["room_ms"], h::RETRY_ROOM_MS);
    assert_eq!(k["max_retries"], h::MAX_RETRIES);
    assert_eq!(k["max_streams"], h::MAX_CONCURRENT_STREAMS);
    assert_eq!(k["batch_items"], h::BATCH_ITEMS);
    assert_eq!(k["batch_bytes"], h::BATCH_BYTES);
    assert_eq!(k["allowance_bytes_per_s"], h::ALLOWANCE_BYTES_PER_S);
    for c in body["retry_after_cases"].as_array().unwrap() {
        assert_eq!(h::retry_after_ms(c["value"].as_str()), c["expected"].as_u64(), "{c}");
    }
    let cases = body["retry_cases"].as_array().unwrap();
    assert!(cases.len() >= 20);
    for c in cases {
        let name = c["name"].as_str().unwrap();
        let sync = c["sync"].as_bool().unwrap();
        let answers = c["answers"].as_array().unwrap();
        let mut clock = vector_clock(c);
        let deadline = c["deadline_ms"].as_u64().unwrap();
        let mut sent: Vec<Vec<usize>> = Vec::new();
        let (results, retries) = {
            let mut next = answers.iter();
            let mut attempt = |pending: &[usize], clock: &mut VectorClock| {
                sent.push(pending.to_vec());
                let a = next.next().unwrap_or_else(|| panic!("{name}: more attempts than answers"));
                vector_attempt(a, pending.len(), sync, deadline, clock)
            };
            h::with_retries(c["items"].as_u64().unwrap() as usize, c["deadline_ms"].as_u64().unwrap(), &mut clock, &mut attempt)
        };
        let e = &c["expected"];
        let got_results: Vec<&str> = results.iter().map(verdict_or_signal).collect();
        let want_results: Vec<&str> = e["results"].as_array().unwrap().iter().map(|s| s.as_str().unwrap()).collect();
        assert_eq!(got_results, want_results, "{name}");
        let want_sent: Vec<Vec<usize>> = serde_json::from_value(e["sent"].clone()).unwrap();
        assert_eq!(sent, want_sent, "{name}");
        let want_waits: Vec<u64> = serde_json::from_value(e["waits"].clone()).unwrap();
        assert_eq!(clock.waits, want_waits, "{name}");
        assert_eq!(retries, e["retries"].as_u64().unwrap() as u32, "{name}");
        assert_eq!(sent.len(), answers.len(), "{name}: every answer is an attempt");
    }
    let requests = body["request_retry_cases"].as_array().unwrap();
    assert!(requests.len() >= 6);
    for c in requests {
        let name = c["name"].as_str().unwrap();
        let answers = c["answers"].as_array().unwrap();
        let items: Vec<usize> = serde_json::from_value(c["batches"].clone()).unwrap();
        let bytes: Vec<u64> = serde_json::from_value(c["batch_bytes"].clone()).unwrap();
        let batches: Vec<h::BatchSpec> = items.iter().zip(&bytes).map(|(&items, &bytes)| h::BatchSpec { items, bytes }).collect();
        let mut clock = vector_clock(c);
        let mut sent: Vec<(usize, Vec<usize>)> = Vec::new();
        let (results, retries) = {
            let mut next = answers.iter();
            let mut attempt = |batch: usize, pending: &[usize], deadline: u64, clock: &mut VectorClock| {
                sent.push((batch, pending.to_vec()));
                let a = next.next().unwrap_or_else(|| panic!("{name}: more attempts than answers"));
                vector_attempt(a, pending.len(), false, deadline, clock)
            };
            h::retry_request(&batches, c["timeout_ms"].as_u64().unwrap(), c["outer_deadline_ms"].as_u64(), &mut clock, &mut attempt)
        };
        let e = &c["expected"];
        let got: Vec<Vec<&str>> = results.iter().map(|b| b.iter().map(verdict_or_signal).collect()).collect();
        let want: Vec<Vec<String>> = serde_json::from_value(e["results"].clone()).unwrap();
        assert_eq!(got, want, "{name}");
        let want_sent: Vec<(usize, Vec<usize>)> = serde_json::from_value(e["sent"].clone()).unwrap();
        assert_eq!(sent, want_sent, "{name}");
        let want_waits: Vec<u64> = serde_json::from_value(e["waits"].clone()).unwrap();
        assert_eq!(clock.waits, want_waits, "{name}");
        assert_eq!(retries, e["retries"].as_u64().unwrap() as u32, "{name}");
        assert_eq!(sent.len(), answers.len(), "{name}: every answer is an attempt");
    }
}

#[test]
fn hybrid_pure_vectors() {
    let body = hybrid_vectors();
    assert_eq!(body["hosted_chunk_chars"], aam_core::hosted::HOSTED_CHUNK_CHARS);
    for c in body["target_model_cases"].as_array().unwrap() {
        let got = aam_core::hosted::target_model(c["provider"].as_str().unwrap(), c["model"].as_str().unwrap());
        assert_eq!(got.as_deref(), c["expected"].as_str(), "{c}");
    }
    for c in body["chunk_cases"].as_array().unwrap() {
        let got = aam_core::hosted::chunks(c["text"].as_str().unwrap(), c["max"].as_u64().unwrap() as usize);
        let want: Vec<&str> = c["expected"].as_array().unwrap().iter().map(|s| s.as_str().unwrap()).collect();
        assert_eq!(got, want, "{c}");
    }
    assert_eq!(body["hosted_probe_chars"], aam_core::hosted::HOSTED_PROBE_CHARS);
    for c in body["probe_cases"].as_array().unwrap() {
        let got = aam_core::hosted::boundary_probes(
            c["text"].as_str().unwrap(),
            c["max"].as_u64().unwrap() as usize,
            c["overlap"].as_u64().unwrap() as usize,
        );
        let want: Vec<&str> = c["expected"].as_array().unwrap().iter().map(|s| s.as_str().unwrap()).collect();
        let cuts: Vec<usize> = c["cuts"].as_array().unwrap().iter().map(|n| n.as_u64().unwrap() as usize).collect();
        assert_eq!(got.iter().map(|p| p.text).collect::<Vec<_>>(), want, "{c}");
        assert_eq!(got.iter().map(|p| p.cut).collect::<Vec<_>>(), cuts, "{c}");
    }
    let mut failed = Vec::new();
    // hybrid.json's merge cases, then the ones reference.py makes, in a file of their own.
    let made_by_the_reference = vector_file("hybrid_generated.json");
    for c in body["merge_cases"].as_array().unwrap().iter().chain(made_by_the_reference["merge_cases"].as_array().unwrap()) {
        let name = c["name"].as_str().unwrap();
        let l = &c["local"];
        let local = Judgment {
            action: action_of(&l["action"]),
            signals: l["signals"].as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect(),
            output: l["output"].as_str().unwrap().into(),
            map: string_map(&l["map"]),
            policy_id: "aam.user".into(),
            members: Default::default(),
            own_words: Default::default(),
            policy_version: "1".into(),
        };
        let verdicts: Vec<(String, aam_core::hosted::HostedVerdict)> = c["pieces"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (p["text"].as_str().unwrap().to_string(), hosted_verdict(&p["hosted"])))
            .collect();
        let pieces: Vec<(&str, &aam_core::hosted::HostedVerdict)> = verdicts.iter().map(|(t, v)| (t.as_str(), v)).collect();
        let probed: Vec<(String, usize, aam_core::hosted::HostedVerdict)> = c["probes"]
            .as_array()
            .unwrap()
            .iter()
            .map(|p| (p["text"].as_str().unwrap().to_string(), p["cut"].as_u64().unwrap() as usize, hosted_verdict(&p["hosted"])))
            .collect();
        let probes: Vec<(aam_core::hosted::Probe<'_>, &aam_core::hosted::HostedVerdict)> =
            probed.iter().map(|(t, cut, v)| (aam_core::hosted::Probe { text: t.as_str(), cut: *cut }, v)).collect();
        let ok = match (aam_core::hosted::merge(&local, &pieces, &probes), &c["expected"]) {
            (Err(aam_core::hosted::HostedError::Invalid), Value::String(s)) => s == "invalid",
            (Ok(m), Value::Object(want)) => {
                let signals: Vec<&str> = want["signals"].as_array().unwrap().iter().map(|s| s.as_str().unwrap()).collect();
                m.action == action_of(&want["action"])
                    && m.output == want["output"].as_str().unwrap()
                    && m.map == string_map(&want["map"])
                    && m.signals == signals
            }
            _ => false,
        };
        if !ok {
            failed.push(name);
        }
    }
    assert!(failed.is_empty(), "merge cases failed: {failed:?}");
    for c in body["rejection_cases"].as_array().unwrap() {
        let signals: Vec<String> = c["signals"].as_array().unwrap().iter().map(|s| s.as_str().unwrap().to_string()).collect();
        assert_eq!(aam_core::pipeline::rejection_text(&signals), c["expected"].as_str().unwrap());
    }
    // A refused call's signal by its status and its body (402 plan_required, an edge's 403).
    for c in body["classify_cases"].as_array().unwrap() {
        let (status, sync) = (c["status"].as_u64().unwrap() as u16, c["sync"].as_bool().unwrap());
        let got = aam_core::hosted::classify_response(status, sync, c["body"].as_str());
        assert_eq!(got.signal(), c["expected"].as_str().unwrap(), "{}", c["name"]);
    }
    // What `fail_mode: open` sends the local verdict through: every signal is there, each once.
    let open: BTreeMap<&str, bool> =
        body["open_cases"].as_array().unwrap().iter().map(|c| (c["signal"].as_str().unwrap(), c["passes"].as_bool().unwrap())).collect();
    let ours: BTreeMap<&str, bool> = aam_core::hosted::HostedError::ALL.into_iter().map(|e| (e.signal(), e.open_passes())).collect();
    assert_eq!(ours, open);
    for c in body["terms_cases"].as_array().unwrap() {
        let terms = |v: &Value| -> Vec<aam_core::engine::CustomTerm> {
            v.as_array()
                .unwrap()
                .iter()
                .map(|t| aam_core::engine::CustomTerm { value: generated(&t["value"]), category: generated(&t["category"]) })
                .collect()
        };
        let config = EngineConfig { custom_terms: terms(&c["file"]), ..EngineConfig::default() };
        let engine = Engine::new(&config).unwrap().with_hosted(Arc::new(VectorGate::default()), true);
        let applied = engine.apply_synced_terms(1, terms(&c["synced"]));
        let got: Vec<(String, String)> =
            engine.policies().user.custom_terms.iter().map(|t| (t.value.clone(), t.category.clone())).collect();
        if c["expected"] == "invalid" {
            // Nothing of it applies: the file's terms alone, and still no copy.
            assert_eq!(applied, Err(aam_core::hosted::HostedError::Invalid), "{}", c["name"]);
            let file: Vec<(String, String)> = terms(&c["file"]).into_iter().map(|t| (t.value, t.category)).collect();
            assert_eq!(got, file, "{}", c["name"]);
            assert_eq!(engine.policies().terms_version, None, "{}", c["name"]);
            continue;
        }
        assert!(applied.is_ok(), "{}", c["name"]);
        let want: Vec<(String, String)> = terms(&c["expected"]).into_iter().map(|t| (t.value, t.category)).collect();
        assert_eq!(got, want, "{}", c["name"]);
    }
    // The problem a failed policy-sync read leaves (a first sync lost to a 429 names it).
    let mut failed = Vec::new();
    for c in body["sync_cases"].as_array().unwrap() {
        let engine = Engine::new(&EngineConfig::default()).unwrap().with_hosted(Arc::new(VectorGate::default()), true);
        if c["state"] == "synced" {
            engine.apply_synced_terms(1, Vec::new()).unwrap();
        }
        let answer = aam_core::hosted::HostedError::ALL.into_iter().find(|e| e.signal() == c["answer"].as_str().unwrap()).unwrap();
        engine.sync_read_failed(answer);
        if engine.policies().sync_problem().map(|e| e.signal()) != c["expected"].as_str() {
            failed.push(c["name"].as_str().unwrap());
        }
    }
    assert!(failed.is_empty(), "sync cases failed: {failed:?}");
}

/// The hosted gate's answers from the vectors, by (policy, prompt); records
/// every call's items.
#[derive(Default)]
struct VectorGate {
    answers: std::sync::Mutex<HashMap<(String, String), Value>>,
    calls: std::sync::Mutex<Vec<Vec<aam_core::hosted::HostedItem>>>,
}

impl aam_core::hosted::HostedGate for VectorGate {
    fn judge(
        &self,
        items: &[aam_core::hosted::HostedItem],
    ) -> Vec<Result<aam_core::hosted::HostedVerdict, aam_core::hosted::HostedError>> {
        self.calls.lock().unwrap().push(items.to_vec());
        let answers = self.answers.lock().unwrap();
        items
            .iter()
            .map(|item| {
                let answer = answers
                    .get(&(item.policy_id.clone(), item.prompt.clone()))
                    .unwrap_or_else(|| panic!("no hosted answer for {item:?}"));
                match answer.get("verdict") {
                    Some(v) => Ok(hosted_verdict(v)),
                    None => Err(hosted_error(answer["error"].as_str().unwrap())),
                }
            })
            .collect()
    }
}

/// Each request through the real Anthropic walker and pipeline, the local
/// judgments and hosted answers from the vectors: what the hosted gate is
/// sent (all in one call), what goes upstream, and the restored reply.
#[test]
fn hybrid_request_vectors() {
    hybrid_requests(false);
}

/// `hybrid.json` with `circuit.mode: on`: the circuit judges each segment locally, and the hosted
/// step is still one request-level call merged by `aam_core::hosted::merge`, not a second
/// merge rule.
#[cfg(feature = "circuit")]
#[test]
fn hybrid_request_vectors_with_the_circuit_on() {
    hybrid_requests(true);
}

fn hybrid_requests(circuit: bool) {
    let cases = expanded(&hybrid_vectors()["request_cases"]);
    let cases = cases.as_array().unwrap();
    assert!(cases.len() >= 77);
    for case in cases {
        let name = case["name"].as_str().unwrap();
        let requests = case["requests"].as_array().unwrap();
        let mut judgments = HashMap::new();
        for segment in requests.iter().flat_map(|r| r["segments"].as_array().unwrap()) {
            for (role, raw, judgment) in judgments_of(segment) {
                judgments.insert((role, raw), judgment);
            }
        }
        let gate = Arc::new(VectorGate::default());
        let sync_problem = case["sync_problem"].as_str().map(hosted_error);
        let engine = Engine::with_stages(&EngineConfig::default(), local(VectorStage { judgments }, circuit))
            .unwrap()
            .with_hosted(gate.clone(), sync_problem.is_some());
        if let Some(problem) = sync_problem {
            engine.sync_failed(problem);
        }
        let config = PipelineConfig {
            fail_mode: match case["fail_mode"].as_str().unwrap() {
                "closed" => aam_core::pipeline::FailMode::Closed,
                _ => aam_core::pipeline::FailMode::Open,
            },
            ..PipelineConfig::default()
        };
        let p = Pipeline::new(engine, config);
        for (i, r) in requests.iter().enumerate() {
            {
                let mut answers = gate.answers.lock().unwrap();
                answers.clear();
                for h in r["hosted"].as_array().unwrap() {
                    answers.insert((h["policy"].as_str().unwrap().into(), h["prompt"].as_str().unwrap().into()), h.clone());
                }
            }
            gate.calls.lock().unwrap().clear();
            let segments = r["segments"].as_array().unwrap();
            let mut req = anthropic_body(segments);
            req["model"] = case["model"].clone();
            let (reverse, sent) = match transform_request(Endpoint::AnthropicMessages, &mut req, &p) {
                Outcome::Forward { reverse } => {
                    assert!(r["expected_rejection"].is_null(), "{name} #{i}: not rejected");
                    (reverse, sent_segments(&req, segments))
                }
                Outcome::Reject { signals } => {
                    let expected: Vec<&str> = r["expected_rejection"]
                        .as_array()
                        .unwrap_or_else(|| panic!("{name} #{i}: rejected with {signals:?}"))
                        .iter()
                        .map(|s| s.as_str().unwrap())
                        .collect();
                    assert_eq!(signals, expected, "{name} #{i}: rejection signals");
                    (Arc::new(Dict::default()), Vec::new())
                }
            };
            let calls = gate.calls.lock().unwrap().clone();
            let expected_hosted = r["expected_hosted"].as_array().unwrap();
            assert_eq!(calls.len(), usize::from(!expected_hosted.is_empty()), "{name} #{i}: one call per request");
            let items: Vec<&aam_core::hosted::HostedItem> = calls.iter().flatten().collect();
            assert_eq!(items.len(), expected_hosted.len(), "{name} #{i}: {items:?}");
            for (item, want) in items.iter().zip(expected_hosted) {
                assert_eq!(item.prompt, want["prompt"].as_str().unwrap(), "{name} #{i}");
                assert_eq!(item.policy_id, want["policy"].as_str().unwrap(), "{name} #{i}");
                assert_eq!(item.target_model.as_deref(), case["target_model"].as_str(), "{name} #{i}");
            }
            let expected_sent: Vec<&str> = r["expected_sent"].as_array().unwrap().iter().map(|v| v.as_str().unwrap()).collect();
            assert_eq!(sent, expected_sent, "{name} #{i}: sent");
            let emitted: BTreeSet<String> = reverse.keys().map(String::from).collect();
            assert_eq!(emitted, string_set(&r["expected_emitted"]), "{name} #{i}: emitted");
            assert_eq!(p.tainted(), r["expected_tainted"].as_bool().unwrap(), "{name} #{i}: tainted");
            let restore = p.reply_restore(reverse);
            assert_eq!(
                restore.text.scan_replace(r["reply"]["text"].as_str().unwrap()),
                r["expected_reply"]["text"].as_str().unwrap(),
                "{name} #{i}: reply"
            );
            for (call, want) in r["reply"]["tool_calls"].as_array().unwrap().iter().zip(r["expected_reply"]["tool_calls"].as_array().unwrap()) {
                let mut value = call.clone();
                restore_json(&mut value, &restore.tools);
                assert_eq!(&value, want, "{name} #{i}: tool call");
            }
        }
    }
}
