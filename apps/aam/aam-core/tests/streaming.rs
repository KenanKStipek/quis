//! Streaming restore per provider (docs/aam-plugin.md §4.5, §9): SSE frames
//! split at arbitrary byte boundaries, placeholders split across deltas,
//! tool-call JSON buffered and restored once per call, thinking untouched.

mod common;

use std::collections::BTreeMap;
use std::sync::Arc;

use aam_core::sse::{SseEvent, SseParser};
use aam_core::{Dict, Endpoint, StreamRewriter};
use common::{CANARY, EMAIL};
use serde_json::{json, Value};

fn dict() -> Arc<Dict> {
    Arc::new(Dict::new([("SECRET_1", CANARY), ("EMAIL_1", EMAIL), ("SECRET_10", "ten")]))
}

fn sse(events: &[(Option<&str>, Value)]) -> Vec<u8> {
    events
        .iter()
        .flat_map(|(name, data)| SseEvent::new(*name, &data.to_string()).raw)
        .collect()
}

fn rewrite(endpoint: Endpoint, bytes: &[u8], cuts: &[usize]) -> Vec<u8> {
    let mut r = StreamRewriter::new(endpoint, dict());
    let mut out = Vec::new();
    let mut last = 0;
    for &c in cuts {
        out.extend(r.push(&bytes[last..c]));
        last = c;
    }
    out.extend(r.push(&bytes[last..]));
    out.extend(r.finish());
    out
}

/// Whole-stream output must not depend on where the network split the bytes.
fn assert_split_invariant(endpoint: Endpoint, bytes: &[u8]) -> Vec<u8> {
    let whole = rewrite(endpoint, bytes, &[]);
    for i in 1..bytes.len() {
        assert_eq!(rewrite(endpoint, bytes, &[i]), whole, "2-way split at {i}");
    }
    let stride = (bytes.len() / 60).max(1);
    for i in (1..bytes.len()).step_by(stride) {
        for j in (i + 1..bytes.len()).step_by(stride) {
            assert_eq!(rewrite(endpoint, bytes, &[i, j]), whole, "3-way split at {i},{j}");
        }
    }
    whole
}

fn events(bytes: &[u8]) -> Vec<(Option<String>, Value)> {
    let mut p = SseParser::new();
    let mut evs = p.push(bytes);
    evs.extend(p.finish());
    evs.into_iter()
        .filter_map(|e| {
            let d = e.data?;
            Some((e.event, serde_json::from_str(&d).unwrap_or(Value::String(d))))
        })
        .collect()
}

// ---------------------------------------------------------------- Anthropic

fn anthropic_stream(text_deltas: &[&str]) -> Vec<u8> {
    let mut evs: Vec<(Option<&str>, Value)> = vec![
        (Some("message_start"), json!({"type": "message_start", "message": {"id": "msg_1", "type": "message",
            "role": "assistant", "content": [], "model": "claude-test", "usage": {"input_tokens": 3, "output_tokens": 1}}})),
        (Some("ping"), json!({"type": "ping"})),
        (Some("content_block_start"), json!({"type": "content_block_start", "index": 0,
            "content_block": {"type": "thinking", "thinking": "", "signature": ""}})),
        (Some("content_block_delta"), json!({"type": "content_block_delta", "index": 0,
            "delta": {"type": "thinking_delta", "thinking": "the user means SECRET_1"}})),
        (Some("content_block_delta"), json!({"type": "content_block_delta", "index": 0,
            "delta": {"type": "signature_delta", "signature": "EqQBCgIYAhIM-sig"}})),
        (Some("content_block_stop"), json!({"type": "content_block_stop", "index": 0})),
        (Some("content_block_start"), json!({"type": "content_block_start", "index": 1,
            "content_block": {"type": "text", "text": ""}})),
    ];
    for d in text_deltas {
        evs.push((Some("content_block_delta"), json!({"type": "content_block_delta", "index": 1,
            "delta": {"type": "text_delta", "text": d}})));
    }
    evs.push((Some("content_block_stop"), json!({"type": "content_block_stop", "index": 1})));
    evs.push((Some("content_block_start"), json!({"type": "content_block_start", "index": 2,
        "content_block": {"type": "tool_use", "id": "toolu_1", "name": "bash", "input": {}}})));
    // {"command":"printf 'x\nSECRET_1'","to":"EMAIL_1"} split mid-escape and mid-placeholder.
    for frag in ["", "{\"command\":\"printf 'x\\", "nSEC", "RET_1'\",\"to\":\"EMA", "IL_1\"}"] {
        evs.push((Some("content_block_delta"), json!({"type": "content_block_delta", "index": 2,
            "delta": {"type": "input_json_delta", "partial_json": frag}})));
    }
    evs.push((Some("content_block_stop"), json!({"type": "content_block_stop", "index": 2})));
    evs.push((Some("message_delta"), json!({"type": "message_delta",
        "delta": {"stop_reason": "tool_use", "stop_sequence": null}, "usage": {"output_tokens": 40}})));
    evs.push((Some("message_stop"), json!({"type": "message_stop"})));
    sse(&evs)
}

struct AnthropicView {
    text: BTreeMap<u64, String>,
    thinking: String,
    signature: String,
    json: BTreeMap<u64, String>,
    json_deltas: usize,
}

fn anthropic_view(bytes: &[u8]) -> AnthropicView {
    let mut v = AnthropicView {
        text: BTreeMap::new(),
        thinking: String::new(),
        signature: String::new(),
        json: BTreeMap::new(),
        json_deltas: 0,
    };
    for (_, e) in events(bytes) {
        if e["type"] != "content_block_delta" {
            continue;
        }
        let i = e["index"].as_u64().unwrap();
        let d = &e["delta"];
        match d["type"].as_str().unwrap() {
            "text_delta" => v.text.entry(i).or_default().push_str(d["text"].as_str().unwrap()),
            "thinking_delta" => v.thinking.push_str(d["thinking"].as_str().unwrap()),
            "signature_delta" => v.signature.push_str(d["signature"].as_str().unwrap()),
            "input_json_delta" => {
                v.json_deltas += 1;
                v.json.entry(i).or_default().push_str(d["partial_json"].as_str().unwrap())
            }
            _ => {}
        }
    }
    v
}

#[test]
fn anthropic_stream_restores_text_and_tool_input_across_any_byte_split() {
    let upstream = anthropic_stream(&["Use SEC", "RET_1 and EM", "AIL_1", ", not SECRET_10 or SECRET_1", "0."]);
    let out = assert_split_invariant(Endpoint::AnthropicMessages, &upstream);
    let v = anthropic_view(&out);
    assert_eq!(v.text[&1], format!("Use {CANARY} and {EMAIL}, not ten or ten."));
    // Thinking and its signature: untouched.
    assert_eq!(v.thinking, "the user means SECRET_1");
    assert_eq!(v.signature, "EqQBCgIYAhIM-sig");
    // Tool input: one delta for the whole call, restored inside the JSON.
    assert_eq!(v.json_deltas, 1);
    let input: Value = serde_json::from_str(&v.json[&2]).unwrap();
    assert_eq!(input, json!({"command": format!("printf 'x\n{CANARY}'"), "to": EMAIL}));
    // Untouched events stay byte-identical.
    let ping = SseEvent::new(Some("ping"), &json!({"type": "ping"}).to_string()).raw;
    assert!(out.windows(ping.len()).any(|w| w == ping.as_slice()));
}

#[test]
fn anthropic_stream_text_matches_non_streaming_restore_for_every_delta_chunking() {
    let text = "SECRET_1: mail EMAIL_1 (XSECRET_1, SECRET_1A) SECRET_10.";
    let expected = dict().scan_replace(text);
    let cuts: Vec<usize> = text.char_indices().map(|(i, _)| i).skip(1).collect();
    for (a, &i) in cuts.iter().enumerate() {
        let out = rewrite(Endpoint::AnthropicMessages, &anthropic_stream(&[&text[..i], &text[i..]]), &[]);
        assert_eq!(anthropic_view(&out).text[&1], expected, "split at {i}");
        for &j in cuts[a + 1..].iter().step_by(3) {
            let s = anthropic_stream(&[&text[..i], &text[i..j], &text[j..]]);
            let out = rewrite(Endpoint::AnthropicMessages, &s, &[]);
            assert_eq!(anthropic_view(&out).text[&1], expected, "split at {i},{j}");
        }
    }
}

#[test]
fn anthropic_truncated_stream_flushes_held_back_text() {
    let mut r = StreamRewriter::new(Endpoint::AnthropicMessages, dict());
    let start = sse(&[(Some("content_block_start"), json!({"type": "content_block_start", "index": 0,
        "content_block": {"type": "text", "text": ""}})),
        (Some("content_block_delta"), json!({"type": "content_block_delta", "index": 0,
            "delta": {"type": "text_delta", "text": "ends with SECRET_1"}}))]);
    let mut out = r.push(&start);
    out.extend(r.finish());
    assert_eq!(anthropic_view(&out).text[&0], format!("ends with {CANARY}"));
}

// ---------------------------------------------------------------- OpenAI Chat

fn chat_chunk(delta: Value, finish: Value) -> (Option<&'static str>, Value) {
    (None, json!({"id": "chatcmpl-1", "object": "chat.completion.chunk", "created": 1, "model": "gpt-test",
        "choices": [{"index": 0, "delta": delta, "finish_reason": finish}]}))
}

#[test]
fn openai_chat_stream_restores_content_and_buffers_each_tool_call() {
    let mut evs = vec![chat_chunk(json!({"role": "assistant", "content": ""}), Value::Null)];
    for d in ["Key: SECR", "ET_1", " mail EMAIL", "_1"] {
        evs.push(chat_chunk(json!({"content": d}), Value::Null));
    }
    evs.push(chat_chunk(json!({"tool_calls": [{"index": 0, "id": "call_a", "type": "function",
        "function": {"name": "write", "arguments": ""}}]}), Value::Null));
    for frag in ["{\"content\":\"tok", "en=SECRET", "_1\\n\"}"] {
        evs.push(chat_chunk(json!({"tool_calls": [{"index": 0, "function": {"arguments": frag}}]}), Value::Null));
    }
    evs.push(chat_chunk(json!({"tool_calls": [{"index": 1, "id": "call_b", "type": "function",
        "function": {"name": "mail", "arguments": "{\"to\":\"EMA"}}]}), Value::Null));
    evs.push(chat_chunk(json!({"tool_calls": [{"index": 1, "function": {"arguments": "IL_1\"}"}}]}), Value::Null));
    evs.push(chat_chunk(json!({}), json!("tool_calls")));
    let mut upstream = sse(&evs);
    upstream.extend(SseEvent::new(None, "[DONE]").raw);

    let out = assert_split_invariant(Endpoint::OpenAiChat, &upstream);
    let mut content = String::new();
    let mut args: BTreeMap<u64, Vec<String>> = BTreeMap::new();
    let mut names = BTreeMap::new();
    let mut order = Vec::new();
    for (_, e) in events(&out) {
        if e == json!("[DONE]") {
            order.push("done".to_string());
            continue;
        }
        let c = &e["choices"][0];
        if let Some(t) = c["delta"]["content"].as_str() {
            content.push_str(t);
        }
        if let Some(calls) = c["delta"]["tool_calls"].as_array() {
            for call in calls {
                let i = call["index"].as_u64().unwrap();
                if let Some(n) = call["function"]["name"].as_str() {
                    names.insert(i, n.to_string());
                }
                let a = call["function"]["arguments"].as_str().unwrap_or_default();
                if !a.is_empty() {
                    args.entry(i).or_default().push(a.to_string());
                    order.push(format!("args{i}"));
                }
            }
        }
        if !c["finish_reason"].is_null() {
            order.push("finish".into());
        }
    }
    assert_eq!(content, format!("Key: {CANARY} mail {EMAIL}"));
    assert_eq!(names[&0], "write");
    // Each call's arguments arrive once, restored, before the finish chunk.
    assert_eq!(args[&0].len(), 1);
    assert_eq!(args[&1].len(), 1);
    let a0: Value = serde_json::from_str(&args[&0][0]).unwrap();
    assert_eq!(a0["content"], format!("token={CANARY}\n"));
    let a1: Value = serde_json::from_str(&args[&1][0]).unwrap();
    assert_eq!(a1["to"], EMAIL);
    assert_eq!(order, ["args0", "args1", "finish", "done"]);
}

/// A call whose first chunk (id and name) also carries `finish_reason` —
/// some servers send a whole call in one chunk. The restored arguments must
/// come after the chunk that introduces the call, and the finish after them.
#[test]
fn openai_chat_stream_call_opened_and_finished_in_one_chunk() {
    let mut evs = vec![chat_chunk(json!({"role": "assistant", "content": ""}), Value::Null)];
    evs.push(chat_chunk(json!({"tool_calls": [{"index": 0, "id": "call_a", "type": "function",
        "function": {"name": "bash", "arguments": "{\"cmd\":\"echo SECRET_1\"}"}}]}), json!("tool_calls")));
    let mut upstream = sse(&evs);
    upstream.extend(SseEvent::new(None, "[DONE]").raw);

    let out = assert_split_invariant(Endpoint::OpenAiChat, &upstream);
    let mut order = Vec::new();
    let mut args = String::new();
    for (_, e) in events(&out) {
        if e == json!("[DONE]") {
            order.push("done".to_string());
            continue;
        }
        let c = &e["choices"][0];
        if let Some(call) = c["delta"]["tool_calls"].get(0) {
            if call.get("id").is_some() {
                assert_eq!(call["function"]["name"], "bash");
                order.push("open".into());
            }
            let a = call["function"]["arguments"].as_str().unwrap_or_default();
            if !a.is_empty() {
                args.push_str(a);
                order.push("args".into());
            }
        }
        if !c["finish_reason"].is_null() {
            assert_eq!(c["finish_reason"], "tool_calls");
            order.push("finish".into());
        }
    }
    assert_eq!(order, ["open", "args", "finish", "done"]);
    let a: Value = serde_json::from_str(&args).unwrap();
    assert_eq!(a["cmd"], format!("echo {CANARY}"));
}

// ---------------------------------------------------------------- OpenAI Responses

#[test]
fn openai_responses_stream_restores_deltas_done_events_and_function_calls() {
    let msg_ids = json!({"item_id": "msg_1", "output_index": 0, "content_index": 0});
    let with = |mut v: Value| {
        for (k, x) in msg_ids.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    };
    let full_text = "Hi SECRET_1 and EMAIL_1";
    let mut evs: Vec<(Option<&str>, Value)> = vec![
        (Some("response.created"), json!({"type": "response.created", "sequence_number": 0,
            "response": {"id": "resp_1", "object": "response", "status": "in_progress", "output": []}})),
        (Some("response.output_item.added"), json!({"type": "response.output_item.added", "sequence_number": 1,
            "output_index": 0, "item": {"type": "message", "id": "msg_1", "role": "assistant", "content": []}})),
        (Some("response.content_part.added"), with(json!({"type": "response.content_part.added",
            "sequence_number": 2, "part": {"type": "output_text", "text": ""}}))),
    ];
    for d in ["Hi SE", "CRET_1 and E", "MAIL_1"] {
        evs.push((Some("response.output_text.delta"), with(json!({"type": "response.output_text.delta",
            "sequence_number": 3, "delta": d}))));
    }
    let done_part = json!({"type": "output_text", "text": full_text, "annotations": []});
    let message = json!({"type": "message", "id": "msg_1", "role": "assistant", "content": [done_part]});
    let call = json!({"type": "function_call", "id": "fc_1", "call_id": "call_1", "name": "shell",
        "arguments": "{\"cmd\":\"export K=SECRET_1\"}"});
    evs.extend([
        (Some("response.output_text.done"), with(json!({"type": "response.output_text.done",
            "sequence_number": 6, "text": full_text}))),
        (Some("response.content_part.done"), with(json!({"type": "response.content_part.done",
            "sequence_number": 7, "part": done_part}))),
        (Some("response.output_item.done"), json!({"type": "response.output_item.done",
            "sequence_number": 8, "output_index": 0, "item": message})),
        (Some("response.output_item.added"), json!({"type": "response.output_item.added",
            "sequence_number": 9, "output_index": 1, "item": {"type": "function_call", "id": "fc_1",
            "call_id": "call_1", "name": "shell", "arguments": ""}})),
        (Some("response.function_call_arguments.delta"), json!({"type": "response.function_call_arguments.delta",
            "sequence_number": 10, "item_id": "fc_1", "output_index": 1, "delta": "{\"cmd\":\"export K=SEC"})),
        (Some("response.function_call_arguments.delta"), json!({"type": "response.function_call_arguments.delta",
            "sequence_number": 11, "item_id": "fc_1", "output_index": 1, "delta": "RET_1\"}"})),
        (Some("response.function_call_arguments.done"), json!({"type": "response.function_call_arguments.done",
            "sequence_number": 12, "item_id": "fc_1", "output_index": 1, "arguments": call["arguments"]})),
        (Some("response.output_item.done"), json!({"type": "response.output_item.done",
            "sequence_number": 13, "output_index": 1, "item": call})),
        (Some("response.completed"), json!({"type": "response.completed", "sequence_number": 14,
            "response": {"id": "resp_1", "object": "response", "status": "completed", "output": [message, call]}})),
    ]);
    let upstream = sse(&evs);
    let out = assert_split_invariant(Endpoint::OpenAiResponses, &upstream);

    let restored_text = format!("Hi {CANARY} and {EMAIL}");
    let restored_args = json!({"cmd": format!("export K={CANARY}")});
    let mut deltas = String::new();
    let mut arg_deltas = Vec::new();
    for (n, (name, e)) in events(&out).into_iter().enumerate() {
        assert_eq!(e["sequence_number"], n, "renumbered");
        assert_eq!(name.as_deref(), e["type"].as_str());
        match e["type"].as_str().unwrap() {
            "response.output_text.delta" => deltas.push_str(e["delta"].as_str().unwrap()),
            "response.output_text.done" => assert_eq!(e["text"], restored_text.as_str()),
            "response.content_part.done" => assert_eq!(e["part"]["text"], restored_text.as_str()),
            "response.function_call_arguments.delta" => arg_deltas.push(e["delta"].as_str().unwrap().to_string()),
            "response.function_call_arguments.done" => {
                assert_eq!(serde_json::from_str::<Value>(e["arguments"].as_str().unwrap()).unwrap(), restored_args)
            }
            "response.completed" => {
                let o = &e["response"]["output"];
                assert_eq!(o[0]["content"][0]["text"], restored_text.as_str());
                assert_eq!(serde_json::from_str::<Value>(o[1]["arguments"].as_str().unwrap()).unwrap(), restored_args);
            }
            _ => {}
        }
    }
    assert_eq!(deltas, restored_text);
    assert_eq!(arg_deltas.len(), 1);
    assert_eq!(serde_json::from_str::<Value>(&arg_deltas[0]).unwrap(), restored_args);
}

// ---------------------------------------------------------------- non-streaming

#[test]
fn non_streaming_bodies_restore_text_and_tool_json() {
    let d = dict();
    let mut chat = json!({"choices": [{"index": 0, "message": {"role": "assistant", "content": "use SECRET_1",
        "tool_calls": [{"id": "c", "type": "function", "function": {"name": "f",
            "arguments": "{\"a\":\"line\\nSECRET_1\",\"EMAIL_1\":1}"}}]}}]});
    aam_core::providers::restore_response(Endpoint::OpenAiChat, &mut chat, &d);
    let m = &chat["choices"][0]["message"];
    assert_eq!(m["content"], format!("use {CANARY}"));
    let args: Value = serde_json::from_str(m["tool_calls"][0]["function"]["arguments"].as_str().unwrap()).unwrap();
    assert_eq!(args, json!({"a": format!("line\n{CANARY}"), EMAIL: 1}));

    let mut resp = json!({"output": [
        {"type": "reasoning", "summary": [{"type": "summary_text", "text": "SECRET_1"}]},
        {"type": "message", "content": [{"type": "output_text", "text": "SECRET_1!"}]},
        {"type": "local_shell_call", "action": {"type": "exec", "command": ["echo", "SECRET_1"]}}]});
    aam_core::providers::restore_response(Endpoint::OpenAiResponses, &mut resp, &d);
    assert_eq!(resp["output"][0]["summary"][0]["text"], "SECRET_1", "reasoning untouched");
    assert_eq!(resp["output"][1]["content"][0]["text"], format!("{CANARY}!"));
    assert_eq!(resp["output"][2]["action"]["command"][1], CANARY);

    let mut msg = json!({"content": [{"type": "thinking", "thinking": "SECRET_1", "signature": "s"},
        {"type": "text", "text": "SECRET_1"}]});
    aam_core::providers::restore_response(Endpoint::AnthropicMessages, &mut msg, &d);
    assert_eq!(msg["content"][0]["thinking"], "SECRET_1");
    assert_eq!(msg["content"][1]["text"], CANARY);
}

// ---------------------------------------------------------------- size caps

/// A tool call whose arguments outgrow the cap ends the stream with an error
/// event in the provider's format; nothing is passed on unrestored after it.
#[test]
fn oversized_tool_arguments_cut_the_stream_off_with_an_error() {
    let mib = "x".repeat(1024 * 1024);

    let mut rw = StreamRewriter::new(Endpoint::AnthropicMessages, dict());
    let start = sse(&[(Some("content_block_start"), json!({"type": "content_block_start", "index": 0,
        "content_block": {"type": "tool_use", "id": "t", "name": "bash", "input": {}}}))]);
    assert!(rw.push(&start).starts_with(b"event: content_block_start"));
    let delta = sse(&[(Some("content_block_delta"), json!({"type": "content_block_delta", "index": 0,
        "delta": {"type": "input_json_delta", "partial_json": mib}}))]);
    let mut out = Vec::new();
    for _ in 0..17 {
        out.extend(rw.push(&delta));
    }
    assert!(rw.failed());
    let evs = events(&out);
    assert_eq!(evs.len(), 1, "only the error event");
    assert_eq!(evs[0].0.as_deref(), Some("error"));
    assert_eq!(evs[0].1["type"], "error");
    assert!(rw.push(&delta).is_empty());
    assert!(rw.finish().is_empty());

    let mut rw = StreamRewriter::new(Endpoint::OpenAiChat, dict());
    let open = sse(&[chat_chunk(json!({"tool_calls": [{"index": 0, "id": "c", "type": "function",
        "function": {"name": "bash", "arguments": ""}}]}), Value::Null)]);
    rw.push(&open);
    let more = sse(&[chat_chunk(json!({"tool_calls": [{"index": 0, "function": {"arguments": mib}}]}), Value::Null)]);
    let mut out = Vec::new();
    for _ in 0..17 {
        out.extend(rw.push(&more));
    }
    assert!(rw.failed());
    let last = events(&out).pop().unwrap().1;
    assert_eq!(last["error"]["type"], "quis_error");
}

/// An SSE event that never ends is refused once it outgrows the parser's cap.
#[test]
fn an_endless_event_cuts_the_stream_off_with_an_error() {
    let mut rw = StreamRewriter::new(Endpoint::OpenAiResponses, dict());
    let mib = vec![b'x'; 1024 * 1024];
    let mut out = rw.push(b"event: response.output_text.delta\ndata: ");
    for _ in 0..17 {
        out.extend(rw.push(&mib));
    }
    assert!(rw.failed());
    let evs = events(&out);
    assert_eq!(evs.len(), 1);
    assert_eq!(evs[0].1["type"], "error");
}
