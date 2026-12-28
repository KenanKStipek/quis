//! OpenAI Chat Completions: `POST …/chat/completions` (streaming and not).

use std::collections::BTreeMap;

use serde_json::{json, Value};

use super::{
    is_binary, judge_quoted, judge_tool_definitions, judge_user_supplied, restore_arguments, restore_str, text_of,
    user_text, withhold_value, Restore, StreamTransform, MAX_TOOL_ARGUMENT_BYTES,
};
use crate::pipeline::RequestCtx;
use crate::sse::SseEvent;
use crate::stream::StreamRestorer;

pub fn transform_request(body: &mut Value, ctx: &mut RequestCtx) {
    for key in ["tools", "functions"] {
        if let Some(tools) = body.get_mut(key) {
            judge_tool_definitions(tools, ctx);
        }
    }
    if let Some(Value::Array(messages)) = body.get_mut("messages") {
        transform_messages(messages, ctx);
    }
    // Predicted output is text the caller supplies (§5).
    if let Some(content) = body.pointer_mut("/prediction/content") {
        judge_user_supplied(content, ctx);
    }
}

fn transform_messages(messages: &mut [Value], ctx: &mut RequestCtx) {
    let newest_user = messages.iter().rposition(|m| m["role"] == "user");
    for (i, message) in messages.iter_mut().enumerate() {
        let role = message["role"].as_str().unwrap_or_default().to_string();
        let newest = Some(i) == newest_user;
        match role.as_str() {
            "system" | "developer" => map_content(message, ctx, |ctx, t| ctx.system(t)),
            "user" => map_content(message, ctx, |ctx, t| user_text(ctx, t, newest)),
            "tool" | "function" => map_content(message, ctx, |ctx, t| ctx.document(t)),
            "assistant" => {
                map_content(message, ctx, |ctx, t| ctx.history(t));
                if let Some(Value::String(r)) = message.get_mut("refusal") {
                    *r = ctx.history(r);
                }
                if let Some(annotations) = message.get_mut("annotations") {
                    judge_quoted(annotations, ctx);
                }
                if let Some(Value::Array(calls)) = message.get_mut("tool_calls") {
                    for call in calls {
                        let id = text_of(&call["id"]);
                        if let Some(Value::String(args)) = call.pointer_mut("/function/arguments") {
                            *args = ctx.history_json_string(&id, args);
                        }
                    }
                }
                if let Some(Value::String(args)) = message.pointer_mut("/function_call/arguments") {
                    *args = ctx.history_json_string("", args);
                }
            }
            // A role AAM does not know: its text is withheld, never sent unjudged.
            other => {
                ctx.unknown_shape("role", other);
                if let Some(content) = message.get_mut("content") {
                    withhold_value(content, ctx);
                }
            }
        }
    }
}

/// `content` as a string or as parts; text and refusal parts go through `f`.
/// Images, audio and files are untouched; unknown part types that carry text
/// are withheld (§5).
fn map_content(message: &mut Value, ctx: &mut RequestCtx, mut f: impl FnMut(&mut RequestCtx, &str) -> String) {
    match message.get_mut("content") {
        Some(Value::String(s)) => *s = f(ctx, s),
        Some(Value::Array(parts)) => {
            for part in parts {
                let field = match part["type"].as_str() {
                    Some("text") => "text",
                    Some("refusal") => "refusal",
                    _ if is_binary(part) => continue,
                    other => {
                        ctx.unknown_shape("part", other.unwrap_or_default());
                        withhold_value(part, ctx);
                        continue;
                    }
                };
                if let Some(Value::String(t)) = part.get_mut(field) {
                    *t = f(ctx, t);
                }
            }
        }
        _ => {}
    }
}

pub fn restore_response(body: &mut Value, restore: &Restore) {
    let Some(Value::Array(choices)) = body.get_mut("choices") else {
        return;
    };
    let memory = restore.memory.as_deref();
    for choice in choices {
        let Some(message) = choice.get_mut("message") else {
            continue;
        };
        if let Some(Value::String(c)) = message.get_mut("content") {
            restore_str(c, &restore.text);
        }
        if let Some(Value::Array(calls)) = message.get_mut("tool_calls") {
            for call in calls {
                let id = text_of(&call["id"]);
                if let Some(Value::String(args)) = call.pointer_mut("/function/arguments") {
                    restore_arguments(args, &id, &restore.tools, memory);
                }
            }
        }
        if let Some(Value::String(args)) = message.pointer_mut("/function_call/arguments") {
            restore_arguments(args, "", &restore.tools, memory);
        }
    }
}

fn now() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0)
}

pub fn rejection(request: &Value, text: &str, stream: bool) -> (&'static str, Vec<u8>) {
    let model = request["model"].clone();
    let id = "chatcmpl-aam-rejected";
    let created = now();
    if !stream {
        let body = json!({
            "id": id, "object": "chat.completion", "created": created, "model": model,
            "choices": [{"index": 0, "finish_reason": "stop", "logprobs": null,
                "message": {"role": "assistant", "content": text, "refusal": null}}],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0},
        });
        return ("application/json", body.to_string().into_bytes());
    }
    let chunk = |delta: Value, finish: Value| {
        json!({"id": id, "object": "chat.completion.chunk", "created": created, "model": model,
            "choices": [{"index": 0, "delta": delta, "finish_reason": finish, "logprobs": null}]})
    };
    let mut chunks = vec![
        chunk(json!({"role": "assistant", "content": text}), Value::Null),
        chunk(json!({}), json!("stop")),
    ];
    if request.pointer("/stream_options/include_usage") == Some(&Value::Bool(true)) {
        chunks.push(json!({"id": id, "object": "chat.completion.chunk", "created": created,
            "model": model, "choices": [],
            "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}}));
    }
    let mut out = Vec::new();
    for c in chunks {
        out.extend(SseEvent::new(None, &c.to_string()).raw);
    }
    out.extend(SseEvent::new(None, "[DONE]").raw);
    ("text/event-stream", out)
}

#[derive(Default)]
struct Choice {
    text: Option<StreamRestorer>,
    /// tool index → the call's id and buffered arguments; emitted once when the call ends.
    calls: BTreeMap<u64, (String, String)>,
}

/// Restores a Chat Completions chunk stream: content per choice through a
/// stream restorer; tool-call arguments buffered per call, emitted once when
/// the next call starts or the choice finishes.
pub struct Stream {
    restore: Restore,
    overflowed: bool,
    choices: BTreeMap<u64, Choice>,
    /// id/object/created/model of the last chunk, for synthesized chunks.
    template: Option<Value>,
}

impl Stream {
    pub fn new(restore: Restore) -> Self {
        Stream {
            restore,
            overflowed: false,
            choices: BTreeMap::new(),
            template: None,
        }
    }

    fn synth(&self, choice: u64, delta: Value) -> SseEvent {
        self.synth_finish(choice, delta, Value::Null)
    }

    fn synth_finish(&self, choice: u64, delta: Value, finish: Value) -> SseEvent {
        let mut chunk = self.template.clone().unwrap_or_else(|| json!({"object": "chat.completion.chunk"}));
        chunk["choices"] = json!([{"index": choice, "delta": delta, "finish_reason": finish}]);
        SseEvent::new(None, &chunk.to_string())
    }

    fn call_event(&self, choice: u64, tool: u64, id: &str, buffer: &str) -> SseEvent {
        let mut args = buffer.to_string();
        restore_arguments(&mut args, id, &self.restore.tools, self.restore.memory.as_deref());
        self.synth(
            choice,
            json!({"tool_calls": [{"index": tool, "function": {"arguments": args}}]}),
        )
    }

    /// Everything held back for one choice, as events.
    fn flush_choice(&mut self, index: u64) -> Vec<SseEvent> {
        let Some(mut choice) = self.choices.remove(&index) else {
            return Vec::new();
        };
        let mut out = Vec::new();
        if let Some(mut r) = choice.text.take() {
            let rest = r.finish();
            if !rest.is_empty() {
                out.push(self.synth(index, json!({"content": rest})));
            }
        }
        for (tool, (id, buffer)) in std::mem::take(&mut choice.calls) {
            if !buffer.is_empty() {
                out.push(self.call_event(index, tool, &id, &buffer));
            }
        }
        out
    }

    fn flush_all(&mut self) -> Vec<SseEvent> {
        let indices: Vec<u64> = self.choices.keys().copied().collect();
        indices.into_iter().flat_map(|i| self.flush_choice(i)).collect()
    }
}

impl StreamTransform for Stream {
    fn event(&mut self, ev: SseEvent) -> Vec<SseEvent> {
        let Some(data) = ev.data.as_deref() else {
            return vec![ev];
        };
        if data.trim() == "[DONE]" {
            let mut out = self.flush_all();
            out.push(ev);
            return out;
        }
        let Ok(mut chunk) = serde_json::from_str::<Value>(data) else {
            return vec![ev];
        };
        let mut template = json!({});
        for key in ["id", "object", "created", "model", "system_fingerprint"] {
            if let Some(v) = chunk.get(key) {
                template[key] = v.clone();
            }
        }
        self.template = Some(template);

        let mut before = Vec::new();
        let mut after = Vec::new();
        let mut changed = false;
        if let Some(Value::Array(choices)) = chunk.get_mut("choices") {
            for choice in choices.iter_mut() {
                let index = choice["index"].as_u64().unwrap_or(0);
                let finished = !choice["finish_reason"].is_null();
                // A chunk that introduces a call (its id or name).
                let opens_call = choice
                    .pointer("/delta/tool_calls")
                    .and_then(Value::as_array)
                    .is_some_and(|calls| calls.iter().any(|c| c.get("id").is_some() || c.pointer("/function/name").is_some()));
                let state = self.choices.entry(index).or_default();
                let dict = &self.restore.text;
                if let Some(Value::String(content)) = choice.pointer_mut("/delta/content") {
                    let r = state.text.get_or_insert_with(|| StreamRestorer::new(dict.clone()));
                    let mut out = r.push(content);
                    if finished {
                        out.push_str(&r.finish());
                        state.text = None;
                    }
                    if out != *content {
                        *content = out;
                        changed = true;
                    }
                }
                let mut ended: Vec<(u64, (String, String))> = Vec::new();
                if let Some(Value::Array(calls)) = choice.pointer_mut("/delta/tool_calls") {
                    for call in calls.iter_mut() {
                        let tool = call["index"].as_u64().unwrap_or(0);
                        // A new call index ends every earlier buffered call.
                        let earlier: Vec<u64> = state.calls.range(..tool).map(|(k, _)| *k).collect();
                        for k in earlier {
                            if let Some(b) = state.calls.remove(&k) {
                                ended.push((k, b));
                            }
                        }
                        let (id, buffer) = state.calls.entry(tool).or_default();
                        if let Some(given) = call["id"].as_str().filter(|given| !given.is_empty()) {
                            *id = given.to_string();
                        }
                        if let Some(Value::String(args)) = call.pointer_mut("/function/arguments") {
                            if !args.is_empty() {
                                buffer.push_str(args);
                                args.clear();
                                changed = true;
                                if buffer.len() > MAX_TOOL_ARGUMENT_BYTES {
                                    self.overflowed = true;
                                }
                            }
                        }
                    }
                }
                for (k, (id, b)) in ended {
                    if !b.is_empty() {
                        before.push(self.call_event(index, k, &id, &b));
                    }
                }
                if finished && opens_call {
                    // The call is introduced by this very chunk: its arguments
                    // must follow it, and the finish_reason must follow them.
                    let finish = std::mem::replace(&mut choice["finish_reason"], Value::Null);
                    changed = true;
                    after.extend(self.flush_choice(index));
                    after.push(self.synth_finish(index, json!({}), finish));
                } else if finished {
                    before.extend(self.flush_choice(index));
                }
            }
        }
        let mut out = before;
        out.push(if changed { ev.with_data(&chunk.to_string()) } else { ev });
        out.extend(after);
        out
    }

    fn overflowed(&self) -> bool {
        self.overflowed
    }

    fn finish(&mut self) -> Vec<SseEvent> {
        self.flush_all()
    }
}
