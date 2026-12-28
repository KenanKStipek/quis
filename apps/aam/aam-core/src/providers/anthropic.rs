//! Anthropic Messages: `POST /v1/messages` (streaming and not) and
//! `POST /v1/messages/count_tokens` (same request transform).

use std::collections::{HashMap, HashSet};

use serde_json::{json, Value};

use super::{
    is_binary, judge_document_value, judge_page_value, judge_quoted, judge_tool_definition, judge_tool_definitions, restore_call, restore_str, text_of, user_text, withhold_value,
    Restore, StreamTransform, MAX_TOOL_ARGUMENT_BYTES,
};
use crate::pages::{is_claude_code_page_tool, is_mcp_page_tool};
use crate::asking::put::{names_in, restorable, Restorable, Running};
use crate::pipeline::RequestCtx;
use crate::scan::Dict;
use crate::sse::SseEvent;
use crate::stream::StreamRestorer;

pub fn transform_request(body: &mut Value, ctx: &mut RequestCtx) {
    match body.get_mut("system") {
        Some(Value::String(s)) => *s = ctx.system(s),
        Some(Value::Array(blocks)) => {
            for block in blocks {
                if block["type"] == "text" {
                    map_text_field(block, |t| ctx.system(t));
                }
            }
        }
        _ => {}
    }
    if let Some(tools) = body.get_mut("tools") {
        judge_tool_definitions(tools, ctx);
    }
    let Some(Value::Array(messages)) = body.get_mut("messages") else {
        return;
    };
    let newest_user = messages.iter().rposition(|m| m["role"] == "user");
    let page_calls = page_calls(messages);
    for (i, message) in messages.iter_mut().enumerate() {
        let role = message["role"].as_str().unwrap_or_default().to_string();
        let newest = Some(i) == newest_user;
        let Some(content) = message.get_mut("content") else {
            continue;
        };
        match (role.as_str(), content) {
            ("user", Value::String(s)) => *s = user_text(ctx, s, newest),
            ("user", Value::Array(blocks)) => blocks.iter_mut().for_each(|b| user_block(b, ctx, newest, &page_calls)),
            ("assistant", Value::String(s)) => *s = ctx.history(s),
            ("assistant", Value::Array(blocks)) => blocks.iter_mut().for_each(|b| assistant_block(b, ctx, &page_calls)),
            // Mid-conversation system messages: a document that cannot taint.
            ("system", Value::String(s)) => *s = ctx.system_message(s),
            ("system", Value::Array(blocks)) => blocks.iter_mut().for_each(|b| system_block(b, ctx)),
            // A role AAM does not know: its text is withheld, never sent unjudged.
            (other, content) => {
                ctx.unknown_shape("role", other);
                withhold_value(content, ctx)
            }
        }
    }
}

/// Tool and fetch results, attached documents and search results: every
/// text-bearing part, nested ones included, is judged as a document (§5), or as a page
/// ([`judge_document_block`]).
/// Server-tool results (`web_fetch_tool_result`, `mcp_tool_result`,
/// `web_search_tool_result`, `code_execution_tool_result`, …) arrive in
/// assistant-role blocks but carry outside content all the same.
fn is_document_block(kind: &str) -> bool {
    matches!(kind, "tool_result" | "document" | "search_result") || kind.ends_with("_tool_result")
}

/// The ids of the calls to a tool that brings back web pages ([`crate::pages`]): Claude Code's own and
/// MCP servers', by the exact name it gives each, and an MCP server's that the API called itself. Their
/// results carry the id, not the tool's name.
fn page_calls(messages: &[Value]) -> HashSet<String> {
    let blocks = messages.iter().filter_map(|m| m["content"].as_array()).flatten();
    let is_page_call = |block: &&Value| {
        let name = block["name"].as_str().unwrap_or_default();
        match block["type"].as_str() {
            Some("tool_use") => is_claude_code_page_tool(name),
            Some("mcp_tool_use") => is_mcp_page_tool(block["server_name"].as_str().unwrap_or_default(), name),
            _ => false,
        }
    };
    blocks.filter(is_page_call).filter_map(|b| b["id"].as_str().map(str::to_string)).collect()
}

/// A block of [`is_document_block`]: what a tool that fetches or searches the web brought back is a
/// page, whose HTML comments are all censored, by its call (`page_calls`) or, for the API's own web
/// tools, by its type.
fn judge_document_block(block: &mut Value, ctx: &mut RequestCtx, page_calls: &HashSet<String>) {
    let page = matches!(block["type"].as_str(), Some("web_fetch_tool_result" | "web_search_tool_result"))
        || block["tool_use_id"].as_str().is_some_and(|id| page_calls.contains(id));
    if page {
        judge_page_value(block, ctx);
    } else {
        judge_document_value(block, ctx);
    }
}

fn user_block(block: &mut Value, ctx: &mut RequestCtx, newest: bool, page_calls: &HashSet<String>) {
    let kind = block["type"].as_str().unwrap_or_default().to_string();
    match kind.as_str() {
        "text" => {
            map_text_field(block, |t| user_text(ctx, t, newest));
            judge_citations(block, ctx);
        }
        k if is_document_block(k) => judge_document_block(block, ctx, page_calls),
        // Signed or API-written blocks: untouched both ways. A compaction block
        // may be the first block of a user message (compaction on demand).
        k if is_signed_block(k) => {
            // The model reads its text (redacted thinking is encrypted): reserved, never changed.
            if k != "redacted_thinking" {
                ctx.reserve_untouched(block);
            }
            client_written_compaction(block, ctx)
        }
        // Tool search: names a deferred tool, carries no text.
        "tool_reference" => {}
        _ if is_binary(block) => {}
        // Unknown block types that carry text: withheld.
        other => {
            ctx.unknown_shape("block", other);
            withhold_value(block, ctx);
        }
    }
}

fn assistant_block(block: &mut Value, ctx: &mut RequestCtx, page_calls: &HashSet<String>) {
    let kind = block["type"].as_str().unwrap_or_default().to_string();
    match kind.as_str() {
        "text" => {
            map_text_field(block, |t| ctx.history(t));
            judge_citations(block, ctx);
        }
        "tool_use" | "server_tool_use" | "mcp_tool_use" => {
            let id = text_of(&block["id"]);
            if let Some(input) = block.get_mut("input") {
                ctx.history_json(&id, input);
            }
        }
        k if is_document_block(k) => judge_document_block(block, ctx, page_calls),
        // Signed or API-written blocks (thinking, redacted thinking, compaction
        // summaries): untouched both ways — never judged, re-rendered or
        // forward-mapped. The API rejects a changed `content` or `signature`.
        k if is_signed_block(k) => {
            // The model reads its text (redacted thinking is encrypted): reserved, never changed.
            if k != "redacted_thinking" {
                ctx.reserve_untouched(block);
            }
            client_written_compaction(block, ctx)
        }
        "tool_reference" => {}
        _ if is_binary(block) => {}
        other => {
            ctx.unknown_shape("block", other);
            withhold_value(block, ctx);
        }
    }
}

/// Blocks the API wrote and checks byte for byte: thinking (signed), redacted
/// thinking (encrypted), compaction (the summary the API returned, signed when
/// asked for on demand).
fn is_signed_block(kind: &str) -> bool {
    matches!(kind, "thinking" | "redacted_thinking" | "compaction")
}

/// With `judge_compaction` (the gateway), every compaction block's text is
/// judged. One with neither a signature nor encrypted content could have been
/// written by the client, so it is judged as a document and forward-mapped. A
/// signed or encrypted one goes out unchanged (the same JSON value; the body
/// is re-serialized): quis cannot verify the signature, and the block cannot
/// be edited without breaking it. It is judged read-only, once per session,
/// for the log only ([`RequestCtx::signed_block`]). Thinking blocks are left
/// as they are.
fn client_written_compaction(block: &mut Value, ctx: &mut RequestCtx) {
    if block["type"] != "compaction" || !ctx.judge_compaction() {
        return;
    }
    let carries = |key: &str| block.get(key).and_then(Value::as_str).is_some_and(|s| !s.is_empty());
    if carries("signature") || carries("encrypted_content") {
        let mut texts = Vec::new();
        super::walk_text(&mut block.clone(), &mut |t| {
            texts.push(t.to_string());
            t.to_string()
        });
        ctx.signed_block("compaction", &texts);
    } else {
        judge_document_value(block, ctx);
    }
}

/// A block of a mid-conversation `role: "system"` message: text (a document
/// that cannot taint), or a mid-conversation tool change.
fn system_block(block: &mut Value, ctx: &mut RequestCtx) {
    let kind = block["type"].as_str().unwrap_or_default().to_string();
    match kind.as_str() {
        "text" => map_text_field(block, |t| ctx.system_message(t)),
        "tool_addition" | "tool_removal" => {
            if let Some(tool) = block.get_mut("tool") {
                tool_change(tool, ctx);
            }
        }
        _ if is_binary(block) => {}
        other => {
            ctx.unknown_shape("block", other);
            withhold_value(block, ctx);
        }
    }
}

/// The `tool` of a `tool_addition` / `tool_removal` block: a definition is
/// judged per `judge_tools`, exactly as an entry of `tools` (§5); a reference
/// names a declared tool and carries no text.
fn tool_change(tool: &mut Value, ctx: &mut RequestCtx) {
    let kind = tool["type"].as_str().unwrap_or_default().to_string();
    match kind.as_str() {
        "tool_definition" => {
            if let Some(definition) = tool.get_mut("definition") {
                judge_tool_definition(definition, ctx);
            }
        }
        "tool_reference" | "mcp_tool_reference" | "mcp_toolset_reference" => {}
        other => {
            ctx.unknown_shape("tool", other);
            withhold_value(tool, ctx);
        }
    }
}

/// Citations on a text block quote outside documents, whoever's turn it is.
fn judge_citations(block: &mut Value, ctx: &mut RequestCtx) {
    if let Some(citations) = block.get_mut("citations") {
        judge_quoted(citations, ctx);
    }
}

fn map_text_field(block: &mut Value, mut f: impl FnMut(&str) -> String) {
    if let Some(Value::String(t)) = block.get_mut("text") {
        *t = f(t);
    }
}

/// Restore a non-streaming Messages response body.
pub fn restore_response(body: &mut Value, restore: &Restore) {
    if let Some(Value::Array(blocks)) = body.get_mut("content") {
        for block in blocks {
            restore_block(block, restore);
        }
    }
}

fn restore_block(block: &mut Value, restore: &Restore) {
    let id = text_of(&block["id"]);
    match block["type"].as_str().unwrap_or_default() {
        "text" => {
            if let Some(Value::String(t)) = block.get_mut("text") {
                restore_str(t, &restore.text);
            }
        }
        "tool_use" | "server_tool_use" | "mcp_tool_use" => {
            let tool = text_of(&block["name"]);
            if let Some(input) = block.get_mut("input") {
                restore_input(input, &id, &tool, restore);
            }
        }
        _ => {}
    }
}

/// A call's arguments. To Claude Code a tool gets values as the plugin's mod gives them, by one list: another tool, one of
/// tomorrow too, keeps the placeholders, since no hook sees its call before it runs.
fn restore_input(input: &mut Value, id: &str, tool: &str, restore: &Restore) {
    let memory = restore.memory.as_deref();
    let Some(claude_code) = &restore.claude_code else { return restore_call(input, id, &restore.tools, memory) };
    let names = input.as_object().map(|args| names_in(tool, args, &restore.tools)).unwrap_or_default();
    match restorable(tool) {
        Restorable::All => restore_call(input, id, &restore.tools, memory),
        Restorable::Fields(fields) => {
            let none = Dict::default();
            for (field, value) in input.as_object_mut().into_iter().flatten() {
                restore_call(value, id, if fields.contains(&field.as_str()) { &restore.tools } else { &none }, memory);
            }
        }
        // Remembered all the same: it comes back as it went.
        Restorable::Nothing => restore_call(input, id, &Dict::default(), memory),
    }
    claude_code.put_in.know(restore.text.clone());
    // Nobody hears that a call of a routed session ran, so nothing is looked for beside what goes into it.
    claude_code.put_in.note(Running { id, tool, args: input, looks: None }, names, &restore.tools, &claude_code.answers);
}

/// A synthesized assistant reply carrying `text`.
pub fn rejection(request: &Value, text: &str, stream: bool) -> (&'static str, Vec<u8>) {
    let model = request["model"].clone();
    let id = "msg_aam_rejected";
    if !stream {
        let body = json!({
            "id": id,
            "type": "message",
            "role": "assistant",
            "model": model,
            "content": [{"type": "text", "text": text}],
            "stop_reason": "end_turn",
            "stop_sequence": null,
            "usage": {"input_tokens": 0, "output_tokens": 0},
        });
        return ("application/json", body.to_string().into_bytes());
    }
    let events = [
        ("message_start", json!({"type": "message_start", "message": {
            "id": id, "type": "message", "role": "assistant", "model": model, "content": [],
            "stop_reason": null, "stop_sequence": null,
            "usage": {"input_tokens": 0, "output_tokens": 0}}})),
        ("content_block_start", json!({"type": "content_block_start", "index": 0,
            "content_block": {"type": "text", "text": ""}})),
        ("content_block_delta", json!({"type": "content_block_delta", "index": 0,
            "delta": {"type": "text_delta", "text": text}})),
        ("content_block_stop", json!({"type": "content_block_stop", "index": 0})),
        ("message_delta", json!({"type": "message_delta",
            "delta": {"stop_reason": "end_turn", "stop_sequence": null},
            "usage": {"output_tokens": 0}})),
        ("message_stop", json!({"type": "message_stop"})),
    ];
    let mut out = Vec::new();
    for (name, data) in events {
        out.extend(SseEvent::new(Some(name), &data.to_string()).raw);
    }
    ("text/event-stream", out)
}

enum Block {
    Text(StreamRestorer),
    /// One tool call: its id, its tool, and its buffered `input_json_delta` fragments.
    ToolUse(String, String, String),
    Other,
}

/// Restores a Messages event stream: text per content block through a stream
/// restorer, tool-use input buffered per block and emitted once at its end.
pub struct Stream {
    restore: Restore,
    blocks: HashMap<u64, Block>,
    overflowed: bool,
}

impl Stream {
    pub fn new(restore: Restore) -> Self {
        Stream {
            restore,
            blocks: HashMap::new(),
            overflowed: false,
        }
    }

    fn text_delta(index: u64, text: &str) -> SseEvent {
        let data = json!({"type": "content_block_delta", "index": index,
            "delta": {"type": "text_delta", "text": text}});
        SseEvent::new(Some("content_block_delta"), &data.to_string())
    }

    fn json_delta(index: u64, partial: &str) -> SseEvent {
        let data = json!({"type": "content_block_delta", "index": index,
            "delta": {"type": "input_json_delta", "partial_json": partial}});
        SseEvent::new(Some("content_block_delta"), &data.to_string())
    }

    /// Flush one block's held-back state into events (before its stop event).
    fn flush(&mut self, index: u64) -> Option<SseEvent> {
        match self.blocks.remove(&index)? {
            Block::Text(mut r) => {
                let rest = r.finish();
                (!rest.is_empty()).then(|| Self::text_delta(index, &rest))
            }
            Block::ToolUse(id, tool, buffer) => {
                if buffer.is_empty() {
                    return None;
                }
                let out = match serde_json::from_str::<Value>(&buffer) {
                    Ok(mut v) => {
                        restore_input(&mut v, &id, &tool, &self.restore);
                        v.to_string()
                    }
                    Err(_) => {
                        tracing::warn!("tool input is not valid JSON; passed through unrestored");
                        buffer
                    }
                };
                Some(Self::json_delta(index, &out))
            }
            Block::Other => None,
        }
    }
}

impl StreamTransform for Stream {
    fn event(&mut self, ev: SseEvent) -> Vec<SseEvent> {
        let Some(mut data) = ev.data.as_deref().and_then(|d| serde_json::from_str::<Value>(d).ok()) else {
            return vec![ev];
        };
        let index = data["index"].as_u64().unwrap_or(0);
        match data["type"].as_str().unwrap_or_default() {
            "message_start" => {
                if let Some(message) = data.get_mut("message") {
                    let before = message.clone();
                    restore_response(message, &self.restore);
                    if *message != before {
                        return vec![ev.with_data(&data.to_string())];
                    }
                }
                vec![ev]
            }
            "content_block_start" => {
                let block = &mut data["content_block"];
                match block["type"].as_str().unwrap_or_default() {
                    "text" => {
                        let mut r = StreamRestorer::new(self.restore.text.clone());
                        let initial = block["text"].as_str().unwrap_or_default().to_string();
                        let out = r.push(&initial);
                        self.blocks.insert(index, Block::Text(r));
                        if out != initial {
                            block["text"] = Value::String(out);
                            return vec![ev.with_data(&data.to_string())];
                        }
                    }
                    "tool_use" | "server_tool_use" | "mcp_tool_use" => {
                        let id = text_of(&block["id"]);
                        let tool = text_of(&block["name"]);
                        self.blocks.insert(index, Block::ToolUse(id.clone(), tool.clone(), String::new()));
                        if let Some(input) = block.get_mut("input") {
                            let before = input.clone();
                            restore_input(input, &id, &tool, &self.restore);
                            if *input != before {
                                return vec![ev.with_data(&data.to_string())];
                            }
                        }
                    }
                    _ => {
                        self.blocks.insert(index, Block::Other);
                    }
                }
                vec![ev]
            }
            "content_block_delta" => match (self.blocks.get_mut(&index), data["delta"]["type"].as_str()) {
                (Some(Block::Text(r)), Some("text_delta")) => {
                    let text = data["delta"]["text"].as_str().unwrap_or_default();
                    let out = r.push(text);
                    if out == text {
                        vec![ev]
                    } else {
                        data["delta"]["text"] = Value::String(out);
                        vec![ev.with_data(&data.to_string())]
                    }
                }
                (Some(Block::ToolUse(_, _, buf)), Some("input_json_delta")) => {
                    buf.push_str(data["delta"]["partial_json"].as_str().unwrap_or_default());
                    if buf.len() > MAX_TOOL_ARGUMENT_BYTES {
                        self.overflowed = true;
                    }
                    Vec::new()
                }
                _ => vec![ev], // thinking, signature, citations: untouched
            },
            "content_block_stop" => {
                let mut out: Vec<SseEvent> = self.flush(index).into_iter().collect();
                out.push(ev);
                out
            }
            _ => vec![ev],
        }
    }

    fn overflowed(&self) -> bool {
        self.overflowed
    }

    fn finish(&mut self) -> Vec<SseEvent> {
        let mut indices: Vec<u64> = self.blocks.keys().copied().collect();
        indices.sort_unstable();
        indices.into_iter().filter_map(|i| self.flush(i)).collect()
    }
}
