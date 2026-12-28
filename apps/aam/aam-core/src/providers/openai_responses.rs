//! OpenAI Responses: `POST …/responses` (streaming and not).

use std::collections::{HashMap, HashSet};

use serde_json::{json, Value};

use super::{
    history_value, is_binary, is_opaque_key, judge_document_value, judge_page_value, judge_quoted, judge_tool_definitions,
    judge_user_supplied, passing_value, restore_arguments, restore_call, restore_call_string, restore_str, text_of, user_text,
    withhold_value, withheld_shape, Restore, StreamTransform,
};
use crate::pages::{is_codex_page_tool, is_mcp_page_tool};
use crate::pipeline::RequestCtx;
use crate::scan::Dict;
use crate::sse::SseEvent;
use crate::stream::StreamRestorer;

/// Which tool calls in a reply get the real values back (§4.5), from the request they answer: no
/// restore into a call that runs off the machine — a ChatGPT app (Codex's `codex_apps` MCP server,
/// whose calls Codex sends to ChatGPT itself), a tool the request doesn't define, or Codex's
/// code-mode `exec` while apps may be reachable from it (its JavaScript can call any tool Codex
/// holds): an app tool offered, a `tool_search` tool or the deferred-tools note (Codex defers apps'
/// tools, naming none of them), or `codex_apps` named in any message or the instructions. Best
/// effort: `[features] apps = false` in Codex is the full fix. When the proxy knows apps are off
/// ([`CallPolicy::apps_off`]), tool search and the deferred-tools note come from Codex's local MCP
/// servers and no longer count; a `codex_apps` mention still does.
#[derive(Debug, Clone, Default)]
pub struct CallPolicy {
    /// `(namespace, name)` of every tool the request defines; the default namespace is `""`.
    defined: HashSet<(String, String)>,
    /// `codex_apps` named: an apps namespace or tool, or the name in a description, a message or
    /// the instructions.
    apps_named: bool,
    /// Codex holds tools the request doesn't name: a `tool_search` tool, or the deferred-tools note.
    deferred: bool,
    /// The proxy was told Codex's apps are off (`quis proxy --codex-apps-off`).
    apps_known_off: bool,
}

/// A namespace as calls and definitions are matched: Codex's default namespace (`functions`) is
/// the same as none, and a trailing `_` separator is not part of the name.
fn namespace_key(namespace: Option<&str>) -> String {
    let ns = namespace.unwrap_or_default().trim_end_matches('_');
    if ns == "functions" { String::new() } else { ns.to_string() }
}

/// Codex's ChatGPT-apps server, `codex_apps` (codex-mcp `mcp/mod.rs`), as a namespace or a flat
/// tool name: `mcp__codex_apps`, `mcp__codex_apps__<connector>[_<hash>]`, or the same without the
/// `mcp__` prefix (`non_prefixed_mcp_tool_names`). A user's server literally named `codex_apps_*`
/// counts too, which errs towards fewer restores.
pub(crate) fn is_codex_apps(name: &str) -> bool {
    let n = name.strip_prefix("mcp__").unwrap_or(name);
    n == "codex_apps" || n.starts_with("codex_apps_")
}

impl CallPolicy {
    /// The same policy, with Codex's apps known to be off (`[features] apps = false`, which `quis
    /// setup codex --no-apps` writes): deferral then comes from local MCP servers and doesn't hold
    /// back code-mode `exec`; a `codex_apps` mention (apps turned back on) still does, and calls to
    /// apps are never restored.
    pub fn apps_off(mut self) -> Self {
        self.apps_known_off = true;
        self
    }

    /// Whether ChatGPT apps may be reachable from code mode.
    fn apps_reachable(&self) -> bool {
        self.apps_named || (self.deferred && !self.apps_known_off)
    }

    /// Whether a call to `name` in `namespace` gets the real values.
    pub fn restores(&self, namespace: Option<&str>, name: &str) -> bool {
        let ns = namespace_key(namespace);
        let remote = if ns.is_empty() { is_codex_apps(name) } else { is_codex_apps(&ns) };
        if remote || !self.defined.contains(&(ns.clone(), name.to_string())) {
            return false;
        }
        // Code mode: `exec` runs JavaScript that may call any tool Codex holds, apps included.
        !(ns.is_empty() && name == "exec" && self.apps_reachable())
    }

    fn add(&mut self, tools: &Value) {
        let Value::Array(tools) = tools else {
            return;
        };
        for tool in tools {
            let name = tool["name"].as_str().unwrap_or_default();
            if tool["type"] == "namespace" {
                if is_codex_apps(name) {
                    self.apps_named = true;
                }
                if let Value::Array(children) = &tool["tools"] {
                    for child in children {
                        if let Some(c) = child["name"].as_str() {
                            self.defined.insert((namespace_key(Some(name)), c.to_string()));
                        }
                    }
                }
            } else if !name.is_empty() {
                if is_codex_apps(name) {
                    self.apps_named = true;
                }
                self.defined.insert((String::new(), name.to_string()));
            }
        }
        if tools.iter().any(mentions_codex_apps) {
            self.apps_named = true;
        }
        if tools.iter().any(offers_deferred_tools) {
            self.deferred = true;
        }
    }
}

/// Whether any string in `value` names the apps server (a code-mode `exec` description lists the
/// nested tools it can call).
fn mentions_codex_apps(value: &Value) -> bool {
    match value {
        Value::String(s) => s.contains("codex_apps"),
        Value::Array(items) => items.iter().any(mentions_codex_apps),
        Value::Object(map) => map.values().any(mentions_codex_apps),
        _ => false,
    }
}

/// Whether a tool definition means Codex holds tools the request doesn't name: a `tool_search`
/// tool (by type or name), or a description carrying Codex's note that deferred nested tools are
/// left out of it (code-mode-protocol `description.rs`). Codex defers ChatGPT apps' tools by
/// default, and code mode's JavaScript can still call them.
fn offers_deferred_tools(tool: &Value) -> bool {
    let named_search = |t: &Value| t["type"] == "tool_search" || t["name"] == "tool_search";
    fn deferred_note(v: &Value) -> bool {
        match v {
            Value::String(s) => s.contains("deferred nested tools") || s.contains("deferred tools"),
            Value::Array(items) => items.iter().any(deferred_note),
            Value::Object(map) => map.values().any(deferred_note),
            _ => false,
        }
    }
    named_search(tool) || tool["tools"].as_array().is_some_and(|ts| ts.iter().any(named_search)) || deferred_note(tool)
}

/// The call policy for a reply to `request`: `None` when the request defines no tools at all (quis
/// can't tell which exist, so calls are restored as before).
pub fn call_policy(request: &Value) -> Option<CallPolicy> {
    let mut policy = CallPolicy::default();
    policy.add(&request["tools"]);
    if let Value::Array(items) = &request["input"] {
        for item in items {
            if matches!(item["type"].as_str(), Some("additional_tools" | "tool_search_output")) {
                policy.add(&item["tools"]);
            }
        }
        // Any message, developer messages included (Codex's `<apps_instructions>`), naming the apps
        // server: apps are reachable even when none of their tools is defined here.
        if items.iter().any(|it| is_message(it) && mentions_codex_apps(&it["content"])) {
            policy.apps_named = true;
        }
    }
    if mentions_codex_apps(&request["instructions"]) {
        policy.apps_named = true;
    }
    (!policy.defined.is_empty()).then_some(policy)
}

/// Tool definitions in Codex's own items (`additional_tools`, `tool_search_output`): judged by
/// `judge_tools`, then every string left forward-mapped, since a description Codex writes can hold
/// a value quis restored (an agent's name). A top-level `tools` list is judged only, unchanged
/// otherwise, as before.
fn tool_definitions(tools: &mut Value, ctx: &mut RequestCtx) {
    judge_tool_definitions(tools, ctx);
    passing_value(tools, ctx);
}

pub fn transform_request(body: &mut Value, ctx: &mut RequestCtx) {
    if let Some(Value::String(s)) = body.get_mut("instructions") {
        *s = ctx.system(s);
    }
    if let Some(tools) = body.get_mut("tools") {
        judge_tool_definitions(tools, ctx);
    }
    // Codex's per-turn metadata (`x-codex-turn-metadata` and the like): ids, paths and an agent's
    // name, which can be a value quis restored. Forward-mapped, JSON text inside a value included.
    if let Some(Value::Object(meta)) = body.get_mut("client_metadata") {
        for (k, v) in meta.iter_mut() {
            match v {
                Value::String(s) if !is_opaque_key(k) => *s = ctx.passing_json_string(s),
                Value::String(_) => {}
                other => passing_value(other, ctx),
            }
        }
    }
    // Variables filling a stored prompt template are text the caller supplies.
    if let Some(Value::Object(variables)) = body.pointer_mut("/prompt/variables") {
        for (_, v) in variables.iter_mut() {
            judge_user_supplied(v, ctx);
        }
    }
    match body.get_mut("input") {
        Some(Value::String(s)) => *s = user_text(ctx, s, true),
        Some(Value::Array(items)) => {
            let newest_user = items.iter().rposition(|it| is_message(it) && it["role"] == "user");
            let page_calls = page_calls(items);
            for (i, item) in items.iter_mut().enumerate() {
                transform_item(item, ctx, Some(i) == newest_user, &page_calls);
            }
        }
        _ => {}
    }
}

fn is_message(item: &Value) -> bool {
    matches!(item["type"].as_str(), None | Some("message")) && item.get("role").is_some()
}

/// The ids of the calls to a tool that brings back web pages ([`crate::pages`]): their outputs carry
/// the id, seldom the tool's name.
fn page_calls(items: &[Value]) -> HashSet<String> {
    let calls = items.iter().filter(|it| matches!(it["type"].as_str(), Some("function_call" | "custom_tool_call")));
    calls.filter(|it| names_page_tool(it)).filter_map(|it| it["call_id"].as_str().map(str::to_string)).collect()
}

/// Whether an item's own `name` and `namespace` are a tool's that brings back web pages.
fn names_page_tool(item: &Value) -> bool {
    item["name"].as_str().is_some_and(|name| is_codex_page_tool(item["namespace"].as_str(), name))
}

fn transform_item(item: &mut Value, ctx: &mut RequestCtx, newest: bool, page_calls: &HashSet<String>) {
    if is_message(item) {
        let role = item["role"].as_str().unwrap_or_default().to_string();
        match role.as_str() {
            "user" => map_content(item, ctx, |ctx, t| user_text(ctx, t, newest)),
            "system" | "developer" => map_content(item, ctx, |ctx, t| ctx.system(t)),
            "assistant" => map_content(item, ctx, |ctx, t| ctx.history(t)),
            // A role AAM does not know: its text is withheld.
            other => {
                ctx.unknown_shape("role", other);
                if let Some(content) = item.get_mut("content") {
                    withhold_value(content, ctx);
                }
            }
        }
        forward_passthrough(item, ctx);
        // Annotations quote outside text (citation titles), in any role.
        if let Some(Value::Array(parts)) = item.get_mut("content") {
            for part in parts {
                if let Some(annotations) = part.get_mut("annotations") {
                    judge_quoted(annotations, ctx);
                }
            }
        }
        return;
    }
    let kind = item["type"].as_str().unwrap_or_default().to_string();
    let id = item_call_id(item);
    // Codex's own items (codex-cli 0.148, ChatGPT's Codex backend): read key by key, so a key
    // they don't document that carries text is withheld, and the documented ones (a `role`, a
    // `call_id`) stay: the backend refuses an item missing one.
    if let Some(keys) = codex_item_keys(&kind) {
        withhold_undocumented_keys(item, keys, ctx);
        forward_passthrough(item, ctx);
    }
    match kind.as_str() {
        // Responses lite: the tool definitions as an input item (no top-level `tools`).
        "additional_tools" => {
            if let Some(tools) = item.get_mut("tools") {
                tool_definitions(tools, ctx);
            }
        }
        // Tools a client-run tool search loaded: definitions, judged like the others.
        "tool_search_output" => {
            if let Some(tools) = item.get_mut("tools") {
                tool_definitions(tools, ctx);
            }
        }
        // The model's search arguments (a JSON value) are history.
        "tool_search_call" => {
            if let Some(arguments) = item.get_mut("arguments") {
                ctx.history_json(&id, arguments);
            }
        }
        // A message between agents: another agent's words, outside content (judged as a
        // document, never rejecting the turn). An `encrypted_content` part is forward-mapped,
        // never judged: Codex puts the plaintext of a `spawn_agent` / `send_message` call there
        // (multi_agents_v2.rs, protocol.rs `to_model_input_item`), after quis restored it; a real
        // ciphertext holds no original and is unchanged ([`RequestCtx::history_sealed`]). The agent paths come from task names
        // the model chose: forward-mapped too.
        "agent_message" => {
            for key in ["author", "recipient"] {
                if let Some(Value::String(t)) = item.get_mut(key) {
                    *t = ctx.history_call(&id, t);
                }
            }
            match item.get_mut("content") {
                Some(Value::String(t)) => *t = ctx.document(t),
                Some(Value::Array(parts)) => {
                    for part in parts {
                        match part["type"].as_str() {
                            Some("input_text") => {
                                if let Some(Value::String(t)) = part.get_mut("text") {
                                    *t = ctx.document(t);
                                }
                            }
                            Some("encrypted_content") => {
                                if let Some(Value::String(t)) = part.get_mut("encrypted_content") {
                                    *t = ctx.history_sealed(&id, t);
                                }
                            }
                            other => {
                                ctx.unknown_shape("part", other.unwrap_or_default());
                                withhold_value(part, ctx);
                            }
                        }
                    }
                }
                _ => {}
            }
        }
        // Encrypted or empty: untouched.
        "context_compaction" | "compaction_trigger" => {}
        "function_call" => {
            if let Some(Value::String(args)) = item.get_mut("arguments") {
                *args = ctx.history_json_string(&id, args);
            }
        }
        "custom_tool_call" => {
            if let Some(Value::String(input)) = item.get_mut("input") {
                *input = ctx.history_call(&id, input);
            }
        }
        "local_shell_call" => {
            if let Some(action) = item.get_mut("action") {
                ctx.history_json(&id, action);
            }
        }
        // MCP: the model's arguments are history; what the server returned —
        // output, error, its tool list — is outside content, judged (§5).
        "mcp_call" | "mcp_approval_request" => {
            if let Some(Value::String(args)) = item.get_mut("arguments") {
                *args = ctx.history_json_string(&id, args);
            }
            let page = is_mcp_page_tool(item["server_label"].as_str().unwrap_or_default(), item["name"].as_str().unwrap_or_default());
            for key in ["output", "error"] {
                if let Some(v) = item.get_mut(key) {
                    if page { judge_page_value(v, ctx) } else { judge_document_value(v, ctx) }
                }
            }
        }
        "mcp_list_tools" | "mcp_approval_response" => judge_document_value(item, ctx),
        // Web pages: the output of a call to a tool that fetches or searches the web.
        "function_call_output" | "custom_tool_call_output"
            if names_page_tool(item) || item["call_id"].as_str().is_some_and(|id| page_calls.contains(id)) =>
        {
            judge_page_value(item, ctx)
        }
        // Every tool output (function, custom, shell, computer, apply_patch, …).
        k if k.ends_with("_output") => judge_document_value(item, ctx),
        // Hosted tools: the model's call is history, the results are documents.
        "file_search_call" | "code_interpreter_call" | "web_search_call" | "computer_call" | "shell_call"
        | "apply_patch_call" => {
            for key in ["results", "outputs"] {
                if let Some(v) = item.get_mut(key) {
                    if kind == "web_search_call" { judge_page_value(v, ctx) } else { judge_document_value(v, ctx) }
                }
            }
            if let Value::Object(map) = item {
                for (k, v) in map.iter_mut() {
                    if !matches!(k.as_str(), "results" | "outputs") && !is_opaque_key(k) {
                        history_value(v, &id, ctx);
                    }
                }
            }
        }
        // Encrypted or opaque: untouched in both directions. A reasoning item's summary is
        // read by the model: reserved, never changed.
        "reasoning" => ctx.reserve_untouched(item),
        "item_reference" | "compaction" | "image_generation_call" => {}
        // Unknown item types that carry text: withheld, never sent unjudged.
        other => {
            ctx.unknown_shape("item", other);
            withhold_value(item, ctx);
        }
    }
}

/// The keys each of Codex's own item types documents (codex-rs `ResponseItem`, 0.148), `type`
/// included; `None` for every other type.
fn codex_item_keys(kind: &str) -> Option<&'static [&'static str]> {
    const META: &str = "internal_chat_message_metadata_passthrough";
    Some(match kind {
        "additional_tools" => &["type", "id", "role", "tools"],
        "agent_message" => &["type", "id", "author", "recipient", "content", META],
        "tool_search_call" => &["type", "id", "call_id", "status", "execution", "arguments", META],
        "tool_search_output" => &["type", "id", "call_id", "status", "execution", "tools", META],
        "context_compaction" => &["type", "id", "encrypted_content", META],
        "compaction_trigger" => &["type"],
        _ => return None,
    })
}

/// Withhold the value of every key of `item` not in `keys` (§5: nothing of a shape AAM doesn't
/// know goes out unjudged).
fn withhold_undocumented_keys(item: &mut Value, keys: &[&str], ctx: &mut RequestCtx) {
    let kind = item["type"].as_str().unwrap_or_default().to_string();
    let Value::Object(map) = item else {
        return;
    };
    for (k, v) in map.iter_mut() {
        if !keys.contains(&k.as_str()) && withheld_shape(v).is_some() {
            ctx.unknown_shape("key", k);
            withhold_value(v, ctx);
        } else if !documented_type(&kind, k, v) && withheld_shape(v).is_some() {
            // A documented key of a type Codex never sends: withheld too.
            ctx.unknown_shape("key", k);
            withhold_whole_value(v, ctx);
        }
    }
}

/// Whether a documented key holds the type codex-rs gives it: strings for identifiers and enums,
/// a list of tools, an object of metadata; `content` a list (or, for `agent_message`, a string,
/// judged); `arguments` any JSON.
fn documented_type(kind: &str, key: &str, v: &Value) -> bool {
    match key {
        "arguments" => true,
        "tools" => v.is_array(),
        "content" => v.is_array() || (kind == "agent_message" && v.is_string()),
        "internal_chat_message_metadata_passthrough" => v.is_object(),
        _ => v.is_string(),
    }
}

/// Withhold a value whole, a list included (not part by part).
fn withhold_whole_value(v: &mut Value, ctx: &mut RequestCtx) {
    if let Some(withheld) = withheld_shape(v) {
        if ctx.withholding(&v.to_string()) {
            *v = withheld;
        }
    }
}

/// `internal_chat_message_metadata_passthrough`: Codex attaches `executed_tool_calls` there, the
/// arguments it ran after quis restored them (executed_tool_calls.rs). Forward-mapped; ids and
/// numbers untouched.
fn forward_passthrough(item: &mut Value, ctx: &mut RequestCtx) {
    if let Some(meta @ Value::Object(_)) = item.get_mut("internal_chat_message_metadata_passthrough") {
        // Each holds its own calls: found by their strings alone.
        history_value(meta, "", ctx);
    }
}

/// `content` as a string or as parts: text and refusal parts go through `f`;
/// images, files and audio are untouched; unknown part types that carry text
/// are withheld (§5).
fn map_content(item: &mut Value, ctx: &mut RequestCtx, mut f: impl FnMut(&mut RequestCtx, &str) -> String) {
    match item.get_mut("content") {
        Some(Value::String(s)) => *s = f(ctx, s),
        Some(Value::Array(parts)) => {
            for part in parts {
                let field = match part["type"].as_str() {
                    Some("input_text") | Some("output_text") | Some("text") => "text",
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

/// Restore a non-streaming response object (also used for the `response`
/// inside `response.created/completed` stream events).
pub fn restore_response(body: &mut Value, restore: &Restore) {
    if let Some(Value::Array(items)) = body.get_mut("output") {
        for item in items {
            match replacement(item, restore) {
                Some(ours) => *item = ours,
                None => restore_item(item, restore),
            }
        }
    }
    if let (Some(asking), usage @ Value::Object(_)) = (&restore.asking, &body["usage"]) {
        asking.used(usage);
    }
}

/// What a call that may not run as it is goes out as ([`crate::asking`]).
fn replacement(item: &Value, restore: &Restore) -> Option<Value> {
    restore.asking.as_ref()?.decide(item, restore)
}

/// The events of a stream that tell of one whole item.
fn item_events(item: &Value, index: u64) -> Vec<Value> {
    let (field, kind) = match item["type"].as_str() {
        Some("function_call") => ("arguments", "response.function_call_arguments"),
        Some("custom_tool_call") => ("input", "response.custom_tool_call_input"),
        _ => ("", ""),
    };
    let mut announced = item.clone();
    if item["status"].is_string() {
        announced["status"] = json!("in_progress");
    }
    let mut events = Vec::new();
    if !field.is_empty() {
        let whole = item[field].clone();
        announced[field] = json!("");
        events.push(json!({"type": format!("{kind}.delta"), "item_id": item["id"], "output_index": index, "delta": whole}));
        let mut done = json!({"type": format!("{kind}.done"), "item_id": item["id"], "output_index": index});
        done[field] = whole;
        events.push(done);
    }
    events.insert(0, json!({"type": "response.output_item.added", "output_index": index, "item": announced}));
    events.push(json!({"type": "response.output_item.done", "output_index": index, "item": item}));
    events
}

/// quis's own reply that holds the AI's calls the person said yes to (`calls`, as the AI wrote them), with the real values
/// in them. `usage`: what the reply they come from said of its tokens, so that Codex's count of them doesn't jump.
pub fn calls_reply(request: &Value, mut calls: Vec<Value>, restore: &Restore, usage: Option<Value>, stream: bool) -> (&'static str, Vec<u8>) {
    for call in &mut calls {
        // One that quis put in the place of another holds no value, and its placeholders are names there.
        if !call["call_id"].as_str().is_some_and(|id| id.starts_with(crate::asking::OURS)) {
            restore_item(call, restore);
        }
    }
    let created = std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let usage = usage.unwrap_or_else(|| json!({"input_tokens": 0, "output_tokens": 0, "total_tokens": 0}));
    let id = format!("resp_quis_{}", calls.first().and_then(|c| c["call_id"].as_str()).unwrap_or_default());
    let response = |status: &str, output: &[Value], usage: Value| {
        json!({"id": id, "object": "response", "created_at": created, "status": status, "model": request["model"], "output": output,
            "error": null, "incomplete_details": null, "usage": usage})
    };
    if !stream {
        return ("application/json", response("completed", &calls, usage).to_string().into_bytes());
    }
    let mut events = vec![json!({"type": "response.created", "response": response("in_progress", &[], Value::Null)})];
    events.extend(calls.iter().enumerate().flat_map(|(i, call)| item_events(call, i as u64)));
    events.push(json!({"type": "response.completed", "response": response("completed", &calls, usage)}));
    let mut out = Vec::new();
    for (n, mut event) in events.into_iter().enumerate() {
        event["sequence_number"] = json!(n);
        out.extend(SseEvent::new(event["type"].as_str(), &event.to_string()).raw);
    }
    ("text/event-stream", out)
}

/// What tells a call's item from another's: its call id, else (an MCP call) its own.
fn item_call_id(item: &Value) -> String {
    text_of(if item["call_id"].is_string() { &item["call_id"] } else { &item["id"] })
}

/// Whether a reply's `function_call` / `custom_tool_call` gets the real values ([`CallPolicy`]).
fn call_restored(item: &Value, restore: &Restore) -> bool {
    restore
        .calls
        .as_ref()
        .is_none_or(|p| p.restores(item["namespace"].as_str(), item["name"].as_str().unwrap_or_default()))
}

fn restore_item(item: &mut Value, restore: &Restore) {
    let kind = item["type"].as_str().unwrap_or_default();
    let id = item_call_id(item);
    let memory = restore.memory.as_deref();
    // A call that keeps its placeholders is remembered all the same: it comes back as it went.
    let none = Dict::default();
    let held = matches!(kind, "function_call" | "custom_tool_call") && !call_restored(item, restore);
    let tools: &Dict = if held { &none } else { &restore.tools };
    match kind {
        "message" => {
            if let Some(Value::Array(parts)) = item.get_mut("content") {
                for part in parts {
                    restore_part(part, &restore.text);
                }
            }
        }
        "function_call" | "mcp_call" | "mcp_approval_request" => {
            if let Some(Value::String(args)) = item.get_mut("arguments") {
                restore_arguments(args, &id, tools, memory);
            }
        }
        "custom_tool_call" => {
            if let Some(Value::String(input)) = item.get_mut("input") {
                *input = restore_call_string(input, &id, tools, memory);
            }
        }
        "local_shell_call" => {
            if let Some(action) = item.get_mut("action") {
                restore_call(action, &id, tools, memory);
            }
        }
        _ => {} // reasoning: untouched
    }
}

fn restore_part(part: &mut Value, dict: &Dict) {
    if part["type"] == "output_text" {
        if let Some(Value::String(t)) = part.get_mut("text") {
            restore_str(t, dict);
        }
    }
}

pub fn rejection(request: &Value, text: &str, stream: bool) -> (&'static str, Vec<u8>) {
    let created = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let message = json!({"type": "message", "id": "msg_aam_rejected", "status": "completed",
        "role": "assistant",
        "content": [{"type": "output_text", "text": text, "annotations": []}]});
    let response = |status: &str, output: Value| {
        json!({"id": "resp_aam_rejected", "object": "response", "created_at": created,
            "status": status, "model": request["model"].clone(), "output": output,
            "error": null, "incomplete_details": null,
            "usage": {"input_tokens": 0, "output_tokens": 0, "total_tokens": 0,
                "input_tokens_details": {"cached_tokens": 0},
                "output_tokens_details": {"reasoning_tokens": 0}}})
    };
    if !stream {
        return ("application/json", response("completed", json!([message])).to_string().into_bytes());
    }
    let mut in_progress = message.clone();
    in_progress["status"] = json!("in_progress");
    in_progress["content"] = json!([]);
    let part = json!({"type": "output_text", "text": text, "annotations": []});
    let ids = json!({"item_id": "msg_aam_rejected", "output_index": 0, "content_index": 0});
    let with = |mut v: Value, extra: &Value| {
        for (k, x) in extra.as_object().unwrap() {
            v[k] = x.clone();
        }
        v
    };
    let events = vec![
        json!({"type": "response.created", "response": response("in_progress", json!([]))}),
        json!({"type": "response.in_progress", "response": response("in_progress", json!([]))}),
        json!({"type": "response.output_item.added", "output_index": 0, "item": in_progress}),
        with(json!({"type": "response.content_part.added",
            "part": {"type": "output_text", "text": "", "annotations": []}}), &ids),
        with(json!({"type": "response.output_text.delta", "delta": text}), &ids),
        with(json!({"type": "response.output_text.done", "text": text}), &ids),
        with(json!({"type": "response.content_part.done", "part": part}), &ids),
        json!({"type": "response.output_item.done", "output_index": 0, "item": message}),
        json!({"type": "response.completed", "response": response("completed", json!([message]))}),
    ];
    let mut out = Vec::new();
    for (n, mut ev) in events.into_iter().enumerate() {
        ev["sequence_number"] = json!(n);
        let name = ev["type"].as_str().unwrap().to_string();
        out.extend(SseEvent::new(Some(&name), &ev.to_string()).raw);
    }
    ("text/event-stream", out)
}

/// Restores a Responses event stream. Text deltas go through a stream restorer
/// per (output, content) index, and so does custom-tool input (Codex's code-mode
/// `exec`, `apply_patch`) per call, when the call policy restores the call; a
/// held-back call's deltas pass as sent. Function-call arguments (JSON, restored
/// with escaping) are buffered and emitted once, just before their `.done` event.
/// Full objects in `.done`/`completed` events are restored like non-streaming
/// bodies, so the deltas and the `.done` events agree. Sequence numbers are
/// renumbered because events are added and dropped.
///
/// Where the person may have to be asked about a call ([`crate::asking`]), its events are held back until the whole call is
/// there: then they go on as they would have, or another call's go in their place.
pub struct Stream {
    restore: Restore,
    text: HashMap<(u64, u64), StreamRestorer>,
    /// Custom-tool input streamed so far, by call ([`Stream::input_key`]): the restorer of a
    /// restored call, `None` for a held-back one.
    inputs: HashMap<String, Option<StreamRestorer>>,
    sequence: u64,
    /// Under a call policy: whether each announced call (`output_item.added`) is restored, by
    /// output index and by item id. A call never announced is not restored.
    calls: HashMap<u64, bool>,
    call_ids: HashMap<String, bool>,
    /// The same by call id, and each announced call's item id by its call id and by its output
    /// index: an event naming its call another way still finds it.
    call_id_policy: HashMap<String, bool>,
    item_of_call: HashMap<String, String>,
    item_of_index: HashMap<u64, String>,
    /// The events of a call not whole yet, by its output index; and how many bytes they hold.
    held: std::collections::BTreeMap<u64, Vec<SseEvent>>,
    held_bytes: usize,
}

impl Stream {
    pub fn new(restore: Restore) -> Self {
        Stream {
            restore,
            text: HashMap::new(),
            inputs: HashMap::new(),
            sequence: 0,
            calls: HashMap::new(),
            call_ids: HashMap::new(),
            call_id_policy: HashMap::new(),
            item_of_call: HashMap::new(),
            item_of_index: HashMap::new(),
            held: std::collections::BTreeMap::new(),
            held_bytes: 0,
        }
    }

    /// Hold an event back that belongs to a call the person may have to be asked about, or let go what was held.
    /// `None`: the event goes its usual way.
    fn hold(&mut self, ev: &SseEvent) -> Option<Vec<SseEvent>> {
        self.restore.asking.as_ref()?;
        let data: Value = serde_json::from_str(ev.data.as_deref()?).ok()?;
        let kind = data["type"].as_str()?;
        let index = data["output_index"].as_u64().or_else(|| {
            let id = data["item_id"].as_str().or(data["item"]["id"].as_str())?;
            self.held.iter().find(|(_, held)| announced(held).is_some_and(|item| item["id"] == id)).map(|(i, _)| *i)
        });
        match kind {
            "response.output_item.added" if self.may_ask(&data["item"]) => {
                self.held.insert(index?, vec![ev.clone()]);
                Some(Vec::new())
            }
            "response.output_item.done" => {
                let held = index.and_then(|i| self.held.remove(&i)).unwrap_or_default();
                Some(match replacement(&data["item"], &self.restore) {
                    Some(ours) => self.instead(&ours, index.unwrap_or(0)),
                    None => held.into_iter().chain([ev.clone()]).flat_map(|ev| self.passed(ev)).collect(),
                })
            }
            "response.completed" | "response.incomplete" | "response.failed" => Some(self.let_go().into_iter().chain(self.passed(ev.clone())).collect()),
            _ => {
                let held = self.held.get_mut(&index?)?;
                self.held_bytes += ev.raw.len();
                held.push(ev.clone());
                Some(Vec::new())
            }
        }
    }

    /// Whether a call that begins may turn out to be one the person is asked about. A patch only writes files here, and its
    /// deltas are what Codex draws while it comes, so it is held only where a value may have to stay out of it.
    fn may_ask(&self, item: &Value) -> bool {
        match item["type"].as_str() {
            Some("custom_tool_call") if item["name"] == "apply_patch" => self.restore.tools.len() != self.restore.text.len(),
            _ => self.restore.asking.as_ref().is_some_and(|a| a.may_change(item, &self.restore)),
        }
    }

    /// The events of a call of quis's own, in the place of the AI's.
    fn instead(&mut self, ours: &Value, index: u64) -> Vec<SseEvent> {
        let events = item_events(ours, index).into_iter().map(|mut e| {
            e["sequence_number"] = json!(0);
            e
        });
        events.map(|e| self.emit(None, e)).collect()
    }

    /// What is still held of calls that never ended, before the reply does. As far as they go they are read as they are:
    /// one that would be replaced isn't told of at all.
    fn let_go(&mut self) -> Vec<SseEvent> {
        let mut out = Vec::new();
        for (_, held) in std::mem::take(&mut self.held) {
            if replacement(&as_far(&held), &self.restore).is_none() {
                out.extend(held.into_iter().flat_map(|ev| self.passed(ev)).collect::<Vec<_>>());
            }
        }
        out
    }

    /// Whether the call a `.done` event finishes is restored.
    fn streamed_call_restored(&self, data: &Value) -> bool {
        if self.restore.calls.is_none() {
            return true;
        }
        // An item id decides alone: an unknown one is held back, whatever else the event says.
        // Without one, the call id (Codex attributes a delta by `item_id`, else `call_id`), then
        // the output index.
        let known = match (data["item_id"].as_str(), data["call_id"].as_str()) {
            (Some(id), _) => self.call_ids.get(id),
            (None, Some(call)) => self.call_id_policy.get(call),
            (None, None) => data["output_index"].as_u64().and_then(|i| self.calls.get(&i)),
        };
        known.copied().unwrap_or(false)
    }

    fn emit(&mut self, original: Option<SseEvent>, mut data: Value) -> SseEvent {
        if data.get("sequence_number").is_some() {
            data["sequence_number"] = json!(self.sequence);
        }
        self.sequence += 1;
        let name = data["type"].as_str().map(str::to_string);
        match original {
            Some(ev) => {
                let unchanged = ev
                    .data
                    .as_deref()
                    .and_then(|d| serde_json::from_str::<Value>(d).ok())
                    .is_some_and(|orig| orig == data);
                if unchanged {
                    ev
                } else {
                    ev.with_data(&data.to_string())
                }
            }
            None => SseEvent::new(name.as_deref(), &data.to_string()),
        }
    }

    /// The call a custom-tool input event belongs to: its item id, else its call id, else its
    /// output index (Codex reads `item_id`, then `call_id`), named by the announced item when the
    /// call or the index is known, so deltas and `.done` naming one call differently agree.
    fn input_key(&self, data: &Value) -> String {
        match (data["item_id"].as_str(), data["call_id"].as_str()) {
            (Some(id), _) => format!("item:{id}"),
            (None, Some(call)) => match self.item_of_call.get(call) {
                Some(id) => format!("item:{id}"),
                None => format!("call:{call}"),
            },
            (None, None) => {
                let i = data["output_index"].as_u64().unwrap_or(0);
                match self.item_of_index.get(&i) {
                    Some(id) => format!("item:{id}"),
                    None => format!("index:{i}"),
                }
            }
        }
    }

    /// Every input and text still held back, as delta events: before a terminal event
    /// (`completed`, `incomplete`, `failed`), which a client reads last, and at the end.
    fn flush_all(&mut self) -> Vec<Value> {
        let mut out = Vec::new();
        let mut inputs: Vec<String> = self.inputs.keys().cloned().collect();
        inputs.sort_unstable();
        for key in inputs {
            let template = match key.split_once(':') {
                Some(("item", id)) => json!({"item_id": id}),
                Some(("call", id)) => json!({"call_id": id}),
                Some((_, i)) => json!({"output_index": i.parse::<u64>().unwrap_or(0)}),
                None => json!({}),
            };
            out.extend(self.flush_input(&key, &template));
        }
        let mut keys: Vec<(u64, u64)> = self.text.keys().copied().collect();
        keys.sort_unstable();
        for key in keys {
            if let Some(mut r) = self.text.remove(&key) {
                let rest = r.finish();
                if !rest.is_empty() {
                    let template = json!({"output_index": key.0, "content_index": key.1});
                    out.push(Self::synth_delta(&template, "response.output_text.delta", &rest));
                }
            }
        }
        out
    }

    /// The held tail of a call's streamed input, as a delta event to emit (nothing for a held-back
    /// call, or when nothing is held).
    fn flush_input(&mut self, key: &str, template: &Value) -> Option<Value> {
        let mut r = self.inputs.get_mut(key)?.take()?;
        let rest = r.finish();
        (!rest.is_empty()).then(|| Self::synth_delta(template, "response.custom_tool_call_input.delta", &rest))
    }

    fn ids(data: &Value) -> (u64, u64) {
        (
            data["output_index"].as_u64().unwrap_or(0),
            data["content_index"].as_u64().unwrap_or(0),
        )
    }

    fn synth_delta(template: &Value, kind: &str, delta: &str) -> Value {
        let mut ev = json!({"type": kind, "delta": delta, "sequence_number": 0});
        for key in ["item_id", "call_id", "output_index", "content_index"] {
            if let Some(v) = template.get(key) {
                ev[key] = v.clone();
            }
        }
        ev
    }
}

/// The item that the first of a call's held events announces.
fn announced(held: &[SseEvent]) -> Option<Value> {
    let mut first: Value = serde_json::from_str(held.first()?.data.as_deref()?).ok()?;
    Some(first["item"].take())
}

/// A call out of its events, as far as they came.
fn as_far(held: &[SseEvent]) -> Value {
    let mut item = announced(held).unwrap_or_default();
    let field = if item["type"] == "custom_tool_call" { "input" } else { "arguments" };
    let mut text = String::new();
    for ev in &held[1..] {
        let Some(data) = ev.data.as_deref().and_then(|d| serde_json::from_str::<Value>(d).ok()) else { continue };
        match (data["delta"].as_str(), data[field].as_str()) {
            (Some(delta), _) => text.push_str(delta),
            (_, Some(whole)) => text = whole.to_string(),
            _ => {}
        }
    }
    if !text.is_empty() {
        item[field] = json!(text);
    }
    item
}

impl Stream {
    /// One event on its usual way.
    fn passed(&mut self, ev: SseEvent) -> Vec<SseEvent> {
        let Some(mut data) = ev.data.as_deref().and_then(|d| serde_json::from_str::<Value>(d).ok()) else {
            return vec![ev];
        };
        let kind = data["type"].as_str().unwrap_or_default().to_string();
        let mut before: Vec<Value> = Vec::new();
        match kind.as_str() {
            "response.output_text.delta" => {
                let key = Self::ids(&data);
                let dict = self.restore.text.clone();
                let r = self.text.entry(key).or_insert_with(|| StreamRestorer::new(dict));
                let out = r.push(data["delta"].as_str().unwrap_or_default());
                data["delta"] = Value::String(out);
            }
            "response.output_text.done" => {
                if let Some(mut r) = self.text.remove(&Self::ids(&data)) {
                    let rest = r.finish();
                    if !rest.is_empty() {
                        before.push(Self::synth_delta(&data, "response.output_text.delta", &rest));
                    }
                }
                if let Some(Value::String(t)) = data.get_mut("text") {
                    restore_str(t, &self.restore.text);
                }
            }
            // Buffered: the whole call is emitted once at its `.done`.
            "response.function_call_arguments.delta" => {
                return Vec::new();
            }
            // Streamed through a restorer (a placeholder split across deltas is held back until it
            // is whole), or passed as sent for a held-back call.
            "response.custom_tool_call_input.delta" => {
                let key = self.input_key(&data);
                if !self.inputs.contains_key(&key) {
                    let restorer = self.streamed_call_restored(&data).then(|| StreamRestorer::new(self.restore.tools.clone()));
                    self.inputs.insert(key.clone(), restorer);
                }
                if let Some(Some(r)) = self.inputs.get_mut(&key) {
                    let out = r.push(data["delta"].as_str().unwrap_or_default());
                    data["delta"] = Value::String(out);
                }
            }
            "response.function_call_arguments.done" => {
                let restored = self.streamed_call_restored(&data);
                // The event names the item, seldom its call.
                let call = self.item_of_call.iter().find(|(_, item)| data["item_id"] == item.as_str());
                let call = call.map_or_else(|| text_of(&data["call_id"]), |(call, _)| call.clone());
                if let Some(Value::String(args)) = data.get_mut("arguments") {
                    if restored {
                        restore_arguments(args, &call, &self.restore.tools, self.restore.memory.as_deref());
                    }
                    let full = args.clone();
                    before.push(Self::synth_delta(&data, "response.function_call_arguments.delta", &full));
                }
            }
            "response.custom_tool_call_input.done" => {
                let key = self.input_key(&data);
                let restored = self.streamed_call_restored(&data);
                let streamed = self.inputs.contains_key(&key);
                before.extend(self.flush_input(&key, &data));
                if let Some(Value::String(input)) = data.get_mut("input") {
                    if restored {
                        restore_str(input, &self.restore.tools);
                    }
                    // No deltas came: the whole input as one, as before.
                    if !streamed {
                        let full = input.clone();
                        before.push(Self::synth_delta(&data, "response.custom_tool_call_input.delta", &full));
                    }
                }
            }
            "response.content_part.added" | "response.content_part.done" => {
                if let Some(part) = data.get_mut("part") {
                    restore_part(part, &self.restore.text);
                }
            }
            "response.output_item.added" | "response.output_item.done" => {
                if kind == "response.output_item.added"
                    && matches!(data["item"]["type"].as_str(), Some("function_call" | "custom_tool_call"))
                {
                    let restored = call_restored(&data["item"], &self.restore);
                    if let Some(i) = data["output_index"].as_u64() {
                        self.calls.insert(i, restored);
                    }
                    if let Some(id) = data["item"]["id"].as_str() {
                        self.call_ids.insert(id.to_string(), restored);
                        if let Some(i) = data["output_index"].as_u64() {
                            self.item_of_index.insert(i, id.to_string());
                        }
                        if let Some(call) = data["item"]["call_id"].as_str() {
                            self.item_of_call.insert(call.to_string(), id.to_string());
                        }
                    }
                    if let Some(call) = data["item"]["call_id"].as_str() {
                        self.call_id_policy.insert(call.to_string(), restored);
                    }
                }
                // A call that ends without `input.done`: its held input first.
                if kind == "response.output_item.done" && data["item"]["type"] == "custom_tool_call" {
                    let item = &data["item"];
                    let template = json!({"item_id": item["id"], "call_id": item["call_id"], "output_index": data["output_index"]});
                    let keys = [
                        item["id"].as_str().map(|id| format!("item:{id}")),
                        item["call_id"].as_str().map(|id| format!("call:{id}")),
                        data["output_index"].as_u64().map(|i| format!("index:{i}")),
                    ];
                    for key in keys.into_iter().flatten() {
                        let mut t = template.clone();
                        if let Some(map) = t.as_object_mut() {
                            map.retain(|_, v| !v.is_null());
                        }
                        before.extend(self.flush_input(&key, &t));
                    }
                }
                if let Some(item) = data.get_mut("item") {
                    restore_item(item, &self.restore);
                }
            }
            "response.created" | "response.in_progress" | "response.completed" | "response.incomplete"
            | "response.failed" => {
                if matches!(kind.as_str(), "response.completed" | "response.incomplete" | "response.failed") {
                    before.extend(self.flush_all());
                }
                if let Some(response) = data.get_mut("response") {
                    restore_response(response, &self.restore);
                }
            }
            _ => {}
        }
        let mut out: Vec<SseEvent> = before.into_iter().map(|d| self.emit(None, d)).collect();
        out.push(self.emit(Some(ev), data));
        out
    }

}

impl StreamTransform for Stream {
    fn event(&mut self, ev: SseEvent) -> Vec<SseEvent> {
        self.hold(&ev).unwrap_or_else(|| self.passed(ev))
    }

    fn finish(&mut self) -> Vec<SseEvent> {
        let mut out = self.let_go();
        let held = self.flush_all();
        out.extend(held.into_iter().map(|d| self.emit(None, d)));
        out
    }

    fn overflowed(&self) -> bool {
        self.held_bytes > super::MAX_TOOL_ARGUMENT_BYTES
    }
}
