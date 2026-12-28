//! Provider payload walkers: find the segments of each request format and hand
//! them to the pipeline; restore each response format, streaming or not; and
//! synthesize a rejection reply in each format.

pub mod anthropic;
pub mod openai_chat;
pub mod openai_responses;

use std::sync::Arc;

use serde_json::Value;

use crate::pipeline::{
    rejection_text, shape_name, ArgumentMemory, JudgeTools, Outcome, Pipeline, RequestCtx, RequestMode, SignedNote, Written, WITHHELD,
};
use crate::scan::Dict;
use crate::session::map_json_strings;
use crate::sse::{SseEvent, SseParser};

/// The endpoints AAM transforms. Everything else passes through untouched.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Endpoint {
    AnthropicMessages,
    AnthropicCountTokens,
    OpenAiChat,
    OpenAiResponses,
}

impl Endpoint {
    pub fn name(self) -> &'static str {
        match self {
            Endpoint::AnthropicMessages => "anthropic.messages",
            Endpoint::AnthropicCountTokens => "anthropic.count_tokens",
            Endpoint::OpenAiChat => "openai.chat_completions",
            Endpoint::OpenAiResponses => "openai.responses",
        }
    }

    /// The provider part of the hosted gate's `target_model` for this endpoint's
    /// requests.
    pub fn provider(self) -> &'static str {
        match self {
            Endpoint::AnthropicMessages | Endpoint::AnthropicCountTokens => "anthropic",
            Endpoint::OpenAiChat | Endpoint::OpenAiResponses => "openai",
        }
    }

    /// Whether the request asks for a streamed reply.
    pub fn is_streaming(self, request: &Value) -> bool {
        self != Endpoint::AnthropicCountTokens && request["stream"] == Value::Bool(true)
    }
}

/// Transform a request body in place. On `Outcome::Reject` the body must not be
/// sent; answer with [`rejection`] instead.
pub fn transform_request(endpoint: Endpoint, body: &mut Value, pipeline: &Pipeline) -> Outcome {
    transform_request_noting(endpoint, body, pipeline).0
}

/// [`transform_request`], with a note for each signed block quis would
/// change but forwards unchanged (`judge_compaction`, the gateway).
pub fn transform_request_noting(endpoint: Endpoint, body: &mut Value, pipeline: &Pipeline) -> (Outcome, Vec<SignedNote>) {
    transform_request_to(endpoint, body, pipeline, "")
}

/// [`transform_request_noting`] for a request quis forwards to `target_endpoint`: the provider of
/// the endpoint (`anthropic`, `openai`) or the configured `upstream.provider` label; `""` when
/// quis can't tell. The request's own `model` never decides it.
pub fn transform_request_to(endpoint: Endpoint, body: &mut Value, pipeline: &Pipeline, target_endpoint: &str) -> (Outcome, Vec<SignedNote>) {
    transform_request_with(endpoint, body, pipeline, target_endpoint, &mut [])
}

/// [`transform_request_to`], with `extra` text that goes up beside the body (a client's header
/// that can carry a value quis restored, such as Codex's `x-codex-turn-metadata`): forward-mapped
/// like history, JSON inside included, in the same request.
pub fn transform_request_with(
    endpoint: Endpoint,
    body: &mut Value,
    pipeline: &Pipeline,
    target_endpoint: &str,
    extra: &mut [String],
) -> (Outcome, Vec<SignedNote>) {
    let originals: Vec<String> = extra.to_vec();
    let mode = match endpoint {
        Endpoint::AnthropicCountTokens => RequestMode::CountTokens,
        _ => RequestMode::Normal,
    };
    let mut ctx = pipeline.request(mode);
    ctx.set_target_endpoint(target_endpoint);
    // The model the request is headed to: it selects the hosted gate's rule pack (hybrid mode)
    // and a circuit's per-model steps.
    let model = body.get("model").and_then(Value::as_str);
    ctx.set_target_model(model.and_then(|m| crate::hosted::target_model(endpoint.provider(), m)));
    while ctx.next_pass() {
        match endpoint {
            Endpoint::AnthropicMessages | Endpoint::AnthropicCountTokens => {
                anthropic::transform_request(body, &mut ctx)
            }
            Endpoint::OpenAiChat => openai_chat::transform_request(body, &mut ctx),
            Endpoint::OpenAiResponses => openai_responses::transform_request(body, &mut ctx),
        }
        for (out, original) in extra.iter_mut().zip(&originals) {
            *out = ctx.passing_json_string(original);
        }
    }
    let notes = ctx.take_signed_notes();
    (ctx.finish(), notes)
}

/// The call policy for a reply to `request` ([`Restore::calls`]): for an OpenAI Responses request
/// that defines tools, the ones it defines and whether it offers a remote one; `None` otherwise.
pub fn call_policy(endpoint: Endpoint, request: &Value) -> Option<Arc<openai_responses::CallPolicy>> {
    call_policy_with(endpoint, request, false)
}

/// [`call_policy`], with `codex_apps_off` when the proxy knows Codex's ChatGPT apps are off
/// ([`openai_responses::CallPolicy::apps_off`]).
pub fn call_policy_with(endpoint: Endpoint, request: &Value, codex_apps_off: bool) -> Option<Arc<openai_responses::CallPolicy>> {
    match endpoint {
        Endpoint::OpenAiResponses => openai_responses::call_policy(request)
            .map(|p| if codex_apps_off { p.apps_off() } else { p })
            .map(Arc::new),
        _ => None,
    }
}

/// A synthesized assistant reply for a rejected request: (content type, body).
pub fn rejection(endpoint: Endpoint, request: &Value, signals: &[String]) -> (&'static str, Vec<u8>) {
    synthesized_reply(endpoint, request, &rejection_text(signals))
}

/// A synthesized assistant reply carrying `text`, in the endpoint's format,
/// streamed if the request asked for a stream: (content type, body).
pub fn synthesized_reply(endpoint: Endpoint, request: &Value, text: &str) -> (&'static str, Vec<u8>) {
    let text = text.to_string();
    let stream = endpoint.is_streaming(request);
    match endpoint {
        Endpoint::AnthropicMessages | Endpoint::AnthropicCountTokens => {
            anthropic::rejection(request, &text, stream)
        }
        Endpoint::OpenAiChat => openai_chat::rejection(request, &text, stream),
        Endpoint::OpenAiResponses => openai_responses::rejection(request, &text, stream),
    }
}

/// What a reply is restored with.
#[derive(Clone)]
pub struct Restore {
    /// Prose (text deltas, message text): every session placeholder.
    pub text: Arc<Dict>,
    /// Tool-call arguments and tool input: may leave out categories
    /// (`restore.tool_calls: prose_only`, session taint — §4.5).
    pub tools: Arc<Dict>,
    /// What the model wrote in its calls, remembered for the history (§4.4).
    pub memory: Option<Arc<ArgumentMemory>>,
    /// Which tool calls get restored at all (Responses: the tools the request defines; no restore
    /// into one that runs off the machine). `None`: every call, as far as `tools` allows.
    pub calls: Option<Arc<openai_responses::CallPolicy>>,
    /// Who decides whether a call of Codex's may run with a real password or key in it. `None`: nobody asks.
    pub asking: Option<Arc<crate::asking::Asking>>,
    /// The reply goes to Claude Code: a tool gets values as the plugin's mod gives them ([`crate::asking::put::restorable`]),
    /// and what went into each call is noted for its hook.
    pub claude_code: Option<ClaudeCode>,
}

/// See [`Restore::claude_code`].
#[derive(Clone)]
pub struct ClaudeCode {
    pub put_in: Arc<crate::asking::put::PutIn>,
    pub answers: Arc<crate::asking::Answers>,
}

impl ClaudeCode {
    /// For the reply to `request`, if it is Claude Code's: one that offers its shell.
    pub fn of(request: &Value, pipeline: &Pipeline) -> Option<ClaudeCode> {
        let its = request["tools"].as_array().is_some_and(|tools| tools.iter().any(|t| t["name"] == "Bash"));
        its.then(|| ClaudeCode { put_in: pipeline.put_in(), answers: pipeline.answers() })
    }
}

impl Restore {
    /// Every placeholder, everywhere; nothing remembered.
    pub fn all(dict: Arc<Dict>) -> Self {
        Restore {
            text: dict.clone(),
            tools: dict,
            memory: None,
            calls: None,
            asking: None,
            claude_code: None,
        }
    }
}

/// Restore a complete (non-streaming) JSON response body in place.
pub fn restore_response(endpoint: Endpoint, body: &mut Value, dict: &Dict) {
    restore_response_with(endpoint, body, &Restore::all(Arc::new(dict.clone())))
}

/// [`restore_response`] with separate tool-call restore and argument memory
/// (what the proxy uses: `Pipeline::reply_restore`).
pub fn restore_response_with(endpoint: Endpoint, body: &mut Value, restore: &Restore) {
    match endpoint {
        Endpoint::AnthropicMessages => anthropic::restore_response(body, restore),
        Endpoint::AnthropicCountTokens => {}
        Endpoint::OpenAiChat => openai_chat::restore_response(body, restore),
        Endpoint::OpenAiResponses => openai_responses::restore_response(body, restore),
    }
}

/// Per-event rewriting of a parsed SSE stream.
pub trait StreamTransform: Send {
    fn event(&mut self, ev: SseEvent) -> Vec<SseEvent>;
    /// End of stream: flush anything still held back.
    fn finish(&mut self) -> Vec<SseEvent>;
    /// Whether a buffer outgrew its cap ([`MAX_TOOL_ARGUMENT_BYTES`]).
    fn overflowed(&self) -> bool {
        false
    }
}

/// Largest tool-call argument stream buffered for one call.
pub const MAX_TOOL_ARGUMENT_BYTES: usize = 16 * 1024 * 1024;

/// Bytes in, restored bytes out, for one streamed response.
pub struct StreamRewriter {
    endpoint: Endpoint,
    parser: SseParser,
    transform: Box<dyn StreamTransform>,
    failed: bool,
    /// Events parsed so far that carry `data` (a stream with none was not a stream quis could
    /// restore).
    data_events: usize,
}

/// An in-stream error event in the provider's format.
fn stream_error(endpoint: Endpoint) -> SseEvent {
    let message = "quis: the reply stream outgrew what quis will buffer to restore; cut off";
    match endpoint {
        Endpoint::AnthropicMessages | Endpoint::AnthropicCountTokens => SseEvent::new(
            Some("error"),
            &serde_json::json!({"type": "error", "error": {"type": "api_error", "message": message}}).to_string(),
        ),
        Endpoint::OpenAiChat => SseEvent::new(
            None,
            &serde_json::json!({"error": {"message": message, "type": "quis_error", "param": null, "code": null}})
                .to_string(),
        ),
        Endpoint::OpenAiResponses => SseEvent::new(
            Some("error"),
            &serde_json::json!({"type": "error", "code": "quis_error", "message": message, "param": null}).to_string(),
        ),
    }
}

impl StreamRewriter {
    pub fn new(endpoint: Endpoint, dict: Arc<Dict>) -> Self {
        Self::with_restore(endpoint, Restore::all(dict))
    }

    /// A rewriter with separate tool-call restore and argument memory.
    pub fn with_restore(endpoint: Endpoint, restore: Restore) -> Self {
        let transform: Box<dyn StreamTransform> = match endpoint {
            Endpoint::AnthropicMessages | Endpoint::AnthropicCountTokens => {
                Box::new(anthropic::Stream::new(restore))
            }
            Endpoint::OpenAiChat => Box::new(openai_chat::Stream::new(restore)),
            Endpoint::OpenAiResponses => Box::new(openai_responses::Stream::new(restore)),
        };
        StreamRewriter {
            endpoint,
            parser: SseParser::new(),
            transform,
            failed: false,
            data_events: 0,
        }
    }

    /// How many parsed events carried `data`.
    pub fn data_events(&self) -> usize {
        self.data_events
    }

    /// Whether the stream was cut off because an event or a tool call outgrew
    /// its cap. The caller should stop reading upstream.
    pub fn failed(&self) -> bool {
        self.failed
    }

    pub fn push(&mut self, bytes: &[u8]) -> Vec<u8> {
        let mut out = Vec::new();
        if self.failed {
            return out;
        }
        for ev in self.parser.push(bytes) {
            self.data_events += usize::from(ev.data.is_some());
            for e in self.transform.event(ev) {
                out.extend_from_slice(&e.raw);
            }
            if self.transform.overflowed() {
                break;
            }
        }
        if self.parser.overflowed() || self.transform.overflowed() {
            // Refuse rather than buffer without bound or pass unrestored
            // bytes on: end the stream with an error in the provider's format.
            tracing::warn!(endpoint = self.endpoint.name(), "reply stream too large to restore; cut off");
            self.failed = true;
            out.extend_from_slice(&stream_error(self.endpoint).raw);
        }
        out
    }

    pub fn finish(&mut self) -> Vec<u8> {
        if self.failed {
            return Vec::new();
        }
        let mut out = Vec::new();
        let tail = self.parser.finish();
        for e in self.transform.finish() {
            out.extend_from_slice(&e.raw);
        }
        if let Some(t) = tail {
            self.data_events += usize::from(t.data.is_some());
            out.extend_from_slice(&t.raw);
        }
        out
    }
}

const REMINDER_OPEN: &str = "<system-reminder>";
const REMINDER_CLOSE: &str = "</system-reminder>";

/// Claude Code injects context — CLAUDE.md, attachments, reminders — as
/// user-role text parts of the exact shape `<system-reminder>…</system-reminder>`
/// (then a newline). Matched exactly (§5): a whole block at the very start of
/// the text, with the ASCII whitespace (`[ \t\r\n]`) after it, is split off;
/// the rest follows.
pub(crate) fn split_system_reminder(text: &str) -> Option<(&str, &str)> {
    if !text.starts_with(REMINDER_OPEN) {
        return None;
    }
    let end = text.find(REMINDER_CLOSE)? + REMINDER_CLOSE.len();
    let rest = &text[end..];
    // §5: ASCII space, tab, CR and LF only — not `trim_start`'s Unicode class
    // (U+0085 would continue the run here and end it in the other languages).
    let whitespace = rest.len() - rest.trim_start_matches([' ', '\t', '\r', '\n']).len();
    Some(text.split_at(end + whitespace))
}

/// Every whole reminder block at the start of `text`, and the rest. A loop,
/// not recursion: a hostile CLAUDE.md can hold any number of blocks.
pub(crate) fn split_system_reminders(text: &str) -> (&str, &str) {
    let mut end = 0;
    while let Some((block, _)) = split_system_reminder(&text[end..]) {
        end += block.len();
    }
    text.split_at(end)
}

/// User-role text: the leading harness reminder blocks are one document (they
/// can censor but never reject the turn, and an injection spread over several
/// blocks is judged whole); the rest is what the user typed.
pub(crate) fn user_text(ctx: &mut RequestCtx, text: &str, newest: bool) -> String {
    let (blocks, rest) = split_system_reminders(text);
    if blocks.is_empty() {
        return ctx.user_text(text, newest);
    }
    let mut out = ctx.context(blocks);
    if !rest.is_empty() {
        out.push_str(&ctx.user_text(rest, newest));
    }
    out
}

/// Keys whose string values are identifiers, enums or opaque data, not text:
/// skipped when judging or withholding a whole JSON value. Signatures and
/// encrypted content must survive byte for byte.
pub(crate) fn is_opaque_key(key: &str) -> bool {
    matches!(
        key,
        "type"
            | "id"
            | "role"
            | "status"
            | "name"
            | "tool_name"
            | "server_label"
            | "signature"
            | "encrypted_content"
            | "encrypted_index"
            | "media_type"
            | "mime_type"
            | "detail"
            | "format"
            | "cache_control"
    ) || key.ends_with("_id")
}

/// Images, audio and files (and their `base64` / `url` / `file` sources):
/// binary or remote, left untouched (§5).
pub(crate) fn is_binary(value: &Value) -> bool {
    matches!(
        value["type"].as_str(),
        Some(
            "image"
                | "image_url"
                | "input_image"
                | "input_audio"
                | "input_file"
                | "file"
                | "audio"
                | "container_upload"
                | "computer_screenshot"
                | "base64"
                | "url"
                | "image_generation_call"
        )
    )
}

/// Judge every text-bearing string inside `value` as a document (§5: tool
/// results, nested documents and search results, fetch results), and the names of its fields, skipping
/// what reads as an id or a type under an opaque key, what is signed, and the data of binary parts.
pub(crate) fn judge_document_value(value: &mut Value, ctx: &mut RequestCtx) {
    walk_document(value, &mut |s| ctx.document(s));
}

/// [`judge_document_value`] for what a tool brought back from the web ([`crate::Role::Page`]): every
/// HTML comment in it is censored too.
pub(crate) fn judge_page_value(value: &mut Value, ctx: &mut RequestCtx) {
    walk_document(value, &mut |s| ctx.page(s));
}

/// Whether the string `value` of an opaque key ([`is_opaque_key`]) stays: what the API signed or encrypted always does, and
/// so does what reads as an id, a type or a tool's name. Anything with a space in it is text.
fn stays_opaque(key: &str, value: &str) -> bool {
    matches!(key, "signature" | "encrypted_content" | "encrypted_index") || (value.len() <= 256 && value.bytes().all(|b| b.is_ascii_graphic()))
}

/// [`walk_text`] over what comes from outside, where text may stand under any name, and in one: a tool's schema and a file's
/// attributes name their fields freely. The API's own names, lowercase words, stay.
fn walk_document(value: &mut Value, f: &mut dyn FnMut(&str) -> String) {
    walk_part(value, false, f);
}

/// Whether a string in a binary part ([`is_binary`]) is its data, a link or an id: no spaces, and lines of one length but for
/// the last.
fn is_data(text: &str) -> bool {
    let mut lines = text.trim_end().split('\n').map(|line| line.trim_end_matches('\r'));
    let first = lines.next().unwrap_or_default();
    let solid = |line: &str| line.bytes().all(|b| b.is_ascii_graphic());
    let mut lines = lines.peekable();
    let mut same = solid(first);
    while let Some(line) = lines.next() {
        same &= solid(line) && if lines.peek().is_some() { line.len() == first.len() } else { line.len() <= first.len() };
    }
    same
}

/// [`walk_document`], where `binary` says that `value` is inside a binary part: its data stays, words don't.
fn walk_part(value: &mut Value, binary: bool, f: &mut dyn FnMut(&str) -> String) {
    let binary = binary || is_binary(value);
    match value {
        Value::String(s) if binary && is_data(s) => {}
        Value::String(s) => *s = f(s),
        Value::Array(items) => items.iter_mut().for_each(|v| walk_part(v, binary, f)),
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                match v {
                    Value::String(s) if is_opaque_key(k) && stays_opaque(k, s) => {}
                    v => walk_part(v, binary, f),
                }
            }
            let names: Vec<(String, String)> =
                map.keys().filter(|k| shape_name(k) != k.as_str()).map(|k| (k.clone(), f(k))).filter(|(k, new)| k != new).collect();
            if !names.is_empty() {
                rename_fields(map, names.into_iter().collect());
            }
        }
        _ => {}
    }
}

/// `map` with its fields renamed (old name, new name), in their order. None is lost: where the new name is taken, a number
/// tells them apart.
fn rename_fields(map: &mut serde_json::Map<String, Value>, mut names: std::collections::HashMap<String, String>) {
    let old = std::mem::take(map);
    let kept: std::collections::HashSet<String> = old.keys().filter(|k| !names.contains_key(*k)).cloned().collect();
    for (k, v) in old {
        let name = match names.remove(&k) {
            None => k,
            Some(new) => {
                let numbered = (2..).map(|n| format!("{new} ({n})"));
                std::iter::once(new.clone()).chain(numbered).find(|name| !kept.contains(name) && !map.contains_key(name)).expect("one is free")
            }
        };
        map.insert(name, v);
    }
}

/// Withhold a value of a shape AAM does not know (unknown content types,
/// roles, items and tools, §5). A list (an unknown role's content) is withheld
/// element by element, and only a *known* binary part in it is exempt; any
/// other value is withheld whole ([`withheld_shape`]): nothing nested in it is
/// exempt, whatever it looks like.
pub(crate) fn withhold_value(value: &mut Value, ctx: &mut RequestCtx) {
    match value {
        Value::Array(items) => {
            for item in items.iter_mut().filter(|item| !is_binary(item)) {
                withhold_whole(item, ctx);
            }
        }
        _ => withhold_whole(value, ctx),
    }
}

fn withhold_whole(value: &mut Value, ctx: &mut RequestCtx) {
    let Some(withheld) = withheld_shape(value) else {
        return;
    };
    if ctx.withholding(&value.to_string()) {
        *value = withheld;
    }
}

/// What an unknown value becomes: a string becomes the withheld
/// marker; an object keeps only its `type`, and only when that reads as an API
/// type name ([`shape_name`]), and loses everything else — values, nested
/// objects, ids, names and key names alike, since none of them can be told
/// from text or a token — for one `text` entry holding the marker. `None`:
/// nothing to withhold (an empty string, a number, or an object holding only
/// such a `type`).
pub(crate) fn withheld_shape(value: &Value) -> Option<Value> {
    match value {
        Value::String(s) if s.is_empty() => None,
        Value::String(_) => Some(Value::String(WITHHELD.into())),
        Value::Array(items) => {
            let out: Vec<Value> =
                items.iter().map(|v| withheld_shape(v).unwrap_or_else(|| v.clone())).collect();
            (out != *items).then_some(Value::Array(out))
        }
        Value::Object(map) => {
            let mut out = serde_json::Map::new();
            let mut dropped = false;
            for (k, v) in map {
                match v.as_str() {
                    Some(name) if k == "type" && shape_name(name) == name => {
                        out.insert(k.clone(), v.clone());
                    }
                    _ => dropped = true,
                }
            }
            dropped.then(|| {
                out.insert("text".into(), Value::String(WITHHELD.into()));
                Value::Object(out)
            })
        }
        _ => None,
    }
}

/// Every text-bearing string inside `value`, part of the model's call `id` in
/// history (§5), as the model wrote it ([`RequestCtx::history_call`]).
pub(crate) fn history_value(value: &mut Value, id: &str, ctx: &mut RequestCtx) {
    walk_text(value, &mut |s| ctx.history_call(id, s));
}

/// Forward-map every text-bearing string inside `value`, which is no call's ([`RequestCtx::passing`]).
pub(crate) fn passing_value(value: &mut Value, ctx: &mut RequestCtx) {
    walk_text(value, &mut |s| ctx.passing(s));
}

/// Whether a tool definition is identifiable as MCP: Claude Code names MCP
/// tools `mcp__<server>__<tool>` (any format), a Responses `{"type": "mcp"}`
/// tool is a provider-native MCP server entry, and an Anthropic
/// `{"type": "mcp_toolset"}` is the MCP connector's (its pinned `tools` carry
/// the server's descriptions). Chat and Responses function tools otherwise
/// carry no marker. Codex names an MCP server's tool namespace `mcp__<server>` (with or without a
/// trailing `__`), so a namespace counts by its name, and everything in it with it; ChatGPT apps'
/// namespaces (`codex_apps…`) count with or without the prefix. Codex's
/// `non_prefixed_mcp_tool_names` drops the prefix for other servers: those can't be told apart.
fn is_mcp_tool(tool: &Value) -> bool {
    let name = tool["name"].as_str().or_else(|| tool.pointer("/function/name").and_then(Value::as_str));
    matches!(tool["type"].as_str(), Some("mcp" | "mcp_toolset"))
        || name.is_some_and(|n| n.starts_with("mcp__") || (tool["type"] == "namespace" && openai_responses::is_codex_apps(n)))
}

/// Tool definitions (§5, `judge_tools`): for each judged tool, its
/// `description` and every parameter description in its schema (and an MCP
/// server's `server_description`) are judged as documents — censored, never
/// rejected; an injection signal there taints the session. Unjudged tools are
/// forwarded byte-identical.
pub(crate) fn judge_tool_definitions(tools: &mut Value, ctx: &mut RequestCtx) {
    let Value::Array(tools) = tools else {
        return;
    };
    for tool in tools {
        judge_tool_definition(tool, ctx);
    }
}

/// One tool definition — an entry of `tools`, or the definition an Anthropic
/// `tool_addition` block carries — judged per `judge_tools`.
pub(crate) fn judge_tool_definition(tool: &mut Value, ctx: &mut RequestCtx) {
    // A Responses tool namespace (Codex) that isn't itself MCP: each of its tools is judged on its
    // own, since one MCP tool may sit among built-in ones.
    if tool["type"] == "namespace" && !is_mcp_tool(tool) && ctx.judge_tools() == JudgeTools::Mcp {
        if let Some(Value::Array(tools)) = tool.get_mut("tools") {
            for t in tools {
                judge_tool_definition(t, ctx);
            }
        }
        return;
    }
    let judged = match ctx.judge_tools() {
        JudgeTools::All => true,
        JudgeTools::Mcp => is_mcp_tool(tool),
        JudgeTools::None => false,
    };
    if judged {
        judge_descriptions(tool, ctx);
    }
}

/// Every string under a `description` or `server_description` key. A property
/// that is itself *named* `description` holds an object and is walked into.
fn judge_descriptions(value: &mut Value, ctx: &mut RequestCtx) {
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                match v {
                    Value::String(s) if k == "description" || k == "server_description" => *s = ctx.context(s),
                    other => judge_descriptions(other, ctx),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|v| judge_descriptions(v, ctx)),
        _ => {}
    }
}

/// Quoted outside text on citations and annotations (§5), in any role:
/// `cited_text`, `document_title` and `title` strings are judged as documents;
/// locations, URLs and encrypted indexes are untouched.
pub(crate) fn judge_quoted(value: &mut Value, ctx: &mut RequestCtx) {
    match value {
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                match v {
                    Value::String(s) if matches!(k.as_str(), "cited_text" | "document_title" | "title") => {
                        *s = ctx.document(s)
                    }
                    other => judge_quoted(other, ctx),
                }
            }
        }
        Value::Array(items) => items.iter_mut().for_each(|v| judge_quoted(v, ctx)),
        _ => {}
    }
}

/// Other user-supplied request text (§5: OpenAI `prediction.content`,
/// Responses `prompt.variables`): a string, a text part, or a list of them is
/// judged with the user policy, never rejecting the request (only the newest
/// user turn can); binary parts are untouched, unknown parts with text withheld.
pub(crate) fn judge_user_supplied(value: &mut Value, ctx: &mut RequestCtx) {
    match value {
        Value::String(s) => *s = ctx.user_text(s, false),
        Value::Array(items) => items.iter_mut().for_each(|v| judge_user_supplied(v, ctx)),
        Value::Object(_) if is_binary(value) => {}
        Value::Object(map) if matches!(map.get("type").and_then(Value::as_str), Some("text" | "input_text")) => {
            if let Some(Value::String(t)) = map.get_mut("text") {
                *t = ctx.user_text(t, false);
            }
        }
        Value::Object(_) => withhold_value(value, ctx),
        _ => {}
    }
}

pub(crate) fn walk_text(value: &mut Value, f: &mut dyn FnMut(&str) -> String) {
    match value {
        Value::String(s) => *s = f(s),
        Value::Array(items) => items.iter_mut().for_each(|v| walk_text(v, f)),
        Value::Object(_) if is_binary(value) => {}
        Value::Object(map) => {
            for (k, v) in map.iter_mut() {
                if !is_opaque_key(k) {
                    walk_text(v, f);
                }
            }
        }
        _ => {}
    }
}

/// A string field, empty when there is none (a call's id).
pub(crate) fn text_of(value: &Value) -> String {
    value.as_str().unwrap_or_default().to_string()
}

pub(crate) fn restore_str(s: &mut String, dict: &Dict) {
    if dict.is_empty() {
        return;
    }
    let restored = dict.scan_replace(s);
    if restored != *s {
        *s = restored;
    }
}

/// One string of the model's call `id`, restored; `memory` then knows what the model wrote (§4.4).
pub(crate) fn restore_call_string(s: &str, id: &str, dict: &Dict, memory: Option<&ArgumentMemory>) -> String {
    let (restored, placed) = dict.scan_replace_noting(s);
    if let Some(memory) = memory {
        memory.remember(id, &restored, Written::Placed(placed));
    }
    restored
}

/// Tool-call arguments as a JSON value: restored inside every string and key.
pub(crate) fn restore_call(value: &mut Value, id: &str, dict: &Dict, memory: Option<&ArgumentMemory>) {
    if !dict.is_empty() || memory.is_some() {
        map_json_strings(value, &mut |s| restore_call_string(s, id, dict, memory));
    }
}

/// Tool-call arguments held as a JSON string: parse, restore inside strings
/// and keys, re-serialize. Unparseable arguments are left as they are — never
/// replaced textually inside JSON text (§4.5).
/// When `memory` is given, a changed string is remembered against the model's
/// original (§4.4: history goes back byte-identically).
pub(crate) fn restore_arguments(args: &mut String, id: &str, dict: &Dict, memory: Option<&ArgumentMemory>) {
    if args.is_empty() || (dict.is_empty() && memory.is_none()) {
        return;
    }
    let Ok(mut v) = serde_json::from_str::<Value>(args) else {
        if !dict.is_empty() {
            tracing::warn!("tool-call arguments are not valid JSON; passed through unrestored");
        }
        if let Some(memory) = memory {
            memory.remember(id, args, Written::Placed(Vec::new()));
        }
        return;
    };
    let mut names = std::collections::BTreeSet::new();
    map_json_strings(&mut v, &mut |s| {
        names.extend(dict.find_matches(s).into_iter().map(String::from));
        restore_call_string(s, id, dict, memory)
    });
    let (restored, written) = match names.is_empty() {
        true => (std::mem::take(args), Written::Placed(Vec::new())),
        false => (v.to_string(), Written::Text(std::mem::take(args).into(), names.into_iter().collect())),
    };
    if let Some(memory) = memory {
        memory.remember(id, &restored, written);
    }
    *args = restored;
}

#[cfg(test)]
mod tests {
    use super::*;

    /// `conformance/aam/restore_json.json` through tool-call arguments held as
    /// JSON text (§4: never a textual replace inside JSON text, where an
    /// escape such as `\n` glues a word character to a placeholder).
    #[test]
    fn restore_json_vectors_hold_for_arguments_held_as_text() {
        let path = std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../../conformance/aam/restore_json.json");
        let body: Value = serde_json::from_str(&std::fs::read_to_string(path).unwrap()).unwrap();
        for case in body["cases"].as_array().unwrap() {
            let name = case["name"].as_str().unwrap();
            let map = case["map"].as_object().unwrap().iter().map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string()));
            let dict = Dict::new(map);
            for mut args in [case["input"].to_string(), serde_json::to_string_pretty(&case["input"]).unwrap()] {
                restore_arguments(&mut args, "", &dict, None);
                assert_eq!(serde_json::from_str::<Value>(&args).unwrap(), case["expected"], "{name}");
            }
        }
    }
}
