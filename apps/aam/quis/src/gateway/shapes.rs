//! `quis gateway --record-shapes <dir>`, off by default: each
//! judged request's **shape only**, one JSON file per request, for turning
//! real client traffic into conformance vectors with synthetic text.
//!
//! A shape keeps documented key names, `role` values of the known roles,
//! array lengths (as arrays of shapes, at most [`MAX_ITEMS`] each) and string
//! *lengths*. A `type` value is kept only at a documented type position (a
//! content block, a source, `cache_control`, a citation, a tool, `tool_choice`,
//! `thinking`, a context-management edit, a tool change) and only when it is
//! one of the API's type names or a dated tool type (`name_YYYYMMDD`); in a
//! tool's `input_schema` only the JSON Schema types are kept. Nothing under
//! `input` or `metadata` is kept but structure and lengths, key names
//! included. Never a string value, and never an undocumented key name: key
//! names can carry text, so those are written as their length. Numbers and
//! booleans are written as their kind. `anthropic-beta` values are kept only
//! when they read as dated API capability names (`name-YYYY-MM-DD`); anything
//! else is its length.

use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};

use aam_core::Endpoint;
use axum::http::HeaderValue;
use serde_json::{json, Map, Value};

/// Key names from the Messages API reference (requests, content blocks,
/// tools, citations, caching, thinking, context management, output config)
/// and JSON Schema keywords used in tool input schemas.
const DOCUMENTED: &[&str] = &[
    // Request.
    "model", "messages", "max_tokens", "system", "metadata", "user_id", "stop_sequences", "stream",
    "temperature", "top_k", "top_p", "tools", "tool_choice", "thinking", "budget_tokens", "service_tier",
    "container", "mcp_servers", "context_management", "output_config", "effort", "format", "task_budget",
    "inference_geo", "display",
    // Messages and blocks.
    "role", "content", "type", "text", "source", "media_type", "data", "url", "file_id", "cache_control",
    "ttl", "citations", "id", "name", "input", "tool_use_id", "is_error", "signature", "title", "context",
    "tool", "definition", "clear_at", "encrypted_content", "tool_name", "server_name", "caller",
    // Citations.
    "cited_text", "document_index", "document_title", "start_char_index", "end_char_index",
    "start_page_number", "end_page_number", "start_block_index", "end_block_index", "search_result_index",
    "encrypted_index", "page_age", "enabled",
    // Tools.
    "description", "input_schema", "strict", "defer_loading", "allowed_callers", "input_examples",
    "max_uses", "allowed_domains", "blocked_domains", "user_location", "city", "region", "country",
    "timezone", "display_width_px", "display_height_px", "display_number", "disable_parallel_tool_use",
    "mcp_server_name", "default_config", "configs", "authorization_token", "tool_configuration",
    "allowed_tools",
    // Context management.
    "edits", "trigger", "keep", "clear_at_least", "clear_tool_inputs", "exclude_tools", "value",
    "pause_after_compaction", "instructions",
    // JSON Schema.
    "$schema", "$ref", "$defs", "definitions", "properties", "required", "items", "enum", "const",
    "default", "additionalProperties", "anyOf", "oneOf", "allOf", "not", "minimum", "maximum",
    "exclusiveMinimum", "exclusiveMaximum", "minLength", "maxLength", "pattern", "minItems", "maxItems",
    "uniqueItems", "examples", "nullable",
];

const ROLES: &[&str] = &["user", "assistant", "system"];

/// Items of one array recorded; the rest are counted.
pub const MAX_ITEMS: usize = 256;

/// `type` values the Messages API documents at the positions below.
const TYPE_NAMES: &[&str] = &[
    // Content blocks.
    "text", "image", "document", "search_result", "tool_use", "tool_result", "server_tool_use", "mcp_tool_use",
    "mcp_tool_result", "web_search_tool_result", "web_fetch_tool_result", "code_execution_tool_result",
    "bash_code_execution_tool_result", "text_editor_code_execution_tool_result", "tool_search_tool_result",
    "tool_search_tool_search_result", "tool_reference", "thinking", "redacted_thinking", "compaction",
    "container_upload", "tool_addition", "tool_removal", "web_search_result", "web_fetch_result",
    "web_search_tool_result_error", "web_fetch_tool_error", "code_execution_result", "bash_code_execution_result",
    "mcp_tool_listing",
    // Tool changes.
    "tool_definition", "mcp_tool_reference", "mcp_toolset_reference",
    // Sources.
    "base64", "url", "file", "content",
    // Caching, citations.
    "ephemeral", "char_location", "page_location", "content_block_location", "search_result_location",
    "web_search_result_location",
    // Tools, tool choice, thinking, servers.
    "custom", "mcp_toolset", "auto", "any", "tool", "none", "enabled", "disabled", "adaptive",
    // Context management and output format.
    "input_tokens", "tool_uses", "json_schema",
];

/// JSON Schema's own types, the only `type` values kept in an `input_schema`.
const SCHEMA_TYPES: &[&str] = &["string", "number", "integer", "boolean", "object", "array", "null"];

/// `name_YYYYMMDD`: a dated tool or edit type.
fn dated_type(v: &str) -> bool {
    let Some((name, date)) = v.rsplit_once('_') else {
        return false;
    };
    date.len() == 8
        && date.bytes().all(|b| b.is_ascii_digit())
        && !name.is_empty()
        && name.len() <= 40
        && name.bytes().all(|b| b.is_ascii_lowercase() || b == b'_')
}

/// What a position in the request is, for its `type` and its children.
#[derive(Clone, Copy, PartialEq)]
enum Pos {
    /// The request body.
    Body,
    /// A message: its `role` is kept.
    Message,
    /// An object whose `type` is a documented type position.
    Typed,
    /// A JSON Schema (`input_schema`, an output format's `schema`).
    Schema,
    /// A schema's `properties`: every key is a user's name.
    Properties,
    /// User- or model-written data (`input`, `metadata`): structure and lengths only.
    Opaque,
    /// Anything else: documented keys, no `type` value.
    Other,
}

/// The position of `key`'s value inside an object at `pos`.
fn child(pos: Pos, key: &str) -> Pos {
    match pos {
        Pos::Opaque => Pos::Opaque,
        Pos::Properties => Pos::Schema,
        Pos::Schema => match key {
            "properties" | "$defs" | "definitions" | "patternProperties" => Pos::Properties,
            "items" | "additionalProperties" | "anyOf" | "oneOf" | "allOf" | "not" => Pos::Schema,
            _ => Pos::Opaque,
        },
        _ => match key {
            "input" | "metadata" => Pos::Opaque,
            "input_schema" | "schema" => Pos::Schema,
            "messages" => Pos::Message,
            "content" | "system" | "tools" | "source" | "cache_control" | "citations" | "tool" | "definition"
            | "tool_choice" | "edits" | "trigger" | "keep" | "clear_at_least" | "format" | "mcp_servers" => Pos::Typed,
            "thinking" if pos == Pos::Body => Pos::Typed,
            _ => Pos::Other,
        },
    }
}

/// The shape of one JSON value (see the module docs).
pub fn shape(value: &Value) -> Value {
    shape_in(value, Pos::Body, None)
}

fn shape_in(value: &Value, pos: Pos, key: Option<&str>) -> Value {
    match value {
        Value::Null => Value::Null,
        Value::Bool(_) => json!("bool"),
        Value::Number(_) => json!("number"),
        Value::String(s) => {
            let keep = match (pos, key) {
                (Pos::Typed, Some("type")) => TYPE_NAMES.contains(&s.as_str()) || dated_type(s),
                (Pos::Schema, Some("type")) => SCHEMA_TYPES.contains(&s.as_str()),
                (Pos::Message, Some("role")) => ROLES.contains(&s.as_str()),
                _ => false,
            };
            if keep {
                json!(s)
            } else {
                json!(format!("str:{}", s.len()))
            }
        }
        Value::Array(items) => {
            // An array keeps its position (a list of blocks, of messages); a
            // schema's `type` may be a list of types.
            let item_key = if pos == Pos::Schema && key == Some("type") { key } else { None };
            let mut out: Vec<Value> = items.iter().take(MAX_ITEMS).map(|v| shape_in(v, pos, item_key)).collect();
            if items.len() > MAX_ITEMS {
                out.push(json!(format!("…+{}", items.len() - MAX_ITEMS)));
            }
            Value::Array(out)
        }
        Value::Object(map) => {
            let mut out = Map::new();
            for (k, v) in map {
                let named = !matches!(pos, Pos::Opaque | Pos::Properties) && DOCUMENTED.contains(&k.as_str());
                let mut name = if named { k.clone() } else { format!("#key:{}", k.len()) };
                let mut n = 1;
                while out.contains_key(&name) {
                    n += 1;
                    name = format!("#key:{}~{n}", k.len());
                }
                // A message's or block's own fields: `type`/`role` here, children by key.
                let value = match v {
                    Value::String(_) | Value::Array(_) if k == "type" || k == "role" => shape_in(v, pos, Some(k)),
                    _ => shape_in(v, child(pos, k), Some(k)),
                };
                out.insert(name, value);
            }
            Value::Object(out)
        }
    }
}

/// `anthropic-beta` values: dated capability names as they are, anything
/// else as its length.
pub fn beta_shape(header: Option<&HeaderValue>) -> Value {
    let Some(text) = header.and_then(|h| h.to_str().ok()) else {
        return Value::Null;
    };
    Value::Array(
        text.split(',')
            .map(str::trim)
            .filter(|v| !v.is_empty())
            .map(|v| if dated_name(v) { json!(v) } else { json!(format!("len:{}", v.len())) })
            .collect(),
    )
}

/// `words-YYYY-MM-DD`, lowercase ASCII, at most 64 bytes.
fn dated_name(v: &str) -> bool {
    if v.len() > 64 || v.len() < 12 {
        return false;
    }
    let (name, date) = v.split_at(v.len() - 10);
    let date_ok = date.bytes().enumerate().all(|(i, b)| if i == 4 || i == 7 { b == b'-' } else { b.is_ascii_digit() });
    let name_ok = name.ends_with('-')
        && name.len() > 1
        && name[..name.len() - 1]
            .split('-')
            .all(|w| !w.is_empty() && w.bytes().all(|b| b.is_ascii_lowercase() || b.is_ascii_digit()));
    date_ok && name_ok
}

/// Writes shapes to a private folder, one file per judged request.
pub struct Recorder {
    dir: PathBuf,
    /// Random per process, so two runs never collide.
    run: String,
    seq: AtomicU64,
    warned: AtomicBool,
    /// Files written per run at most ([`MAX_FILES`]); then recording stops, with one warning.
    max_files: u64,
}

/// Shape files one run writes at most.
pub const MAX_FILES: u64 = 10_000;

impl Recorder {
    /// `dir` is created mode 700 if missing; an existing one must be a
    /// folder of this user's that no one else can open.
    pub fn new(dir: &Path) -> Result<Self, String> {
        use std::os::unix::fs::MetadataExt;
        match std::fs::symlink_metadata(dir) {
            Ok(meta) => {
                if !meta.is_dir() {
                    return Err("--record-shapes must name a folder (not a symlink or a file)".into());
                }
                // SAFETY: geteuid has no preconditions.
                if meta.uid() != unsafe { libc::geteuid() } || meta.mode() & 0o077 != 0 {
                    return Err("--record-shapes folder must be yours and private (chmod 700)".into());
                }
            }
            Err(_) => {
                std::fs::create_dir_all(dir)
                    .map_err(|e| format!("--record-shapes folder cannot be created ({})", e.kind()))?;
                std::fs::set_permissions(dir, std::fs::Permissions::from_mode(0o700))
                    .map_err(|e| format!("--record-shapes folder cannot be made private ({})", e.kind()))?;
            }
        }
        let run = crate::server::new_token()
            .map_err(|e| format!("cannot name the recording ({})", e.kind()))?[..8]
            .to_string();
        Ok(Recorder {
            dir: dir.to_path_buf(),
            run,
            seq: AtomicU64::new(0),
            warned: AtomicBool::new(false),
            max_files: MAX_FILES,
        })
    }

    #[cfg(test)]
    fn with_max_files(mut self, n: u64) -> Self {
        self.max_files = n;
        self
    }

    /// Record one request's shape. A failed write is logged once and never
    /// fails the request.
    pub fn record(&self, endpoint: Endpoint, beta: Option<&HeaderValue>, body: &Value) {
        let n = self.seq.fetch_add(1, Ordering::Relaxed) + 1;
        if n > self.max_files {
            if n == self.max_files + 1 {
                tracing::warn!(target: "quis::gateway", files = self.max_files, "--record-shapes reached its file cap; no more shapes this run");
            }
            return;
        }
        let doc = json!({
            "endpoint": endpoint.name(),
            "anthropic_beta": beta_shape(beta),
            "body": shape(body),
        });
        let path = self.dir.join(format!("{}-{n:06}.json", self.run));
        let written = std::fs::OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&path)
            .and_then(|mut f| f.write_all(format!("{doc:#}\n").as_bytes()));
        if let Err(e) = written {
            if !self.warned.swap(true, Ordering::Relaxed) {
                tracing::warn!(target: "quis::gateway", kind = ?e.kind(), "a request shape could not be recorded");
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn shapes_keep_structure_and_no_text() {
        let body = json!({
            "model": "claude-CANARY-model",
            "max_tokens": 1024,
            "stream": true,
            "system": [{"type": "text", "text": "You are CANARY", "cache_control": {"type": "ephemeral"}}],
            "tools": [{"name": "mcp__CANARY__tool", "description": "d", "input_schema": {"type": "object",
                "properties": {"sk-test-CANARY-param": {"type": "string"}}}}],
            "messages": [
                {"role": "user", "content": "secret sk-test-CANARY-0123"},
                {"role": "CANARY-role", "content": [{"type": "CANARY_Type", "sk-test-CANARY-key": "v"}]},
                {"role": "assistant", "content": [{"type": "tool_use", "id": "toolu_CANARY", "name": "Bash",
                    "input": {"command": "echo CANARY", "description": "x"}}]},
            ],
            "metadata": {"user_id": "jane@example.com"},
        });
        let s = shape(&body);
        let text = s.to_string();
        assert!(!text.contains("CANARY") && !text.contains("example.com") && !text.contains("Bash"), "{text}");
        assert_eq!(s["model"], "str:19");
        assert_eq!(s["max_tokens"], "number");
        assert_eq!(s["stream"], "bool");
        assert_eq!(s["system"][0]["type"], "text");
        assert_eq!(s["system"][0]["cache_control"]["type"], "ephemeral");
        assert_eq!(s["messages"][0]["role"], "user");
        assert_eq!(s["messages"][0]["content"], "str:26");
        assert_eq!(s["messages"][1]["role"], "str:11");
        assert_eq!(s["messages"][1]["content"][0]["type"], "str:11", "a type that is not an API name");
        assert_eq!(s["messages"][1]["content"][0]["#key:18"], "str:1");
        assert_eq!(s["messages"][2]["content"][0]["type"], "tool_use");
        assert_eq!(s["tools"][0]["input_schema"]["properties"]["#key:20"]["type"], "string");
        assert_eq!(s["messages"].as_array().unwrap().len(), 3);
    }

    /// A `type` key's value is kept only at a documented type position and
    /// only from the API's vocabulary: never inside tool input, metadata or
    /// any other value a user or model writes.
    #[test]
    fn type_values_are_kept_only_at_documented_positions() {
        let body = json!({
            "model": "m",
            "metadata": {"user_id": "u", "type": "metadata_canary_value"},
            "tools": [{"name": "file_case", "description": "d", "input_schema": {"type": "object",
                "properties": {"kind": {"type": "schema_canary_value", "enum": ["enum_canary_value"]},
                    "n": {"type": "integer"}, "tags": {"type": ["array", "null"]}}}},
                {"type": "bash_20250124", "name": "bash"}, {"type": "tool_canary_value", "name": "x"}],
            "tool_choice": {"type": "auto"},
            "thinking": {"type": "adaptive"},
            "context_management": {"edits": [{"type": "clear_tool_uses_20250919", "trigger": {"type": "input_tokens", "value": 1}}]},
            "messages": [
                {"role": "user", "content": [{"type": "text", "text": "hi", "cache_control": {"type": "ephemeral"}},
                    {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "AAAA"}}]},
                {"role": "assistant", "content": [{"type": "tool_use", "id": "t1", "name": "file_case",
                    "input": {"type": "project_bluebird_merger", "metadata": {"type": "jane_doe_diagnosis_hiv"},
                        "nested": [{"type": "text"}]}}]},
                {"role": "user", "content": [{"type": "tool_result", "tool_use_id": "t1",
                    "content": [{"type": "text", "text": "ok"}, {"type": "result_canary_value", "x": {"type": "deep_canary_value"}}]}]},
                {"role": "system", "content": [{"type": "tool_addition", "tool": {"type": "tool_definition",
                    "definition": {"name": "mcp__s__t", "input_schema": {"type": "object"}}}}]},
            ],
        });
        let text = shape(&body).to_string();
        for leak in [
            "project_bluebird_merger", "jane_doe_diagnosis_hiv", "metadata_canary_value", "schema_canary_value",
            "enum_canary_value", "tool_canary_value", "result_canary_value", "deep_canary_value",
        ] {
            assert!(!text.contains(leak), "{leak} in {text}");
        }
        let s = shape(&body);
        assert_eq!(s["tools"][0]["input_schema"]["type"], "object");
        assert_eq!(s["tools"][0]["input_schema"]["properties"]["#key:4"]["type"], "str:19");
        assert_eq!(s["tools"][0]["input_schema"]["properties"]["#key:1"]["type"], "integer");
        assert_eq!(s["tools"][0]["input_schema"]["properties"]["#key:4~2"]["type"], json!(["array", "null"]));
        assert_eq!(s["tools"][1]["type"], "bash_20250124");
        assert_eq!(s["tool_choice"]["type"], "auto");
        assert_eq!(s["thinking"]["type"], "adaptive");
        assert_eq!(s["context_management"]["edits"][0]["type"], "clear_tool_uses_20250919");
        assert_eq!(s["context_management"]["edits"][0]["trigger"]["type"], "input_tokens");
        assert_eq!(s["messages"][0]["content"][0]["cache_control"]["type"], "ephemeral");
        assert_eq!(s["messages"][0]["content"][1]["source"]["type"], "base64");
        assert_eq!(s["messages"][1]["content"][0]["type"], "tool_use");
        let input = &s["messages"][1]["content"][0]["input"];
        assert_eq!(input["#key:4"], "str:23", "input: names and values are lengths");
        assert_eq!(input["#key:8"]["#key:4"], "str:22");
        assert_eq!(input["#key:6"][0]["#key:4"], "str:4", "not even an API type name is kept under input");
        assert_eq!(s["messages"][2]["content"][0]["content"][0]["type"], "text");
        assert_eq!(s["messages"][3]["content"][0]["tool"]["type"], "tool_definition");
        assert_eq!(s["messages"][3]["content"][0]["tool"]["definition"]["input_schema"]["type"], "object");
    }

    #[test]
    fn long_arrays_are_capped() {
        let items: Vec<Value> = (0..5000).map(|_| json!({})).collect();
        let s = shape(&json!({"messages": items}));
        let arr = s["messages"].as_array().unwrap();
        assert_eq!(arr.len(), MAX_ITEMS + 1);
        assert_eq!(arr[MAX_ITEMS], format!("…+{}", 5000 - MAX_ITEMS));
    }

    #[test]
    fn colliding_undocumented_keys_are_all_kept() {
        let s = shape(&json!({"abc": 1, "xyz": 2}));
        assert_eq!(s.as_object().unwrap().len(), 2);
    }

    #[test]
    fn beta_values() {
        let h = HeaderValue::from_static("context-1m-2025-08-07, interleaved-thinking-2025-05-14,CANARY-x, sk-test-CANARY");
        assert_eq!(
            beta_shape(Some(&h)),
            json!(["context-1m-2025-08-07", "interleaved-thinking-2025-05-14", "len:8", "len:14"])
        );
        assert_eq!(beta_shape(None), Value::Null);
    }

    #[test]
    fn the_recorder_writes_private_files() {
        let dir = tempfile::tempdir().unwrap();
        let out = dir.path().join("shapes");
        let r = Recorder::new(&out).unwrap();
        r.record(Endpoint::AnthropicMessages, None, &json!({"messages": [{"role": "user", "content": "CANARY"}]}));
        let files: Vec<_> = std::fs::read_dir(&out).unwrap().map(|e| e.unwrap().path()).collect();
        assert_eq!(files.len(), 1);
        use std::os::unix::fs::MetadataExt;
        assert_eq!(std::fs::metadata(&files[0]).unwrap().mode() & 0o777, 0o600);
        assert_eq!(std::fs::metadata(&out).unwrap().mode() & 0o777, 0o700);
        let text = std::fs::read_to_string(&files[0]).unwrap();
        assert!(!text.contains("CANARY") && text.contains("str:6"), "{text}");
        // The file cap.
        let capped = Recorder::new(&out).unwrap().with_max_files(2);
        for _ in 0..5 {
            capped.record(Endpoint::AnthropicMessages, None, &json!({}));
        }
        assert_eq!(std::fs::read_dir(&out).unwrap().count(), 1 + 2);
        std::fs::set_permissions(&out, std::fs::Permissions::from_mode(0o755)).unwrap();
        assert!(Recorder::new(&out).is_err());
    }
}
