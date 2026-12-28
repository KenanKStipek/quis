//! What the gateway refuses or rewrites beyond routing: provider-executed
//! tools, subscription markers, and the credential headers that must never
//! reach the upstream.

use axum::http::{header, HeaderMap, HeaderName, HeaderValue};
use serde_json::Value;

use super::config::{Credential, Secret};

/// Client-executed tool families the Messages API defines (the tool
/// reference, read 2026-10-07): the client runs them, so their results come
/// back as ordinary `tool_result`s, which quis judges. Accepted with a date,
/// `<family>_YYYYMMDD`, so a new version of a known client tool passes.
const CLIENT_TOOL_FAMILIES: &[&str] = &["bash", "text_editor", "computer", "computer_toolset", "memory", "browser_toolset"];

/// The tool search tools: server-executed, but their results are only
/// `tool_reference`s to tools the request itself declared — no outside text.
const TOOL_SEARCH: &[&str] = &["tool_search_tool_regex", "tool_search_tool_bm25"];

/// `<name>_YYYYMMDD` with `name` one of `names`.
fn dated(kind: &str, names: &[&str]) -> bool {
    kind.rsplit_once('_').is_some_and(|(name, date)| {
        names.contains(&name) && date.len() == 8 && date.bytes().all(|b| b.is_ascii_digit())
    })
}

/// Fail closed: a tool is accepted when it has no `type` or `custom` (the
/// caller's own), is a dated client-executed tool, or is tool search. Any
/// other `type` — a provider-executed tool, an undated alias, a type quis does
/// not know yet — is refused: its results could reach the model unjudged.
fn accepted_tool(tool: &Value) -> Result<(), String> {
    let kind = match tool.get("type") {
        None | Some(Value::Null) => return Ok(()),
        Some(Value::String(k)) => k.as_str(),
        Some(_) => return Err("(unnamed)".into()),
    };
    let ok = kind == "custom"
        || dated(kind, CLIENT_TOOL_FAMILIES)
        || TOOL_SEARCH.contains(&kind)
        || dated(kind, TOOL_SEARCH);
    if ok {
        Ok(())
    } else {
        Err(kind.to_string())
    }
}

/// The first tool a request declares that quis does not accept (see
/// [`accepted_tool`]), by its type: in `tools`, a top-level `mcp_servers` (the
/// API's MCP connector), or a definition carried mid-conversation by a
/// `tool_addition` block in any message.
pub fn server_tool(body: &Value) -> Option<String> {
    let refused = |tool: &Value| accepted_tool(tool).err();
    if let Some(found) = body["tools"].as_array().and_then(|tools| tools.iter().find_map(refused)) {
        return Some(found);
    }
    if body.get("mcp_servers").is_some_and(|s| !s.is_null()) {
        return Some("mcp_servers".into());
    }
    for message in body["messages"].as_array().into_iter().flatten() {
        for block in message["content"].as_array().into_iter().flatten() {
            if block["type"] == "tool_addition" {
                if let Some(found) = block["tool"].get("definition").and_then(refused) {
                    return Some(found);
                }
            }
        }
    }
    None
}

const FIX: &str = "Fix: turn the tool off in the client (Claude Desktop: disabledBuiltinTools, or use the app's \
    built-in websearch server, whose results the gateway judges); for a client-executed tool type this quis \
    does not know yet, update quis; or set policy.server_tools: allow in the gateway config.";

/// The 400 for a refused tool. For a tool type the wording carries
/// `Input tag '<type>'`, which Claude Code reads as "this tool type is not
/// supported here" and retries without it (the advisor falls back cleanly).
pub fn server_tool_message(kind: &str) -> String {
    if kind == "mcp_servers" {
        return format!(
            "mcp_servers (the API's MCP connector) is not accepted by this quis gateway: the provider calls \
             those servers, so their results would reach the model unjudged. {FIX}"
        );
    }
    let shown = if kind.bytes().all(|b| b.is_ascii_alphanumeric() || b == b'_') && kind.len() <= 64 {
        kind
    } else {
        "(unnamed)"
    };
    format!(
        "Input tag '{shown}' found using 'type' is not accepted by this quis gateway: only custom tools and \
         client-executed tool types are, because a provider-executed tool's results would reach the model \
         unjudged. {FIX}"
    )
}

/// Whether `anthropic-beta` carries one of `markers` (case-insensitive,
/// comma-separated values).
pub fn has_subscription_marker(headers: &HeaderMap, markers: &[String]) -> bool {
    if markers.is_empty() {
        return false;
    }
    headers
        .get_all("anthropic-beta")
        .iter()
        .filter_map(|v| v.to_str().ok())
        .flat_map(|v| v.split(','))
        .map(|v| v.trim().to_ascii_lowercase())
        .any(|v| markers.contains(&v))
}

pub const SUBSCRIPTION_REFUSAL: &str = "quis gateway does not relay Claude subscription logins";

/// Words that mark a header name as a credential, whatever its prefix.
const SECRET_WORDS: &[&str] = &["key", "token", "secret", "auth", "cookie", "password"];

/// The built-in client-header allowlist (the gateway protocol page's
/// "forward as open lists" for `anthropic-*`; Claude Code's own
/// `x-claude-code-*`, which carry no prompt text; SDK metadata). A name that
/// reads as a credential is never forwarded, whatever its prefix. Everything
/// else — other credentials, identity, client address, tracing, browser and
/// transport headers — is dropped.
pub fn forwardable(name: &str) -> bool {
    let prefixed = ["anthropic-", "x-claude-code-", "x-stainless-"].iter().any(|p| name.starts_with(p));
    (prefixed && !SECRET_WORDS.iter().any(|w| name.contains(w)))
        || matches!(name, "content-type" | "accept" | "user-agent" | "x-app")
}

/// What the upstream gets of a client's headers.
pub struct HeaderPolicy<'a> {
    /// The org's credential; `None` with `forward_client_credential`.
    pub credential: Option<&'a Credential>,
    /// Exact client header names forwarded on top of the allowlist.
    pub forward: &'a [String],
    /// Static headers from the config, set on every request.
    pub set: &'a [(String, Secret)],
}

fn sensitive(value: &str) -> Option<HeaderValue> {
    let mut v = HeaderValue::from_str(value).ok()?;
    v.set_sensitive(true);
    Some(v)
}

impl HeaderPolicy<'_> {
    /// The client's headers as the upstream gets them: the allowlist and the
    /// admin's names; then the static headers; then the credential — the
    /// org's, or (`forward_client_credential`) the one the client presented,
    /// `authorization` before `x-api-key`, never both.
    pub fn apply(&self, incoming: &HeaderMap) -> HeaderMap {
        let mut out = HeaderMap::with_capacity(incoming.len());
        for (name, value) in incoming {
            let n = name.as_str();
            if forwardable(n) || self.forward.iter().any(|f| f == n) {
                out.append(name.clone(), value.clone());
            }
        }
        for (name, value) in self.set {
            if let (Ok(name), Some(v)) = (HeaderName::from_bytes(name.as_bytes()), sensitive(value.expose())) {
                out.insert(name, v);
            }
        }
        match self.credential {
            Some(Credential::ApiKey(key)) => {
                if let Some(v) = sensitive(key.expose()) {
                    out.insert(HeaderName::from_static("x-api-key"), v);
                }
            }
            Some(Credential::Bearer(token)) => {
                if let Some(v) = sensitive(&format!("Bearer {}", token.expose())) {
                    out.insert(header::AUTHORIZATION, v);
                }
            }
            None => {
                let presented = [header::AUTHORIZATION, HeaderName::from_static("x-api-key")]
                    .into_iter()
                    .find_map(|n| incoming.get(&n).map(|v| (n, v.clone())));
                if let Some((name, mut value)) = presented {
                    value.set_sensitive(true);
                    out.insert(name, value);
                }
            }
        }
        out
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::gateway::config::Secret;
    use serde_json::json;

    #[test]
    fn server_tools_wherever_they_are_declared() {
        for (body, want) in [
            (json!({"tools": [{"name": "bash", "input_schema": {}}, {"type": "web_search_20250305", "name": "web_search"}]}), Some("web_search_20250305")),
            (json!({"tools": [{"type": "web_fetch_20250910", "name": "web_fetch"}]}), Some("web_fetch_20250910")),
            (json!({"tools": [{"type": "code_execution_20250825", "name": "c"}]}), Some("code_execution_20250825")),
            (json!({"tools": [{"type": "advisor_20260301", "name": "advisor"}]}), Some("advisor_20260301")),
            (json!({"tools": [{"type": "mcp_toolset", "mcp_server_name": "s"}]}), Some("mcp_toolset")),
            (json!({"mcp_servers": [{"type": "url", "url": "https://mcp.example.com", "name": "x"}]}), Some("mcp_servers")),
            (json!({"messages": [{"role": "system", "content": [{"type": "tool_addition", "tool": {"type": "tool_definition",
                "definition": {"type": "web_search_20250305", "name": "web_search"}}}]}]}), Some("web_search_20250305")),
            (json!({"messages": [{"role": "user", "content": [{"type": "tool_addition", "tool": {"type": "tool_definition",
                "definition": {"type": "code_execution_20250825", "name": "c"}}}]}]}), Some("code_execution_20250825")),
            // Client tools, references and tool search pass.
            (json!({"tools": [{"name": "mcp__s__t", "input_schema": {}}, {"type": "bash_20250124", "name": "bash"},
                {"type": "text_editor_20250728", "name": "e"}, {"type": "tool_search_tool_regex_20251119", "name": "ts"}],
                "messages": [{"role": "system", "content": [{"type": "tool_addition", "tool": {"type": "tool_definition",
                "definition": {"name": "mcp__s__u", "input_schema": {}}}}, {"type": "tool_removal", "tool": {"type": "tool_reference", "name": "web_search"}}]}]}), None),
            (json!({"mcp_servers": null}), None),
        ] {
            assert_eq!(server_tool(&body).as_deref(), want, "{body}");
        }
        let m = server_tool_message("advisor_20260301");
        assert!(m.contains("Input tag 'advisor_20260301'"), "{m}");
        assert!(server_tool_message("web_search_CANARY sk-x").contains("'(unnamed)'"));
    }

    /// Fail closed: only custom tools and the documented client-executed tool
    /// types pass; any other `type` — a new server tool, an undated alias, a
    /// type quis has never heard of — is refused, in `tools` and in
    /// `tool_addition` definitions alike.
    #[test]
    fn only_client_executed_tool_types_pass() {
        for kind in [
            "custom", "bash_20250124", "text_editor_20250728", "text_editor_20250124", "computer_20251124",
            "computer_20250124", "computer_toolset_20260801", "browser_toolset_20260801", "memory_20250818",
            "bash_20270101", "tool_search_tool_regex_20251119", "tool_search_tool_bm25_20251119",
            "tool_search_tool_regex", "tool_search_tool_bm25",
        ] {
            let body = json!({"tools": [{"type": kind, "name": "t"}]});
            assert_eq!(server_tool(&body), None, "{kind}");
        }
        for (tool, want) in [
            (json!({"type": "web_search", "name": "web_search"}), "web_search"),
            (json!({"type": "image_generation_20270101", "name": "x"}), "image_generation_20270101"),
            (json!({"type": "web_search_20260318", "name": "x"}), "web_search_20260318"),
            (json!({"type": "computer_server", "name": "x"}), "computer_server"),
            (json!({"type": "bash", "name": "x"}), "bash"),
            (json!({"type": "bash_2025", "name": "x"}), "bash_2025"),
            (json!({"type": 5, "name": "x"}), "(unnamed)"),
        ] {
            let body = json!({"tools": [{"name": "Read", "input_schema": {}}, tool.clone()]});
            assert_eq!(server_tool(&body).as_deref(), Some(want), "{tool}");
            let added = json!({"messages": [{"role": "system", "content": [{"type": "tool_addition",
                "tool": {"type": "tool_definition", "definition": tool.clone()}}]}]});
            assert_eq!(server_tool(&added).as_deref(), Some(want), "tool_addition {tool}");
        }
        let m = server_tool_message("image_generation_20270101");
        assert!(m.contains("Input tag 'image_generation_20270101'") && m.contains("update quis"), "{m}");
        let m = server_tool_message("mcp_servers");
        assert!(m.contains("mcp_servers") && !m.contains("Input tag"), "{m}");
    }

    #[test]
    fn markers_are_matched_per_value() {
        let mut h = HeaderMap::new();
        h.append("anthropic-beta", HeaderValue::from_static("context-1m-2025-08-07, Example-Login-2026-01-01"));
        assert!(!has_subscription_marker(&h, &[]));
        assert!(has_subscription_marker(&h, &["example-login-2026-01-01".into()]));
        assert!(!has_subscription_marker(&h, &["example-login".into()]));
    }

    #[test]
    fn only_the_allowlist_goes_upstream() {
        let mut h = HeaderMap::new();
        for (k, v) in [
            ("authorization", "Bearer sk-test-CANARY-client-bearer"),
            ("x-api-key", "sk-test-CANARY-client-key"),
            ("cookie", "session=CANARY"),
            ("proxy-authorization", "Basic CANARY"),
            ("x-claude-gateway-user-id", "CANARY-sub"),
            ("x-litellm-end-user-id", "jane@example.com"),
            ("api-key", "CANARY-azure"),
            ("baggage", "user.email=jane@example.com"),
            ("x-forwarded-for", "10.9.8.7"),
            ("anthropic-api-key", "CANARY-named"),
            ("x-stainless-retry-token", "CANARY-retry"),
            ("anthropic-version", "2023-06-01"),
            ("anthropic-beta", "context-1m-2025-08-07"),
            ("x-claude-code-session-id", "s-1"),
            ("x-stainless-lang", "js"),
            ("x-tenant-id", "t-1"),
        ] {
            h.append(k, HeaderValue::from_static(v));
        }
        let org = Credential::ApiKey(Secret::new("sk-test-org-key"));
        let set = vec![("x-route".to_string(), Secret::new("route-1"))];
        let policy = HeaderPolicy {
            credential: Some(&org),
            forward: &["x-tenant-id".to_string()],
            set: &set,
        };
        let out = policy.apply(&h);
        let mut names: Vec<&str> = out.keys().map(|k| k.as_str()).collect();
        names.sort_unstable();
        assert_eq!(
            names,
            ["anthropic-beta", "anthropic-version", "x-api-key", "x-claude-code-session-id", "x-route", "x-stainless-lang", "x-tenant-id"]
        );
        assert_eq!(out["x-api-key"], "sk-test-org-key");
        assert_eq!(out["x-route"], "route-1");

        let bearer = Credential::Bearer(Secret::new("org-bearer"));
        let out = HeaderPolicy { credential: Some(&bearer), forward: &[], set: &[] }.apply(&h);
        assert_eq!(out["authorization"], "Bearer org-bearer");
        assert!(out.get("x-api-key").is_none() && out.get("x-tenant-id").is_none());

        // forward_client_credential: the one credential the caller presented, nothing else of theirs.
        let out = HeaderPolicy { credential: None, forward: &[], set: &[] }.apply(&h);
        assert_eq!(out["authorization"], "Bearer sk-test-CANARY-client-bearer");
        assert!(out.get("x-api-key").is_none() && out.get("cookie").is_none() && out.get("api-key").is_none());
    }
}
