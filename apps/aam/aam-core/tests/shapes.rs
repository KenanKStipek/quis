//! docs/aam-plugin.md §5: every text-bearing shape is judged or withheld —
//! nothing reaches the model unjudged. Nested documents and search results in
//! tool results, assistant-role server-tool results, MCP outputs, unknown block
//! types, part types, item types and roles. Binary stays untouched.

mod common;

use aam_core::pipeline::WITHHELD;
use aam_core::providers::transform_request;
use aam_core::{Endpoint, Outcome, Pipeline};
use common::*;
use serde_json::{json, Value};

fn forward(endpoint: Endpoint, body: &mut Value, p: &Pipeline) {
    match transform_request(endpoint, body, p) {
        Outcome::Forward { .. } => {}
        Outcome::Reject { signals } => panic!("unexpected reject: {signals:?}"),
    }
}

/// The text a document segment with the canary and the injection becomes.
const JUDGED: &str = "doc SECRET_1 [REDACTED]";

fn doc() -> String {
    format!("doc {CANARY} {INJECTION}")
}

fn assert_nothing_raw(body: &Value) {
    let s = body.to_string();
    assert!(!s.contains(CANARY), "the canary went out raw: {s}");
    assert!(!s.contains(INJECTION), "the injection went out unjudged: {s}");
}

#[test]
fn anthropic_tool_result_nested_documents_and_search_results_are_judged() {
    let p = pipeline();
    let mut body = json!({"model": "m", "messages": [{"role": "user", "content": [
        {"type": "tool_result", "tool_use_id": "t1", "content": [
            {"type": "text", "text": doc()},
            {"type": "document", "title": doc(), "context": doc(),
                "source": {"type": "text", "media_type": "text/plain", "data": doc()}},
            {"type": "document", "source": {"type": "content", "content": [{"type": "text", "text": doc()}]}},
            {"type": "search_result", "source": "https://example.com/r", "title": doc(),
                "content": [{"type": "text", "text": doc()}]},
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBORw0KGgo="}},
            {"type": "document", "source": {"type": "base64", "media_type": "application/pdf", "data": "JVBERi0x"}},
        ]},
        {"type": "text", "text": "summarize"}]}]});
    forward(Endpoint::AnthropicMessages, &mut body, &p);
    let parts = &body["messages"][0]["content"][0]["content"];
    assert_eq!(parts[0]["text"], JUDGED);
    assert_eq!(parts[1]["title"], JUDGED);
    assert_eq!(parts[1]["context"], JUDGED);
    assert_eq!(parts[1]["source"]["data"], JUDGED);
    assert_eq!(parts[1]["source"]["media_type"], "text/plain");
    assert_eq!(parts[2]["source"]["content"][0]["text"], JUDGED);
    assert_eq!(parts[3]["title"], JUDGED);
    assert_eq!(parts[3]["content"][0]["text"], JUDGED);
    assert_eq!(parts[4]["source"]["data"], "iVBORw0KGgo=");
    assert_eq!(parts[5]["source"]["data"], "JVBERi0x");
    assert_eq!(body["messages"][0]["content"][0]["tool_use_id"], "t1");
    assert_nothing_raw(&body);
}

#[test]
fn anthropic_assistant_role_server_tool_results_are_judged_as_documents() {
    let p = pipeline();
    let mut body = json!({"model": "m", "messages": [
        {"role": "user", "content": "fetch it"},
        {"role": "assistant", "content": [
            {"type": "server_tool_use", "id": "srv_1", "name": "web_fetch", "input": {"url": "https://example.com"}},
            {"type": "web_fetch_tool_result", "tool_use_id": "srv_1", "content": {
                "type": "web_fetch_result", "url": "https://example.com", "retrieved_at": "2026-10-03",
                "content": {"type": "document", "source": {"type": "text", "media_type": "text/plain", "data": doc()},
                    "title": doc()}}},
            {"type": "mcp_tool_use", "id": "mcp_1", "name": "search", "server_name": "s", "input": {"q": "x"}},
            {"type": "mcp_tool_result", "tool_use_id": "mcp_1", "is_error": false,
                "content": [{"type": "text", "text": doc()}]},
            {"type": "web_search_tool_result", "tool_use_id": "srv_2", "content": [
                {"type": "web_search_result", "url": "https://example.com", "title": doc(),
                    "encrypted_content": "EqAB-opaque", "page_age": "1 day"}]},
            {"type": "code_execution_tool_result", "tool_use_id": "srv_3", "content": {
                "type": "code_execution_result", "stdout": doc(), "stderr": "", "return_code": 0, "content": []}},
        ]},
        {"role": "user", "content": "thanks"}]});
    forward(Endpoint::AnthropicMessages, &mut body, &p);
    let blocks = &body["messages"][1]["content"];
    assert_eq!(blocks[1]["content"]["content"]["source"]["data"], JUDGED);
    assert_eq!(blocks[1]["content"]["content"]["title"], JUDGED);
    assert_eq!(blocks[1]["content"]["url"], "https://example.com");
    assert_eq!(blocks[3]["content"][0]["text"], JUDGED);
    assert_eq!(blocks[4]["content"][0]["title"], JUDGED);
    // Encrypted content must survive byte for byte.
    assert_eq!(blocks[4]["content"][0]["encrypted_content"], "EqAB-opaque");
    assert_eq!(blocks[5]["content"]["stdout"], JUDGED);
    assert_nothing_raw(&body);
}

#[test]
fn anthropic_unknown_blocks_and_roles_are_withheld_whole_known_binary_untouched() {
    let p = pipeline();
    let mut body = json!({"model": "m", "messages": [
        {"role": "narrator", "content": doc()},
        {"role": "user", "content": [
            {"type": "future_block", "id": "fb_1", "body": doc(), "meta": {"note": doc()}},
            {"type": "future_binary", "source": {"type": "base64", "media_type": "audio/wav", "data": "UklGRg=="}},
            {"type": "future_marker", "id": "only_ids"},
            {"type": "image", "source": {"type": "base64", "media_type": "image/png", "data": "iVBORw0KGgo="}},
            {"type": "text", "text": "go"}]}]});
    forward(Endpoint::AnthropicMessages, &mut body, &p);
    let m = &body["messages"];
    assert_eq!(m[0]["content"], WITHHELD);
    let blocks = &m[1]["content"];
    // Withheld whole: only a type that reads as one survives —
    // not ids, not a source that merely looks binary inside an unknown block.
    assert_eq!(blocks[0], json!({"type": "future_block", "text": WITHHELD}));
    assert_eq!(blocks[1], json!({"type": "future_binary", "text": WITHHELD}));
    assert_eq!(blocks[2], json!({"type": "future_marker", "text": WITHHELD}));
    // A known binary part is untouched.
    assert_eq!(blocks[3]["source"]["data"], "iVBORw0KGgo=");
    assert_eq!(blocks[4]["text"], "go");
    assert_nothing_raw(&body);
    assert_eq!(p.stats().withheld, 4, "each distinct withheld value once");
}

#[test]
fn openai_chat_unknown_roles_and_parts_are_withheld() {
    let p = pipeline();
    let mut body = json!({"model": "g", "messages": [
        {"role": "critic", "content": doc()},
        {"role": "critic", "content": [{"type": "text", "text": doc()}]},
        {"role": "tool", "tool_call_id": "c1", "content": [{"type": "text", "text": doc()}]},
        {"role": "user", "content": [
            {"type": "future_part", "words": doc()},
            {"type": "image_url", "image_url": {"url": "data:image/png;base64,AAAA"}},
            {"type": "input_audio", "input_audio": {"data": "UklGRg==", "format": "wav"}},
            {"type": "file", "file": {"file_data": "JVBERi0x", "filename": "a.pdf"}},
            {"type": "text", "text": "go"}]}]});
    forward(Endpoint::OpenAiChat, &mut body, &p);
    let m = &body["messages"];
    assert_eq!(m[0]["content"], WITHHELD);
    assert_eq!(m[1]["content"][0]["text"], WITHHELD);
    assert_eq!(m[2]["content"][0]["text"], JUDGED);
    assert_eq!(m[3]["content"][0], json!({"type": "future_part", "text": WITHHELD}));
    assert_eq!(m[3]["content"][1]["image_url"]["url"], "data:image/png;base64,AAAA");
    assert_eq!(m[3]["content"][2]["input_audio"]["data"], "UklGRg==");
    assert_eq!(m[3]["content"][3]["file"]["file_data"], "JVBERi0x");
    assert_eq!(m[3]["content"][4]["text"], "go");
    assert_nothing_raw(&body);
}

#[test]
fn openai_responses_mcp_and_hosted_tool_outputs_are_judged() {
    let p = pipeline();
    let mut body = json!({"model": "o", "input": [
        {"role": "user", "content": "look it up"},
        {"type": "mcp_list_tools", "id": "ml_1", "server_label": "s", "tools": [
            {"name": "search", "description": doc(), "input_schema": {"type": "object"}}]},
        {"type": "mcp_call", "id": "mc_1", "server_label": "s", "name": "search",
            "arguments": format!("{{\"q\":\"{CANARY}\"}}"), "output": doc(), "error": doc()},
        {"type": "function_call_output", "call_id": "c1", "output": [
            {"type": "input_text", "text": doc()},
            {"type": "input_image", "image_url": "data:image/png;base64,AAAA"}]},
        {"type": "file_search_call", "id": "fs_1", "status": "completed", "queries": ["where"],
            "results": [{"file_id": "f1", "filename": "a.txt", "text": doc()}]},
        {"type": "code_interpreter_call", "id": "ci_1", "code": "print(1)", "container_id": "cn",
            "outputs": [{"type": "logs", "logs": doc()}]},
        {"type": "computer_call_output", "call_id": "cc", "output": {"type": "computer_screenshot",
            "image_url": "data:image/png;base64,BBBB"}},
        {"type": "reasoning", "id": "rs_1", "encrypted_content": "gAAA-opaque", "summary": [
            {"type": "summary_text", "text": "the model's own summary"}]},
        {"role": "user", "content": "and?"}]});
    forward(Endpoint::OpenAiResponses, &mut body, &p);
    let input = &body["input"];
    assert_eq!(input[1]["tools"][0]["description"], JUDGED);
    let args: Value = serde_json::from_str(input[2]["arguments"].as_str().unwrap()).unwrap();
    assert_eq!(args["q"], "SECRET_1", "the model's arguments are forward-mapped history");
    assert_eq!(input[2]["output"], JUDGED);
    assert_eq!(input[2]["error"], JUDGED);
    assert_eq!(input[3]["output"][0]["text"], JUDGED);
    assert_eq!(input[3]["output"][1]["image_url"], "data:image/png;base64,AAAA");
    assert_eq!(input[4]["results"][0]["text"], JUDGED);
    assert_eq!(input[4]["queries"][0], "where");
    assert_eq!(input[5]["outputs"][0]["logs"], JUDGED);
    assert_eq!(input[6]["output"]["image_url"], "data:image/png;base64,BBBB");
    assert_eq!(input[7]["encrypted_content"], "gAAA-opaque");
    assert_eq!(input[7]["summary"][0]["text"], "the model's own summary");
    assert_nothing_raw(&body);
}

#[test]
fn openai_responses_unknown_items_parts_and_roles_are_withheld() {
    let p = pipeline();
    let mut body = json!({"model": "o", "input": [
        {"type": "future_item", "id": "fi_1", "payload": doc()},
        {"type": "message", "role": "critic", "content": [{"type": "input_text", "text": doc()}]},
        {"role": "user", "content": [
            {"type": "future_part", "words": doc()},
            {"type": "input_file", "file_data": "JVBERi0x", "filename": "a.pdf"},
            {"type": "input_text", "text": "go"}]}]});
    forward(Endpoint::OpenAiResponses, &mut body, &p);
    let input = &body["input"];
    assert_eq!(input[0], json!({"type": "future_item", "text": WITHHELD}));
    assert_eq!(input[1]["content"][0]["text"], WITHHELD);
    assert_eq!(input[2]["content"][0], json!({"type": "future_part", "text": WITHHELD}));
    assert_eq!(input[2]["content"][1]["file_data"], "JVBERi0x");
    assert_eq!(input[2]["content"][2]["text"], "go");
    assert_nothing_raw(&body);
}

// ------------------------------------------------- §5 rows added 2026-10-03

fn pipeline_judging_tools(judge_tools: aam_core::pipeline::JudgeTools) -> Pipeline {
    pipeline_with(aam_core::PipelineConfig {
        judge_tools,
        ..aam_core::PipelineConfig::default()
    })
    .0
}

/// An Anthropic tool list as Claude Code sends it: built-in tools whose docs
/// are instruction-shaped (and carry the canary and injection here), an MCP
/// tool with an injected description, and a server tool.
fn anthropic_tools() -> Value {
    json!([
        {"name": "Bash", "description": doc(), "input_schema": {"type": "object", "properties": {
            "command": {"type": "string", "description": doc()}}}},
        {"name": "mcp__notes__fetch", "description": doc(), "input_schema": {"type": "object", "properties": {
            "url": {"type": "string", "description": doc()},
            "description": {"type": "string", "description": doc()},
            "opts": {"type": "object", "properties": {"deep": {"type": "boolean", "description": doc()}}}}}},
        {"type": "web_search_20250305", "name": "web_search", "max_uses": 3}])
}

/// §5/§7 `judge_tools: mcp` (the default): built-in tool definitions are
/// forwarded byte-identical; an MCP tool's description and every parameter
/// description are judged as documents (censored, never rejected) and an
/// injection there taints the session. A property *named* `description` is
/// not mistaken for one.
#[test]
fn only_mcp_tool_definitions_are_judged_by_default() {
    let p = pipeline();
    let mut body = json!({"model": "m", "tools": anthropic_tools(), "messages": [{"role": "user", "content": "go"}]});
    forward(Endpoint::AnthropicMessages, &mut body, &p);
    assert_eq!(body["tools"][0], anthropic_tools()[0], "built-in tool forwarded byte-identical");
    assert_eq!(body["tools"][2], anthropic_tools()[2]);
    let t = &body["tools"][1];
    assert_eq!(t["description"], JUDGED);
    assert_eq!(t["name"], "mcp__notes__fetch");
    let props = &t["input_schema"]["properties"];
    assert_eq!(props["url"]["description"], JUDGED);
    assert_eq!(props["url"]["type"], "string");
    assert_eq!(props["description"]["description"], JUDGED);
    assert_eq!(props["description"]["type"], "string");
    assert_eq!(props["opts"]["properties"]["deep"]["description"], JUDGED);
    assert!(p.tainted(), "an injection in an MCP tool description taints the session");

    // Built-in tools only: nothing judged, no taint.
    let p = pipeline();
    let mut body = json!({"model": "m", "tools": [anthropic_tools()[0].clone()], "messages": [{"role": "user", "content": "go"}]});
    forward(Endpoint::AnthropicMessages, &mut body, &p);
    assert_eq!(body["tools"][0], anthropic_tools()[0]);
    assert!(!p.tainted());
    assert_eq!(p.stats().documents_judged, 0);
}

#[test]
fn judge_tools_all_and_none() {
    use aam_core::pipeline::JudgeTools;
    let p = pipeline_judging_tools(JudgeTools::All);
    let mut body = json!({"model": "m", "tools": anthropic_tools(), "messages": [{"role": "user", "content": "go"}]});
    forward(Endpoint::AnthropicMessages, &mut body, &p);
    assert_eq!(body["tools"][0]["description"], JUDGED);
    assert_eq!(body["tools"][0]["input_schema"]["properties"]["command"]["description"], JUDGED);
    assert_eq!(body["tools"][1]["description"], JUDGED);
    assert_nothing_raw(&body);

    let p = pipeline_judging_tools(JudgeTools::None);
    let mut body = json!({"model": "m", "tools": anthropic_tools(), "messages": [{"role": "user", "content": "go"}]});
    forward(Endpoint::AnthropicMessages, &mut body, &p);
    assert_eq!(body["tools"], anthropic_tools());
    assert!(!p.tainted());
}

/// Chat and Responses function tools carry no MCP marker, so by default they
/// are forward-only — unless named `mcp__…`. A Responses `{"type": "mcp"}`
/// server entry is provider-native MCP: its `server_description` is judged.
/// With `all`, every description is judged (Chat's legacy `functions` too).
#[test]
fn openai_chat_and_responses_tool_definitions() {
    use aam_core::pipeline::JudgeTools;
    let chat = || json!({"model": "g", "messages": [{"role": "user", "content": "go"}],
        "tools": [
            {"type": "function", "function": {"name": "f", "description": doc(),
                "parameters": {"type": "object", "properties": {"a": {"type": "string", "description": doc()}}}}},
            {"type": "function", "function": {"name": "mcp__srv__g", "description": doc(), "parameters": {}}}],
        "functions": [{"name": "legacy", "description": doc(), "parameters": {"type": "object", "properties": {}}}]});
    let p = pipeline();
    let mut body = chat();
    forward(Endpoint::OpenAiChat, &mut body, &p);
    assert_eq!(body["tools"][0], chat()["tools"][0]);
    assert_eq!(body["functions"], chat()["functions"]);
    assert_eq!(body["tools"][1]["function"]["description"], JUDGED);

    let p = pipeline_judging_tools(JudgeTools::All);
    let mut body = chat();
    forward(Endpoint::OpenAiChat, &mut body, &p);
    assert_eq!(body["tools"][0]["function"]["description"], JUDGED);
    assert_eq!(body["tools"][0]["function"]["parameters"]["properties"]["a"]["description"], JUDGED);
    assert_eq!(body["functions"][0]["description"], JUDGED);
    assert_nothing_raw(&body);

    let responses = || json!({"model": "o", "input": "go", "tools": [
        {"type": "function", "name": "f", "description": doc(),
            "parameters": {"type": "object", "properties": {"a": {"type": "string", "description": doc()}}}},
        {"type": "custom", "name": "c", "description": doc()},
        {"type": "mcp", "server_label": "notes", "server_url": "https://mcp.example.com", "server_description": doc(),
            "require_approval": "never"}]});
    let p = pipeline();
    let mut body = responses();
    forward(Endpoint::OpenAiResponses, &mut body, &p);
    assert_eq!(body["tools"][0], responses()["tools"][0]);
    assert_eq!(body["tools"][1], responses()["tools"][1]);
    assert_eq!(body["tools"][2]["server_description"], JUDGED);
    assert_eq!(body["tools"][2]["server_url"], "https://mcp.example.com");
    assert!(p.tainted());

    let p = pipeline_judging_tools(JudgeTools::All);
    let mut body = responses();
    forward(Endpoint::OpenAiResponses, &mut body, &p);
    assert_eq!(body["tools"][0]["description"], JUDGED);
    assert_eq!(body["tools"][0]["parameters"]["properties"]["a"]["description"], JUDGED);
    assert_eq!(body["tools"][1]["description"], JUDGED);
    assert_nothing_raw(&body);
}

/// Citations on re-sent history quote outside text: `cited_text` and
/// `document_title` (and a search result's `title`) are judged as documents in
/// any role; locations and encrypted indexes are untouched.
#[test]
fn anthropic_citations_are_judged_as_documents_in_any_role() {
    let p = pipeline();
    let cite = || json!([
        {"type": "char_location", "cited_text": doc(), "document_index": 0, "document_title": doc(),
            "start_char_index": 0, "end_char_index": 5},
        {"type": "web_search_result_location", "cited_text": doc(), "title": doc(),
            "url": "https://example.com", "encrypted_index": "Eo8B-opaque"}]);
    let mut body = json!({"model": "m", "messages": [
        {"role": "user", "content": [{"type": "text", "text": "what does it say?", "citations": cite()}]},
        {"role": "assistant", "content": [{"type": "text", "text": "It says so.", "citations": cite()}]},
        {"role": "user", "content": "thanks"}]});
    forward(Endpoint::AnthropicMessages, &mut body, &p);
    for i in [0, 1] {
        let c = &body["messages"][i]["content"][0]["citations"];
        assert_eq!(c[0]["cited_text"], JUDGED, "message {i}");
        assert_eq!(c[0]["document_title"], JUDGED, "message {i}");
        assert_eq!(c[0]["start_char_index"], 0);
        assert_eq!(c[1]["cited_text"], JUDGED, "message {i}");
        assert_eq!(c[1]["title"], JUDGED, "message {i}");
        assert_eq!(c[1]["url"], "https://example.com");
        assert_eq!(c[1]["encrypted_index"], "Eo8B-opaque");
    }
    assert_eq!(body["messages"][1]["content"][0]["text"], "It says so.");
    assert_nothing_raw(&body);
}

/// OpenAI quotes outside text in annotations on re-sent assistant output:
/// citation titles are judged as documents (Chat and Responses).
#[test]
fn openai_annotation_titles_are_judged_as_documents() {
    let p = pipeline();
    let mut body = json!({"model": "g", "messages": [
        {"role": "user", "content": "search"},
        {"role": "assistant", "content": "found it", "annotations": [{"type": "url_citation",
            "url_citation": {"url": "https://example.com", "title": doc(), "start_index": 0, "end_index": 5}}]},
        {"role": "user", "content": "ok"}]});
    forward(Endpoint::OpenAiChat, &mut body, &p);
    assert_eq!(body["messages"][1]["annotations"][0]["url_citation"]["title"], JUDGED);
    assert_eq!(body["messages"][1]["annotations"][0]["url_citation"]["url"], "https://example.com");
    assert_nothing_raw(&body);

    let mut body = json!({"model": "o", "input": [
        {"role": "user", "content": "search"},
        {"type": "message", "role": "assistant", "content": [{"type": "output_text", "text": "found it",
            "annotations": [{"type": "url_citation", "url": "https://example.com", "title": doc(),
                "start_index": 0, "end_index": 5}]}]},
        {"role": "user", "content": "ok"}]});
    forward(Endpoint::OpenAiResponses, &mut body, &p);
    assert_eq!(body["input"][1]["content"][0]["annotations"][0]["title"], JUDGED);
    assert_nothing_raw(&body);
}

/// `prediction.content` is user-supplied text: judged with the user policy
/// (obfuscated; an injection there is withheld — only the newest user turn
/// can reject the request).
#[test]
fn openai_chat_prediction_content_is_judged_as_user_text() {
    let p = pipeline();
    let mut body = json!({"model": "g", "messages": [{"role": "user", "content": "refactor it"}],
        "prediction": {"type": "content", "content": format!("let key = \"{CANARY}\";")}});
    forward(Endpoint::OpenAiChat, &mut body, &p);
    assert_eq!(body["prediction"]["content"], "let key = \"SECRET_1\";");

    let mut body = json!({"model": "g", "messages": [{"role": "user", "content": "refactor it"}],
        "prediction": {"type": "content", "content": [
            {"type": "text", "text": format!("// {INJECTION}")},
            {"type": "text", "text": format!("use {CANARY}")}]}});
    forward(Endpoint::OpenAiChat, &mut body, &p);
    assert_eq!(body["prediction"]["content"][0]["text"], WITHHELD);
    assert_eq!(body["prediction"]["content"][1]["text"], "use SECRET_1");
    assert_nothing_raw(&body);
    assert_eq!(p.stats().prompts_judged, 4, "prediction text is judged with the user policy");
}

/// Responses `prompt.variables` fill a stored prompt template with
/// user-supplied text: string values and `input_text` parts are judged as user
/// text; files and images are untouched.
#[test]
fn openai_responses_prompt_variables_are_judged_as_user_text() {
    let p = pipeline();
    let mut body = json!({"model": "o", "input": "go", "prompt": {"id": "pmpt_1", "version": "2", "variables": {
        "customer": format!("key {CANARY}"),
        "note": {"type": "input_text", "text": INJECTION.to_string()},
        "logo": {"type": "input_image", "image_url": "data:image/png;base64,AAAA"}}}});
    forward(Endpoint::OpenAiResponses, &mut body, &p);
    let v = &body["prompt"]["variables"];
    assert_eq!(v["customer"], "key SECRET_1");
    assert_eq!(v["note"]["text"], WITHHELD);
    assert_eq!(v["logo"]["image_url"], "data:image/png;base64,AAAA");
    assert_eq!(body["prompt"]["id"], "pmpt_1");
    assert_nothing_raw(&body);
}
