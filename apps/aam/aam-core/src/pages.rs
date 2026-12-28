//! Which tools bring back web pages, by exact name: what such a tool returned is judged as
//! [`crate::Role::Page`], so every HTML comment in it is censored. Never by a word in a name: any
//! tool can be called `fetch_something`, and a page missed is still judged as a document.
//!
//! The names are a copy of `conformance/aam/pages.json`'s `tools`, the one list every language
//! shares (the conformance test holds them equal). MCP servers stand under the name their own
//! documentation gives them in a client's configuration; a server configured under another name
//! isn't found, but for the servers of Claude Code's common plugins, which it names
//! `plugin_<plugin>_<server>`. A shell (`curl`), a subagent's report and code that calls tools (Codex's `exec`) are
//! never pages: what they return can't be told from anything else they print.

/// Claude Code's own.
pub const CLAUDE_CODE_TOOLS: &[&str] = &["WebFetch", "WebSearch"];

const FIRECRAWL: &[&str] = &["firecrawl_check_crawl_status", "firecrawl_crawl", "firecrawl_scrape", "firecrawl_search"];
const PLAYWRIGHT: &[&str] = &["browser_evaluate", "browser_navigate", "browser_network_request", "browser_snapshot"];
const CHROME_DEVTOOLS: &[&str] = &["evaluate_script", "get_network_request", "take_snapshot"];
const EXA: &[&str] = &["web_fetch_exa", "web_search_advanced_exa", "web_search_exa"];
const TAVILY: &[&str] = &["tavily_crawl", "tavily_extract", "tavily_search"];

/// MCP servers and their tools that return a page, a page's source or pages found.
pub const MCP_TOOLS: &[(&str, &[&str])] = &[
    ("fetch", &["fetch"]),
    ("playwright", PLAYWRIGHT),
    ("chrome-devtools", CHROME_DEVTOOLS),
    ("firecrawl", FIRECRAWL),
    ("firecrawl-mcp", FIRECRAWL),
    ("exa", EXA),
    ("tavily", TAVILY),
    ("tavily-mcp", TAVILY),
    ("brave-search", &["brave_web_search"]),
    ("pi-web-access", &["fetch_content", "get_search_content", "source_check", "web_search"]),
    // The servers of plugins in Claude Code's official marketplace, as it names them.
    ("plugin_chrome-devtools-mcp_chrome-devtools", CHROME_DEVTOOLS),
    ("plugin_exa_exa", EXA),
    ("plugin_firecrawl_firecrawl", FIRECRAWL),
    ("plugin_playwright_playwright", PLAYWRIGHT),
];

/// Whether a Claude Code tool brings back pages: one of its own, or an MCP server's
/// (`mcp__<server>__<tool>`).
pub fn is_claude_code_page_tool(name: &str) -> bool {
    CLAUDE_CODE_TOOLS.contains(&name) || is_flat_mcp_page_tool(name)
}

/// Whether a tool Codex calls brings back pages. Codex has none of its own; an MCP server's is named
/// by the call's `namespace` (`mcp__<server>`, with or without a trailing `__`, or the bare server
/// under `non_prefixed_mcp_tool_names`), or by a flat `mcp__<server>__<tool>`.
pub fn is_codex_page_tool(namespace: Option<&str>, name: &str) -> bool {
    match namespace {
        None => is_flat_mcp_page_tool(name),
        Some(ns) => is_mcp_page_tool(ns.strip_prefix("mcp__").unwrap_or(ns).trim_end_matches('_'), name),
    }
}

/// Whether the MCP server `server`'s `tool` brings back pages.
pub fn is_mcp_page_tool(server: &str, tool: &str) -> bool {
    MCP_TOOLS.iter().any(|(s, tools)| same(s, server) && tools.iter().any(|t| same(t, tool)))
}

fn is_flat_mcp_page_tool(name: &str) -> bool {
    let Some(rest) = name.strip_prefix("mcp__") else {
        return false;
    };
    MCP_TOOLS.iter().any(|(server, tools)| {
        rest.split_at_checked(server.len()).is_some_and(|(s, tool)| {
            same(server, s) && tool.strip_prefix("__").is_some_and(|tool| tools.iter().any(|t| same(t, tool)))
        })
    })
}

/// Whether two names are one: hosts write `-` as `_` in a tool's name, or don't.
fn same(a: &str, b: &str) -> bool {
    let dash = |c: u8| if c == b'-' { b'_' } else { c };
    a.len() == b.len() && a.bytes().map(dash).eq(b.bytes().map(dash))
}
