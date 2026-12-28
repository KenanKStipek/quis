// Which of pi's tool results are web pages: what these tools brought back is judged as a page
// (`AamRequest.page`), so every HTML comment in it is censored. By exact name, never by a word in one:
// any tool can be called `fetch_something`, and a page missed here is still judged as a document.
//
// The names are a copy of conformance/aam/pages.json's `tools`, the one list every language shares (a
// test holds them equal). MCP servers stand under the name their own documentation gives them in a
// client's configuration; a server configured under another name isn't found, and neither is a tool
// renamed in pi-web-access's `toolNames`. A shell's `curl` and a subagent's report are documents: what
// they return can't be told from anything else they print.

import { isMcpToolName } from '@archangelmichael/aam';

/** pi-web-access's tools, by its default names. pi has no web tool of its own (1.11.0). */
export const PI_PAGE_TOOLS: readonly string[] = [
  'fetch_content',
  'get_search_content',
  'source_check',
  'web_search',
];

const FIRECRAWL = [
  'firecrawl_check_crawl_status',
  'firecrawl_crawl',
  'firecrawl_scrape',
  'firecrawl_search',
];
const PLAYWRIGHT = [
  'browser_evaluate',
  'browser_navigate',
  'browser_network_request',
  'browser_snapshot',
];
const CHROME_DEVTOOLS = ['evaluate_script', 'get_network_request', 'take_snapshot'];
const EXA = ['web_fetch_exa', 'web_search_advanced_exa', 'web_search_exa'];
const TAVILY = ['tavily_crawl', 'tavily_extract', 'tavily_search'];

/** MCP servers and their tools that return a page, a page's source or pages found. */
export const PAGE_MCP_TOOLS: Readonly<Record<string, readonly string[]>> = {
  fetch: ['fetch'],
  playwright: PLAYWRIGHT,
  'chrome-devtools': CHROME_DEVTOOLS,
  firecrawl: FIRECRAWL,
  'firecrawl-mcp': FIRECRAWL,
  exa: EXA,
  tavily: TAVILY,
  'tavily-mcp': TAVILY,
  'brave-search': ['brave_web_search'],
  'pi-web-access': PI_PAGE_TOOLS,
  // The servers of plugins in Claude Code's official marketplace, as it names them.
  'plugin_chrome-devtools-mcp_chrome-devtools': CHROME_DEVTOOLS,
  plugin_exa_exa: EXA,
  plugin_firecrawl_firecrawl: FIRECRAWL,
  plugin_playwright_playwright: PLAYWRIGHT,
};

/** Hosts write a server's `-` as `_` in a tool's name, or don't: one character here. */
const spelled = (name: string) => name.replaceAll('-', '_');

/**
 * The name of each MCP page tool in pi: `mcp__<server>__<tool>` (pi's own MCP, and pi-mcp-adapter's
 * deferred tools), and by the adapter's `toolPrefix`, `<server>_<tool>` (its default; the tool's name
 * alone when it starts with `<server>_`) and `mcp__<server>_<tool>`.
 */
const MCP_NAMES: ReadonlySet<string> = new Set(
  Object.entries(PAGE_MCP_TOOLS).flatMap(([name, tools]) => {
    const server = spelled(name);
    return tools.flatMap((tool) => [
      `mcp__${server}__${tool}`,
      `mcp__${server}_${tool}`,
      tool.startsWith(`${server}_`) ? tool : `${server}_${tool}`,
    ]);
  }),
);

/** Whether a pi tool of this name brings back web pages. */
export const isPiPageTool = (name: unknown): boolean =>
  typeof name === 'string' && (PI_PAGE_TOOLS.includes(name) || MCP_NAMES.has(spelled(name)));

/**
 * What an extension puts in the conversation itself that is a page: the results pi-web-access's
 * search curator sends after the search's own result.
 */
export const isPageMessage = (customType: unknown): boolean => customType === 'web-search-results';

const record = (value: unknown): Record<string, unknown> =>
  value !== null && typeof value === 'object' ? (value as Record<string, unknown>) : {};

/**
 * Whether a tool result (pi's `ToolResultMessage`) is a page: its tool is one that brings pages back, or
 * passed such a tool's result on. pi records the calls a tool made to others (`nestedCalls`: a codemode
 * script's, the MCP adapter's), and the adapter's proxies (`mcp`, `mcp__<server>`) name the server's tool
 * they called in `details`.
 */
export function isPageResult(message: Record<string, unknown>): boolean {
  const { toolName } = message;
  if (isPiPageTool(toolName)) return true;
  const { calls } = record(message.nestedCalls);
  if (Array.isArray(calls) && calls.some((call) => isPiPageTool(record(call).name))) return true;
  const { mode, server, tool } = record(message.details);
  return (
    (toolName === 'mcp' || isMcpToolName(toolName)) &&
    mode === 'call' &&
    typeof server === 'string' &&
    typeof tool === 'string' &&
    MCP_NAMES.has(`mcp__${spelled(server)}__${spelled(tool)}`)
  );
}
