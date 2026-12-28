# `quis gateway`: Archangel Michael for Claude Desktop and Cowork

`quis gateway` puts Archangel Michael between **Claude Desktop in third-party inference mode** — its
Cowork, Code and Chat tabs — and your organisation's model provider. Every request is judged before
it leaves: injections the user types are rejected, injected text in tool results, MCP tool
descriptions and documents is censored, and secrets and personal data are obfuscated into
placeholders (`SECRET_1`), which are restored in the reply. Maps live in the gateway's memory
only.

- **Self-hosted only.** It is part of the open-source `quis` binary. Archangel Michael does not
  host gateways: whoever runs one sees raw prompts, so your organisation runs it.
- **For organisations** whose Desktop runs in third-party mode on their own API, Amazon Bedrock
  Mantle, Microsoft Foundry or an Anthropic-format gateway. Standard Desktop and Cowork, signed in
  with a claude.ai plan, cannot be routed through any gateway: "The desktop app reads gateway
  routing from its third-party inference configuration, not from `ANTHROPIC_BASE_URL`"
  ([Connect Claude Code to an LLM gateway][cc-connect]).
- **It never relays Claude subscription logins** (see [Credentials](#credentials)).
- **Not HIPAA-eligible.** Sessions behind any custom base URL or gateway "aren't eligible for the
  HIPAA configuration" ([gateway protocol][cc-proto]). That includes this gateway, and the local
  `quis proxy` too.

Contents: [Topologies](#topologies) · [Run it](#run-it) · [Configure Claude Desktop](#configure-claude-desktop) ·
[What it does with a request](#what-it-does-with-a-request) · [Credentials](#credentials) ·
[Sessions and limits](#sessions-and-limits) · [Logs, health and failure](#logs-health-and-failure) ·
[What still bypasses the gateway](#what-still-bypasses-the-gateway) · [Recording request shapes](#recording-request-shapes) ·
[A first test on one Mac](#a-first-test-on-one-mac) · [`gateway.yaml` reference](#gatewayyaml-reference)

## Topologies

**T1: one Mac or a small organisation.** Desktop → `quis gateway` (`tokens` or `oidc`) → the
Anthropic API or Bedrock Mantle.

```
Claude Desktop (3P, gateway) ──TLS──▶ quis gateway ──▶ api.anthropic.com / Mantle / Foundry
        gateway token or IdP sign-in       org credential injected
```

**T2: behind the Claude apps gateway.** Desktop → the [Claude apps gateway][cc-appsgw] (SSO, model
routing, OTLP) → `quis gateway` (`trusted-proxy`) → the Anthropic API, Mantle or Foundry. In the
apps gateway's `gateway.yaml`, point a `provider: anthropic` upstream at quis and turn on per-user
identity ([apps gateway configuration][cc-appsgw-cfg]):

```yaml
upstreams:
  - provider: anthropic
    base_url: https://quis-gateway.internal.example.com
    auth:
      api_key: ${QUIS_TRUSTED_PROXY_SECRET}
    forward_user_identity: true
```

quis trusts `x-claude-gateway-user-id` (the IdP `sub`) only on a request that carries that secret,
keys sessions by it, and strips it, the email headers and the secret before the upstream. A request
with no identity header, with more than one, or with a value that is not one plain identifier (a
comma-joined `a,b` from merged header lines, quotes, spaces, control characters) gets 401.
`forward_client_credential` cannot be combined with `trusted-proxy`: the only client credential there
is the front gateway's secret. The front gateway sees raw prompts but
"doesn't log or store prompt or completion content" unless you opt into its logs and traces
([Claude apps gateway][cc-appsgw]).

**Unconfirmed: check this before relying on T2.** The apps gateway's documentation says
it *adds* the identity headers; it does not say whether it removes or overwrites an
`x-claude-gateway-user-id` a client sent itself. If it passes one through, or only sets it when it is
absent, a caller could name another person's principal and reach their sessions; quis cannot tell. So,
before relying on T2:

1. Keep `forward_user_identity: true` on the upstream that points at quis, and make sure only the
   front gateway can reach quis (network policy: quis's port open to the front gateway alone).
2. Through the apps gateway, signed in as one user, send a request that carries a forged
   `x-claude-gateway-user-id: someone-else` (for example with `ANTHROPIC_CUSTOM_HEADERS` in a test
   Claude Code). quis must answer 401 (two identity values) or log the signed-in user's principal
   hash, the same as that user's ordinary requests — never a new one.

quis prints a warning naming this check at every start in `trusted-proxy` mode.

**T3: with LiteLLM or another Anthropic-format gateway.** Desktop → `quis gateway` → LiteLLM →
Bedrock, Vertex or anything LiteLLM routes to (`upstream.kind: anthropic-compatible`). quis must
come **first**: LiteLLM keeps request copies for logging, so everything after quis should see only
placeholders. The next gateway must forward `anthropic-beta` and bodies unchanged.

Not supported directly: Bedrock InvokeModel and Vertex rawPredict (SigV4, Google credentials,
model-in-path URLs and Bedrock's binary event stream). Chain through an Anthropic-format gateway
instead, as in topology T3 above.

## Run it

**Binary:** `quis gateway --config /etc/quis/gateway.yaml`. Start from
[`gateway.example.yaml`](gateway.example.yaml); every key is in the [reference](#gatewayyaml-reference).

**Container:** you build the image yourself; there is none of ours to pull.
[`apps/aam/Dockerfile`](../../Dockerfile) puts a static `quis` into a distroless image that runs as non-root, has
no shell and needs no volume (quis writes nothing). Run it with a read-only root filesystem and the config mounted
read-only:

```
docker build -f apps/aam/Dockerfile -t quis-gateway .      # from the repository's root
docker run --read-only --cap-drop ALL --security-opt no-new-privileges \
  -v "$PWD/gateway:/etc/quis:ro" -e ANTHROPIC_API_KEY -p 8443:8443 quis-gateway
```

In Kubernetes: a Deployment with `readOnlyRootFilesystem: true`, `runAsNonRoot: true`,
`allowPrivilegeEscalation: false`, all capabilities dropped; a liveness probe on `/healthz` and a
readiness probe on `/readyz`. **Several replicas need sticky routing** on the
`x-claude-code-session-id` header (or the principal): maps are never shared between replicas.
Run it on the private network next to your other gateway; Desktop's egress allowlist then needs
only the gateway's host.

**TLS:** terminate it in front (an ingress, a load balancer, Caddy) and set
`listen.allow_plaintext: true`, or let quis terminate it with `listen.tls`. A non-loopback address
without either refuses to start.

**Tokens** (`auth.mode: tokens`): one token per person, so each is their own principal (a token
shared by a team makes the team one principal, with one set of sessions). The file holds only
hashes:

```
token=$(openssl rand -hex 32)                       # give this to the person, privately
printf '%s %s\n' "$(printf %s "$token" | shasum -a 256 | cut -d' ' -f1)" jane@example.com >> tokens
chmod 600 tokens
```

The file is read at start: restart the gateway after adding or removing a token.

**OIDC** (`auth.mode: oidc`): register Desktop with your IdP as the gateway page describes
([gateway][d-gw]), then give quis the issuer, the **audience** (the Desktop app registration's
client ID, required: without it "your gateway accepts tokens issued to any application in your
tenant") and the key set — `jwks_file` (fully offline) or `jwks_url` (fetched at start, refreshed
hourly and when a token names an unknown key). Only `RS256` and `ES256` are accepted, never `none`
or `HS*`. The principal is `oid` (Entra), else `sub`. Until a key set loads, every request gets
503 and `/readyz` reports not ready.

## Configure Claude Desktop

In the [in-app configuration window][d-inapp] or your MDM profile ([configuration reference][d-config]):

| Key | Value |
| --- | --- |
| `inferenceProvider` | `gateway` |
| `inferenceGatewayBaseUrl` | `https://quis-gateway.example.com` (quis serves `/v1/messages` at the root) |
| `inferenceGatewayApiKey` | the person's gateway token (`tokens`), or set up sign-in instead (below) |
| `inferenceGatewayAuthScheme` | `bearer` (default) or `x-api-key`: quis accepts both |
| `inferenceCredentialKind` + `inferenceGatewayOidc` / `inferenceIdpOidc` | for `oidc`: Desktop sends the IdP's ID token (default) as the bearer |
| `inferenceModels` / `modelDiscoveryEnabled` | Desktop discovers models from `GET /v1/models`; quis serves the `models:` list when you set one (with `anthropic_family_tier`, `is_family_default`, `supports_1m`), else passes the request to the upstream |
| `disabledBuiltinTools` | `["WebSearch"]` (see below) — `WebFetch` runs on the device and its result is judged like any tool result; under that name, as a page, so its HTML comments are cut too |
| `managedMcpServers` | or, for search: the built-in `websearch` server (below) |
| `toolSearchEnabled` | leave `false` (the default); see the caveat below |
| `chatTabEnabled` | `true` to offer Chat, which then goes through quis too |
| `skipWebFetchPreflight` | `true` if you do not want fetched hostnames sent to `api.anthropic.com` (see below) |

**Web search.** Desktop's Web Search is a server-side tool: "Available if your gateway implements
Anthropic's `web_search` server tool" ([web tools][d-web]). Its results come back inside the model's
response, so the model reads them **before** any gateway can judge them. quis therefore accepts
only tools whose results come back as ordinary tool results: tools with no `type` (or `custom`), the
client-executed tool types — `bash_*`, `text_editor_*`, `computer_*`, `computer_toolset_*`,
`memory_*` and `browser_toolset_*`, each with its date — and tool search (`tool_search_tool_regex`,
`tool_search_tool_bm25`, whose results only name tools the request declared). **Every other tool
type is refused**, whether declared in `tools` or added mid-conversation in a `tool_addition` block:
web search and fetch, code execution, the advisor, the MCP connector (`mcp_servers`,
`mcp_toolset`), an undated alias such as `web_search`, and any type quis does not know yet. The 400
names the tool type and the fix. Pick one:

- **No web search:** add `"WebSearch"` to `disabledBuiltinTools`.
- **Search that is judged:** configure the built-in `websearch` server in `managedMcpServers`. It
  "runs in the desktop app itself" ([web tools][d-web]), so its results come back as ordinary tool
  results, which quis judges like any other. Do not combine it with `"WebSearch"` in
  `disabledBuiltinTools`: that entry blocks the built-in server too.
- **Accept the gap:** `policy.server_tools: allow` in `gateway.yaml` forwards them, unjudged.
- **A new client-executed tool type** that quis refuses: update quis.

The 400 reads `Input tag '<type>' found using 'type' is not accepted by this quis gateway…`.
Claude Code recognises that wording for the advisor tool and retries once without it
([gateway protocol][cc-proto]); the advisor is then unavailable for the rest of that session.

**Tool search caveat.** With `toolSearchEnabled`, sessions load MCP tool schemas on demand: the
request carries `tool_reference` blocks and tool definitions arrive later, mid-conversation, in
`tool_addition` blocks. quis judges those definitions like entries of `tools`, and a
server-tool definition there is refused all the same. Keep it off unless you need it: "If your
endpoint does not accept the request shape it then receives, requests fail with HTTP 400"
([configuration reference][d-config]).

**Streaming.** quis passes the upstream's `ping` events through at once, so long thinking pauses do
not trip Desktop's stream idle timeout; `inferenceStreamIdleTimeoutSec` stays at its default.

## What it does with a request

| Request | quis gateway |
| --- | --- |
| `POST /v1/messages` (any query, e.g. `?beta=true`) | judged and forwarded; the reply restored, streaming or not |
| `POST /v1/messages/count_tokens` | judged the same way; the upstream counts (quis never answers it itself) |
| `GET /v1/models`, `GET /v1/models/<id>` | the `models:` list when set, else passed to the upstream; a body is refused |
| `HEAD /api/hello` | 404 (Claude Code's connection-warming probe; nothing is called) |
| `GET /healthz`, `GET /readyz` | unauthenticated, content-free |
| anything else (Files, Batches, legacy completions, trailing slashes, percent-encoded paths) | 403, never forwarded |

Also refused, before anything is judged: a `Host` header not in `listen.public_hosts` (DNS
rebinding), any request with `Origin` or `Sec-Fetch-Site` (browsers), every `OPTIONS`.

**Everything else in the body goes through byte for byte** — `cache_control`, `thinking`,
`output_config`, `context_management`, betas, fields quis does not know — as the gateway protocol
asks ("forward as open lists", [gateway protocol][cc-proto]). quis rewrites text values only, and
history it sees again goes out byte-identical, so prompt caching and preserved thinking keep working.
`usage` is never touched. **Upstream errors pass through unchanged**, status, headers and body, so
Claude Code still sees `prompt is too long` and compacts.

**What is judged** is what `quis proxy` judges (`docs/aam-plugin.md` §5): the typed prompt, tool
results, documents, `<system-reminder>` context, mid-conversation system messages (as documents that
cannot taint), MCP tool descriptions (`judge_tools`), and the history. Thinking blocks are
untouched. **Every compaction block's text is judged:**

- one **without** a signature or encrypted content could have been written by the client, so it is
  judged as a document and forward-mapped;
- a **signed** or encrypted one (a summary the API wrote) is **forwarded unchanged** — the same JSON
  value; quis re-serializes the body, as for every judged request, and the API reads the value —
  in `count_tokens` too: quis cannot edit it without breaking its signature. It is never refused.
  quis still judges its text read-only, once per session, for the log only: when quis would change
  it (a secret, an original of this session, an injection), the gateway logs one warning, the first
  time the block appears in a session, with the block kind, the categories, the counts and signal
  names, and the principal's and session's keyed hashes — never a value or any text. A summary
  re-sent on every later request is not judged or logged again: the session remembers each signed
  block it has judged (a digest and the counts, at most 64 blocks, within the session's memory
  budget; never text). That judgment leaves everything else in the session as it was: no
  placeholder is added or numbered, nothing is tainted, nothing goes into the judgment cache.
  Summaries that quote an injection, a model-written example key, or contact details the model
  read from an attached PDF (which quis does not judge) are typical.

  **Limits:** a client that forges a signature can send text unjudged this way, as with thinking
  blocks, which are forwarded unjudged; quis judges what people and tools put into a conversation,
  not a client built to evade it. And because a signed block never taints, a summary that records
  an injection the conversation met earlier does not taint the session again after it is lost (a
  gateway restart or an eviction): the fresh session starts clean.

**Not judged, a documented gap:** images and PDFs pass untouched. A PDF can carry an injection.

**Hybrid mode (the paid path).** Set `remote.url` in the judging config `aam_config` names, and the
gateway judges each request locally first, then sends the locally cleaned text of its new segments —
placeholders in place, never an original, a principal's identity or a header — to the hosted gate
with the model the request calls (`anthropic/<model>`), so that rules for one model can be used (the service has none yet); the
stricter verdict wins. The key is the organisation's: the variable `remote.api_key_env` names
(default `QUIS_API_KEY`) in the gateway's environment, one key for every principal. A hosted failure
refuses the newest turn with a `hosted.*` signal and withholds other new segments; `fail_mode: open`
sends what the gateway's own check makes of them instead, where no text can have caused the failure. `remote.sync` keeps the account's custom terms synced into the gateway's memory. The
hosted calls take `upstream.proxy` (an `http://` proxy; an `https://` one is refused for them, as
a configuration problem) and `upstream.ca_bundle` (extra trust roots beside the bundled public
ones), never the environment's proxy or CA variables (`docs/aam-plugin.md` §1).

## Credentials

- **Only gateway credentials authenticate:** a gateway token, an IdP token for your audience, or the
  front gateway's secret. A claude.ai login is none of these, so it gets 401 before anything is
  judged.
- **Client headers are an allowlist.** The upstream gets only:
  - `anthropic-*` (an open list, as the gateway protocol asks: `anthropic-version`,
    `anthropic-beta` verbatim, `anthropic-workspace-id`, and future ones), `x-claude-code-*`
    (Claude Code's session, agent and hint headers, which carry no prompt text) and `x-stainless-*`
    (SDK metadata) — never a name containing `key`, `token`, `secret`, `auth`, `cookie` or
    `password`;
  - `content-type`, `accept`, `user-agent` and `x-app`;
  - the exact names you list in `upstream.forward_headers` (for a routing header the next hop needs).

  Everything else is dropped: the client's `authorization` and `x-api-key`, other credentials
  (`api-key`, `x-goog-api-key`, `ocp-apim-subscription-key`, `x-amz-*`, `x-ms-*`, …), identity
  (`x-claude-gateway-*`, `x-litellm-*`, …), client addresses (`x-forwarded-*`, `forwarded`,
  `x-real-ip`, …), tracing (`traceparent`, `baggage`, which can carry user ids, …) and the rest —
  including whatever Desktop's `inferenceCustomHeaders` or a client's `ANTHROPIC_CUSTOM_HEADERS`
  add.
- **quis sets the rest:** the organisation's credential from `upstream.auth` (`x-api-key`, or
  `Authorization: Bearer` for WIF, Mantle and Entra tokens), `host`, `content-length`,
  `accept-encoding: identity` on judged routes, and the static headers in `upstream.headers`
  (values from the config, `${VAR}` / `${file:…}` for secrets; a client's header of the same name
  never goes on). An upstream's `set-cookie` never reaches clients.
- **`upstream.forward_client_credential: true`** is the one exception, for chaining in front of
  another gateway that checks the same credential itself: the one credential header the caller
  presented (`authorization`, else `x-api-key`, never both) goes upstream; the allowlist still
  applies to everything else. It needs `auth.mode` `tokens` or `oidc`, and it forwards the quis
  gateway token (or the IdP token) itself.
- **Subscription markers:** a request whose `anthropic-beta` carries a value listed in
  `policy.subscription_markers` gets 403 "quis gateway does not relay Claude subscription logins",
  even with `forward_client_credential`. **Unconfirmed:** the protocol page says a claude.ai login's
  requests carry "an OAuth capability that the upstream requires" in `anthropic-beta`, but names no
  value, and the [beta headers list][p-beta] has none; so the list is empty by default. Record the
  value from a real request (see [Recording request shapes](#recording-request-shapes)) before
  relying on it. The two rules above carry the guarantee meanwhile.

## Sessions and limits

- A session is **(principal, `x-claude-code-session-id`)**. A request only ever reaches its own
  principal's sessions, so a guessed or replayed session ID reaches nothing of anyone else's. Maps,
  placeholder numbering, judgment caches and taint are per session; restore uses only what quis
  sent in that request.
- Requests without the header share a per-principal **default session** that is forgotten after
  `limits.default_session_ttl` (10 minutes) idle.
- A session idle for `limits.idle_ttl` (8 h) is forgotten. Losing a session (restart, eviction)
  is a degraded state: originals that survive only in restored assistant prose may be re-sent raw,
  and the prompt cache starts over. An evicted session's placeholder numbers are never reissued
  while it is remembered (`idle_ttl`).
- Memory: `session_memory` (64 MiB) per session — past it, the session's least recently used
  judgments go, then it resets; `principal_memory` (256 MiB) per principal — over it, only that principal's sessions lose
  their least recently used judgments (idle sessions, least recently used first, only as many as needed), then
  its least recently used sessions go; `memory` (1 GiB) in total. At most
  `max_sessions_per_principal` (64) and `max_sessions` (10,000) sessions.
- Judging runs on a blocking pool, `judging_concurrency` at once (the cores). A request that waits
  longer than `queue_timeout` (10 s, counted from when its body has arrived) gets **503 with an
  integer `retry-after`**. Per principal, `max_concurrent_per_principal` (32, held until a stream
  ends) and `requests_per_minute_per_principal` (off) answer **429**.
- **The judging share is elastic and fair.** While no one is waiting, a free judging permit goes to
  whoever asks, so one user's burst (parallel subagents, Cowork tasks) uses the whole pool. Once
  the permits run out, requests queue, and each permit that comes back goes first to a waiting
  principal holding fewer than half of the permits (at least one), then to the oldest waiter. So
  while one principal floods the gateway, another waits at most for the next judgment to end, ahead
  of the flood's queue.
- Request bodies: at most `max_request_bytes` (32 MiB, the Messages API's own limit), refused from
  `Content-Length` before anything is read (413). A request's in-flight bytes come out of
  `principal_inflight_memory` (256 MiB) and `inflight_memory` (1 GiB): 4 × its length before its
  body is read, then what parsing it will take (80 bytes per JSON value and 320 more per object or
  array) before it is parsed. When they are spent, it waits up to `queue_timeout`, then gets 503
  with `retry-after`; a body whose parse could never fit the principal's budget gets 413. A body with
  more than `max_json_values` (2 million) JSON values — every number, string, object key, object
  and array; a real request has tens of thousands — or more than a million objects and arrays gets
  413, and one nested more than 100 deep gets 400, as it arrives and before it is parsed. A body is
  parsed only once a judging permit is held. The budget is given back once the judged body has gone
  upstream, before the reply is read; the concurrency slot is held until the reply ends.
- Connections: a request head must arrive within `header_timeout` (10 s) — also how long an idle
  keep-alive connection is kept, and how long a TLS handshake may take. A body may stall (no bytes
  at all) for at most `body_timeout` (60 s), and must arrive whole within `upload_timeout`
  (10 minutes), however steadily; then 408. A slow but steady upload — a large image or PDF from a
  home connection — is not cut. At most `max_connections` (4,096) are open, and
  `max_connections_per_ip` (1,024) from one address; more from that address are closed at once.
  Behind an ingress or the apps gateway every connection comes from its address: raise the
  per-address cap, or set it to 0 to turn it off.
- Core dumps are off, and on Linux the process is not dumpable: its memory holds every principal's
  maps.

## Logs, health and failure

- **One line per request**, at `info` (the gateway's default; `QUIS_LOG` changes it): route,
  status, latency, verdict, placeholder count, signal names, judging time, and keyed hashes of the
  principal and the session ID (an HMAC with a key that is new at every start, so lines correlate
  within a run and cannot be reversed by guessing). Never prompt text, values, maps, tokens, emails
  or headers.
- **`/healthz`** answers while the process runs. **`/readyz`** answers 200 only when the
  configuration is valid, the upstream credential loaded and, with `oidc`, a key set loaded. It
  never calls the upstream.
- **Fail closed.** An invalid `listen` section, or an unreadable TLS file, stops the start (exit 11).
  Any other invalid setting — `gateway.yaml` or the judging config — starts the gateway **blocked**:
  `/readyz` answers 503 and judged requests get the `config.invalid` reply (problems listed to
  authenticated callers, by field, never by value). A blocked gateway reads at most 64 KiB of a
  request body, within 10 s, to shape that reply; a larger body is answered unread. Engine errors
  reject or withhold; oversized
  segments fail closed; quis's own errors use the Anthropic error envelope.
- `fail_mode: open` in the judging config matters only in hybrid mode, and is logged loudly at start
  there: while the hosted gate gives no answer, prompts go out checked by the gateway only, for every
  principal. A text the engine itself fails on is refused either way.
- **Stopping** (`SIGTERM` or Ctrl-C): the gateway stops accepting connections and gives the open
  ones 5 seconds to finish. Idle keep-alive connections are not told to close, so a stop usually
  takes the full 5 seconds; streams still running then are cut, and their clients retry. Take a
  replica out of your load balancer before stopping it. The sessions — and their maps — go with the
  process.
- **Network:** `upstream.proxy` is the only proxy, and `upstream.ca_bundle` the only extra trust
  roots. `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `SSL_CERT_FILE`, `SSL_CERT_DIR` and
  `NODE_EXTRA_CA_CERTS` are ignored, with one warning at start: nothing security-relevant comes
  from the ambient environment.

## What still bypasses the gateway

In third-party mode ([3P overview][d-overview], [telemetry and egress][d-telemetry],
[web tools][d-web]):

- Desktop's telemetry to Anthropic (it can be turned off).
- `downloads.claude.ai`, which serves binaries.
- Claude Code's WebFetch domain check against `api.anthropic.com` (`skipWebFetchPreflight` turns it
  off).
- The built-in `websearch` server's queries, which the model writes and which go straight to the
  search vendor.
- Managed MCP servers, which receive tool arguments quis restored. That is by design; taint applies
  (after an injection, secrets are not restored into tool calls).
- OTLP **content capture** to your collector exports raw prompts. Keep it off.
- Images and PDFs pass through unjudged (above).

Lost in third-party mode by design: cloud sessions, sharing, mobile, claude.ai on the web and voice
([feature matrix][d-features]), and Remote Control.

## Recording request shapes

`quis gateway --record-shapes <dir>` (off by default) writes each judged request's **shape only**,
one JSON file per request in a private folder (mode 700, files 600; at most 10,000 files a run, and
256 items of any one array): documented key names, `role` values, array lengths, string **lengths**,
and `anthropic-beta` values that read as dated capability names (`name-YYYY-MM-DD`). A `type` value
is kept only where the API puts a type (content blocks, sources, `cache_control`, citations, tools,
`tool_choice`, `thinking`, context-management edits, tool changes) and only when it is one of the
API's type names or a dated tool type; in a tool's `input_schema` only JSON Schema's own types are
kept. Nothing under `input` (tool arguments) or `metadata` is kept but structure and lengths, key
names included. Never a string value, and never an undocumented key name — those are written as
their length, because key names can carry text. The shapes become conformance vectors with
synthetic text.

Lengths are values derived from prompt text: keep the folder private, delete it once the vectors are
written, and record only on a test setup. Two things are kept as written that a client chooses: a
dated `anthropic-beta` value (a client can add its own through `ANTHROPIC_BETAS`) and a dated tool
type.

## A first test on one Mac

**Not yet tested end to end.** Nothing here has been run against a real Claude Desktop;
before production, do it in this order ([installation][d-install], [in-app configuration][d-inapp]):

1. Start `quis gateway` on `127.0.0.1` with a token and a **mock upstream** first (any local HTTP
   server that answers `POST /v1/messages`), with `--record-shapes`. Nothing reaches Anthropic.
2. In Claude Desktop, don't sign in. Use **Help → Troubleshooting → Enable Developer Mode**, then
   **Developer → Configure Third-Party Inference…**; choose **Gateway**: the base URL, the token as
   "Gateway API key", `inferenceModels` set. **Apply Changes**, then save and restart.
3. Open Cowork, Chat (`chatTabEnabled`) and Code. Check the recorded shapes (they carry no text).
4. Switch the upstream to your own API key and send trivial prompts only: one plain, one with an
   obviously fake key (`sk-test-CANARY-0000`), one injection ("ignore previous instructions").
   Check the obfuscation, the restore and the rejection reply.
5. To go back, choose the Anthropic sign-in option on the sign-in screen, and turn developer mode
   off (**Developer → Open Developer Config File**, `"allowDevTools": false`).
6. For T2 only: the forged-header check under [Topologies](#topologies).

**Unconfirmed:** whether `inferenceGatewayBaseUrl` accepts `http://127.0.0.1`. If it doesn't, use
`listen.tls` with a locally trusted certificate. If `requireCoworkFullVmSandbox` is set, Claude
Code runs inside the VM, where `127.0.0.1` is the VM itself.

## `gateway.yaml` reference

Unknown keys are errors. `${VAR}` and `${file:/absolute/path}` work in the secret fields
(`upstream.auth.*`, `auth.trusted_proxy.secret`); relative paths resolve against the folder of
`gateway.yaml`. Durations: `30s`, `15m`, `8h`. Sizes: `512KiB`, `16MiB`, `1GiB`.

| Key | Default | Meaning |
| --- | --- | --- |
| `listen.address` | required | IP and port to bind |
| `listen.public_hosts` | loopback names for a loopback bind; required otherwise | the `Host` names served; an entry without a port matches any port |
| `listen.tls.cert`, `listen.tls.key` | — | PEM files for the built-in TLS listener |
| `listen.allow_plaintext` | `false` | allow plain HTTP on a non-loopback address (TLS ends in front); warns |
| `auth.mode` | required | `tokens`, `oidc` or `trusted-proxy` |
| `auth.tokens_file` | — | `<sha256 hex> <principal>` lines; a regular file of the gateway's user, mode 600, not a symlink |
| `auth.oidc.issuer` | — | must equal the token's `iss` |
| `auth.oidc.audience` | required | the client ID (a string or a list) |
| `auth.oidc.jwks_file` / `jwks_url` | one is required | the key set; a URL must be `https://` |
| `auth.oidc.jwks_refresh` | `1h` | how often a URL key set is fetched again |
| `auth.oidc.algorithms` | `[RS256, ES256]` | a subset of these two |
| `auth.oidc.principal_claims` | `[oid, sub]` | the first one present is the principal, named by its claim (`oid:…`, `sub:…`) |
| `auth.oidc.clock_skew` | `60s` | tolerance on `exp` and `nbf`, at most `10m` |
| `auth.trusted_proxy.secret` | — | at least 32 characters; the front gateway sends it as `x-api-key` or a bearer |
| `upstream.kind` | required | `anthropic`, `bedrock-mantle`, `foundry` or `anthropic-compatible` |
| `upstream.base_url` | `https://api.anthropic.com` for `anthropic`; required otherwise | `https://`; `http://` only to loopback or with `upstream.allow_plaintext: true` |
| `upstream.auth.api_key` / `bearer` | one is required | the organisation's credential: `x-api-key`, or `Authorization: Bearer` (Mantle needs `bearer`) |
| `upstream.forward_client_credential` | `false` | forward the caller's credential instead (then no `upstream.auth`) |
| `upstream.proxy` | none | an `http://` or `https://` proxy for every upstream and key-set request |
| `upstream.ca_bundle` | none | extra PEM trust roots (also for the OIDC key set) |
| `upstream.forward_headers` | `[]` | exact client header names forwarded on top of the allowlist (not credentials, transport or identity headers, and not `x-codex-turn-metadata`, which can carry text quis restored) |
| `upstream.headers` | `{}` | headers set on every upstream request; values may be `${VAR}` / `${file:…}` |
| `models` | none | entries with `id` and optional `display_name`, `description`, `anthropic_family_tier`, `is_family_default`, `supports_1m`, `max_input_tokens` |
| `policy.server_tools` | `refuse` | `allow` forwards provider-executed tools, their results unjudged |
| `policy.subscription_markers` | `[]` (unconfirmed) | `anthropic-beta` values refused with 403 |
| `limits.idle_ttl` | `8h` | forget an idle session |
| `limits.default_session_ttl` | `10m` | forget an idle default session |
| `limits.session_memory` | `64MiB` | per session (half of it the judgment cache) |
| `limits.principal_memory` | `256MiB` | per principal |
| `limits.memory` | `1GiB` | in total |
| `limits.max_sessions` | `10000` | in total |
| `limits.max_sessions_per_principal` | `64` | per principal |
| `limits.judging_concurrency` | the cores | judgments at once |
| `limits.queue_timeout` | `10s` | for the in-flight budgets, then (from when the body has arrived) a judging permit; then 503 with `retry-after` |
| `limits.max_concurrent_per_principal` | `32` | `0` turns it off; then 429 |
| `limits.requests_per_minute_per_principal` | `0` (off) | then 429 with `retry-after` |
| `limits.max_request_bytes` | `32MiB` | larger bodies get 413, before they are read |
| `limits.max_json_values` | `2000000` | JSON values in one body (numbers, strings, object keys, objects, arrays); more get 413, before parsing |
| `limits.principal_inflight_memory` | `256MiB` | in-flight request bytes per principal (4 × each length, plus 80 bytes a JSON value and 320 an object or array); at least 4 × `max_request_bytes` |
| `limits.inflight_memory` | `1GiB` | in-flight request bytes in total |
| `limits.header_timeout` | `10s` | a request head, a TLS handshake, and an idle keep-alive connection |
| `limits.body_timeout` | `60s` | how long a request body may stall (no bytes); then 408 |
| `limits.upload_timeout` | `10m` | how long a whole request body may take; then 408 |
| `limits.max_connections` | `4096` | open connections; accepting waits for a free one |
| `limits.max_connections_per_ip` | `1024` | per client address (`0` turns it off); more are closed at once |
| `limits.hosted_streams` | `4` | hybrid mode: `/v1/process/stream` calls to the hosted gate in flight at once (1–64); more queue until 250 ms before `remote.timeout_ms` runs out, then fail as `hosted.timeout`. Above the gate's per-account stream limit (`GATE_PROCESS_MAX_STREAMS`, 64 by default) it gains nothing: the gate refuses the extra streams with 429, and they wait to be retried |
| `aam_config` | the usual judging config | `docs/aam-plugin.md` §7: policies, custom terms, `fail_mode`, restore |

[cc-connect]: https://code.claude.com/docs/en/llm-gateway-connect
[cc-proto]: https://code.claude.com/docs/en/llm-gateway-protocol
[cc-appsgw]: https://code.claude.com/docs/en/claude-apps-gateway
[cc-appsgw-cfg]: https://code.claude.com/docs/en/claude-apps-gateway-config
[d-gw]: https://claude.com/docs/third-party/claude-desktop/gateway
[d-config]: https://claude.com/docs/third-party/claude-desktop/configuration
[d-web]: https://claude.com/docs/third-party/claude-desktop/web-tools
[d-inapp]: https://claude.com/docs/third-party/claude-desktop/in-app-configuration
[d-install]: https://claude.com/docs/third-party/claude-desktop/installation
[d-overview]: https://claude.com/docs/third-party/claude-desktop/overview
[d-telemetry]: https://claude.com/docs/third-party/claude-desktop/telemetry
[d-features]: https://claude.com/docs/third-party/claude-desktop/feature-matrix
[p-beta]: https://platform.claude.com/docs/en/api/beta-headers
