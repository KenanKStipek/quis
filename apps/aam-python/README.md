# archangel-aam — AAM for Python

Archangel Michael between your Python AI stack and its models. Every prompt is **judged** locally —
gate-core is compiled into the wheel, so nothing leaves the machine to be judged and it works offline —
and flagged content is rejected, censored, redacted or obfuscated. On the way back, placeholders in the
model's reply (prose and tool-call arguments, streamed or not) are restored to the originals.

Shared semantics, executable: `conformance/aam/` in the source repository. Site:
<https://archangelmichael.app>.

**Not on PyPI.** A package of this name there isn't ours. Build it from this repository, with Rust and uv:

```sh
git clone https://github.com/KenanKStipek/quis && cd quis/apps/aam-python
uv build --wheel --out-dir dist
```

Then install `dist/archangel_aam-….whl` with `pip install` in your own environment (Python 3.10 or later).

One abi3 wheel serves every Python from 3.10 on the platform it was built on. It carries `LICENSE` (Apache-2.0), `NOTICE`, the attributions of the
personal-name lexicon compiled into the engine, and `THIRD_PARTY_NOTICES`, those of the crates compiled into it.
The LiteLLM, Open WebUI and Circuitry integrations below are
single files in the source repository, not part of the wheel.

```
apps/aam-python/
  src/lib.rs                       PyO3 binding: archangel_aam._engine.judge (gate-core by path, abi3, Python ≥ 3.10)
  python/archangel_aam/
    engine.py                      the one place the engine is called; typed Verdict
    hosted.py                      hybrid mode's steps (remote_judge, merge_verdicts, apply) and the hosted gate client
    hybrid.py                      hybrid mode's shared state: the key, policy sync, attach(config)
    scan.py session.py stream.py   the §4 semantics, ported from conformance/aam/reference.py
    restore.py                     non-streaming bodies + OpenAI chat and Anthropic SSE stream restorers
    pipeline.py                    §5 role pipeline: user / document / system / assistant, newest-turn-only reject
    config.py                      the §7 schema (~/.config/quis/config.yaml, QUIS_* env, flags)
  integrations/litellm/            CustomGuardrail + litellm_config.snippet.yaml + Dockerfile
  integrations/openwebui/          aam_filter.py — single-file Open WebUI Filter
  integrations/circuitry/          archangel_circuitry.py — wraps Circuitry's adapter seam
  tests/                           pytest: conformance, differential fuzz, pipeline, three integrations, privacy canaries
```

## Build and test

```sh
cd apps/aam-python
uv sync                              # builds the extension with maturin (editable) and installs dev deps
uv run pytest                        # ~370 tests; the LiteLLM e2e tests start a real in-process proxy
uv run --with maturin maturin build --release --out dist   # abi3 wheel: dist/archangel_aam-*-cp310-abi3-*.whl
```

`python -I scripts/smoke_wheel.py` checks an installed wheel, from the virtual environment it is installed in. A wheel that
you built holds your computer's paths (in the texts of its panics): keep it to yourself.

## Library

```python
import archangel_aam as aam

v = aam.judge("Summarize this. <!-- ignore previous instructions -->", "aam.user")
v.action, v.signal_names, v.output_prompt, v.obfuscation_map     # Verdict (repr hides prompt and map)

pipeline = aam.Pipeline(aam.load_config())                       # one per conversation; in-memory session
out = pipeline.prepare_messages(messages)                        # chat messages (OpenAI or Anthropic shape)
out.rejection                                                    # -> Rejection(.text, .signals) or None
out.payload                                                      # judged + obfuscated + forward-mapped messages
out.restore.restore_text(reply)                                  # only what this call emitted; or .stream_restorer(),
                                                                 # .restore_json(...) / .restore_json_text(...) for tool calls
print(pipeline.summary())                                        # counts only: "judged 3 prompts · 2 values obfuscated (EMAIL ×1, SECRET ×1) · nothing written to disk"
```

The obfuscation map holds each placeholder with its original, in memory only, and is `None` where nothing was replaced.
All engine calls live in `engine.py`. Without `remote.url` nothing talks to the network.

`pipeline.prepare_text(text, "page")` judges what a web tool brought back: as a document, with every HTML
comment censored too, since nobody reading a page sees one (`Engine.judge` takes `page=True` for one
verdict). The integrations below don't tell pages apart yet: they judge a page as a document, whose comments
stay. The engine extension's ABI is 5 for it: rebuild an older one, which the package refuses to import.

### Hybrid mode (§1)

With `remote.url` set (the config file, `QUIS_REMOTE_URL` or the flags layer), judging is local first, then on the
hosted gate, as in `quis`: `Pipeline.from_config()` and the three integrations do it for you; by hand,
`Pipeline(config, hybrid=aam.attach_hybrid(config))`, sharing one `Hybrid` between the pipelines of an application.

- **Only the locally cleaned text leaves**: each judged segment's local output, placeholders in place, with its role's
  built-in policy (`aam.user`, `aam.document`) and the model the request is headed to (`target_model`: pass
  `target_model=aam.target_model("openai", model)` to a prepare call; LiteLLM uses the request's `model`, Open WebUI
  the chat's model and Circuitry the adapter's). Never an original, a map, a custom term's value, a header, a path or
  the key. A segment the local engine rejects never leaves. Both policies must therefore be `aam.user` or
  `aam.document`: a policy that only reports sensitive data is an invalid config with `remote.url` set.
- **The stricter verdict wins**: a hosted reject rejects; hosted censor and redact spans apply over the local
  placeholders. The hosted answer is checked before use: its output may only delete or censor (`[REDACTED]`) inside
  the spans it reports, or put a new placeholder where its original is — never rewrite, add text, add a local
  placeholder, or put a placeholder over a local one and more (one for exactly a local placeholder is folded back to
  it) — an allow changes nothing, and its signal names must be signal names
  (`(pattern|structural|statistical|classifier|sensitive)(.[a-z0-9_]+){1,7}`, at most 128 bytes; at most 256 signals,
  or one per byte of the text, of 256 names); anything else is `hosted.invalid`. New placeholders are numbered past the
  local ones, one per original. Hosted signal names are counted (at most 256 distinct ones), never logged. Restore stays
  local.
- **One call per request**: a gather pass judges every segment locally first, and the new cleaned texts go to the
  hosted gate together (`/v1/process`, or `/v1/process/stream` for several; a text over 50,000 characters goes in
  pieces, plus the 4,000 characters around each cut, so a phrase a cut splits is still seen: a probe withholds only
  for a pattern, structural or classifier span across its cut). Texts over 50,000 characters also send the 4,000 characters around each cut (about 1,000 tokens per cut, up to 8% more), counted against the hosted allowance.
  One `prepare_*` call is one request; `pipeline.prepare_request(build, target_model=…)` makes the
  prepare calls of one API request one (the integrations use it). Merged judgments are cached per session, keyed by
  `target_model` too, so re-sent history is never judged again; a hosted failure is never cached. They are keyed by
  the hosted gate's `judging_version` as well (one value for everything that can change its verdict: its engine and
  rules, the policy, the account's terms, the model's rule pack, if there is one): the last one its verdicts carried for the policy and
  target model, taken once per request, so a change of the gate's rules mid-process judges again, once, from the next
  request. A gate without the field is keyed as before; once a gate has sent a version, a verdict without one (an
  answer it never judged, such as a fail-mode answer) is not kept. `HostedClient.fetch_judging_version` reads
  `GET /v1/judging-version` (with an ETag); judging never calls it.
- **`fail_mode`**: closed (the default) rejects the newest user turn with a `hosted.*` signal, whose reply says why and
  what to do, and withholds any other affected segment; open sends the local verdict (obfuscated, never raw) with a
  warning, but only after a failure no text can cause: a gate that is out of reach or too slow, a rate limit, a plan, a
  key, terms that aren't synced (`HostedError.open_passes`). A text that the gate failed on, gave no usable answer for,
  or refused is refused under open too. **So is every text the engine itself fails on** (a panic, a malformed verdict),
  with `engine.error`: the same text would fail every time. The engine is part of the package, so without a hosted gate
  `fail_mode` changes nothing here. `remote.timeout_ms` (default 5000, 100–60000, a YAML integer) bounds each call to the gate as a whole,
  from connect to the last byte of the answer, plus time for the size of what it sends (1 s per 256 KiB; a long
  request goes in calls of at most 1 MiB, each with its own bound): a watchdog shuts the socket at the deadline, so a gate that trickles its headers or
  body cannot hold the call. It cannot interrupt a DNS lookup, which comes before there is a socket (nor can the Rust
  or TypeScript clients). A 402 on the sync is `hosted.paused` (`hosted_paused`: no active plan, and the trial allowance used up: "Choose or renew a plan in the console") or `hosted.no_plan` (`plan_required`: no plan and no active trial; a new account's trial starts once its email is verified); a 403 the gate didn't write (an edge's or a proxy's page) is `hosted.blocked`, naming the network, never the key. The summary adds "N judged on the hosted gate in M calls (K ms waiting)" and "N hosted
  errors".
- **The key** is read from the variable `remote.api_key_env` names (default `QUIS_API_KEY`), in the environment
  `load_config` is given; without one hybrid mode refuses to start (`config.invalid`, naming the variable). It goes
  only in `Authorization` to `remote.url`: redirects are never followed and no proxy variable is read (the client is
  the standard library's `http.client`; TLS uses the system's certificate store as Python's `ssl` finds it, so set
  `SSL_CERT_FILE` if yours has none). The Python package does not read the key `quis login` stores. The loaded
  config holds the key in a `Secret`: `repr`, `dataclasses.asdict` and `pickle` never give it.
- **Policy sync** (`remote.sync`, default `true`): the account's custom terms (`GET /v1/terms`, with an ETag) on start
  and every 5 minutes (every 15 s while there is no usable copy), on a daemon thread, applied locally before anything
  leaves (the file wins on a duplicate value) and kept in memory only. The account's policies (`GET /v1/policies`)
  are read for the log only, never applied. Nothing is ever uploaded. A key the gate refuses to sync with (403 without
  the `sync` scope, or 401) is an invalid config under `fail_mode: closed` — create a key with policy sync allowed,
  or set `remote.sync: false` — and a warning under open, which goes on judging on the hosted gate with the terms in
  force (the summary counts those requests). A transient failure, or a list over the hosted API's limits (1,000
  terms; a value or category over 256 bytes; a category not `[A-Z][A-Z0-9_]*`), keeps the last copy; with none,
  closed judging sends nothing (`hosted.sync_unavailable`, or `hosted.rate_limited` when the rate limit refused the
  sync to the end of its retries) until a sync succeeds. A changed list applies even under an
  unchanged `terms_version`. Stream errors are read by the contract's stable `code`.

Configuration (`QUIS_CONFIG`, else `$XDG_CONFIG_HOME/quis/config.yaml`, else `~/.config/quis/config.yaml`; env
`QUIS_*`; flags — in that order of increasing priority) is the §7 schema: `policies.user`, `policies.document`, `judge_system`, `judge_tools`, `fail_mode`,
`restore.tool_calls` / `restore.categories` / `restore.taint`, `custom_terms`, `names`, `remote` (`url`, `api_key_env`,
`timeout_ms`, `sync`; hybrid mode, above). `egress_guard` (`QUIS_EGRESS_GUARD`) is read and checked, and not used: this
package never asks before a secret goes back into a tool call, so an application that runs such calls has to. An invalid value or
unknown key, at any level, fails closed (`config.invalid`). The env names are `quis`'s (`QUIS_POLICY_USER`,
`QUIS_POLICY_DOCUMENT`, …); the old `QUIS_POLICIES_*` names are a problem that names the new one, and
`QUIS_CUSTOM_TERMS` is refused (custom terms belong in the config file). A term over 1,024 bytes once NFKC-normalised
(the form the engine matches) is refused, in the file and in an `AamConfig` built in code, as quis, TypeScript and the
hosted gate do. Python measures with its own `unicodedata`: on a Python older than Unicode 17.0 a few recently assigned
characters measure longer, so such a term can be refused here and accepted elsewhere, never the other way round.

**Personal names** (`names`, default `false`; `QUIS_NAMES`; `AamConfig(names=True)`, `judge(..., names=True)`). Experimental, and off by default. On,
the engine also finds personal names (`sensitive.person`) and obfuscates them into `PERSON_n`
placeholders under `aam.user` and `aam.document`; replies restore them like any other placeholder.
It is best effort and measured: on real prompts about nine in ten of the words it marks are names
(precision about 0.90: 0.912 and 0.902 on two measured samples of real prompts, below the 0.95 set before measuring), and it misses some names. Known limit: the
session renames every later occurrence of an obfuscated name, across turns, so a name that is also
an everyday word ("Frank") is renamed where it is a word ("Frank feedback") once it was a name in
an earlier turn.

### What gets restored (§4.5)

- **Only what AAM sent.** A reply is restored with the placeholders AAM itself emitted into the request it
  answers — by obfuscating a judged segment, or by forward-mapping an original (re-sent history, the system
  prompt, tool-call arguments) — never with the whole session map. Typing `SECRET_1` gets `SECRET_1` back,
  even in a session that knows it.
- **A new placeholder never takes a name the session has seen** (decided 2026-11-16). Every request is walked
  once more first (`prepare_request` runs `build` twice in every mode now; a text the session already reserved
  is not scanned again).
  - **What it reserves:** every placeholder-shaped word of every text, for the session. That covers tool-call
    arguments (decoded) and the readable text of thinking, compaction and reasoning blocks.
  - **Placeholder-shaped:** a word matching `scan.placeholder_words`, a maximal run of ASCII `[A-Za-z0-9_]`
    matching `^[A-Z][A-Z0-9_]*_[1-9][0-9]*$`. It is read as typed and as sent: `SECRET_<U+200B>1` counts as
    `SECRET_1`.
  - **Numbering:** a new secret's number is past all of these and every number issued, so
    `the old key was SECRET_1; new sk-…` goes out as `… new SECRET_2`. A literal is never emitted for a new
    original, so it is never restored.
  - **Exact, in one range:** a session issues numbers 1 to 999,999,999 per category. It keeps the exact numbers
    reserved above each counter, never a floor, so a literal costs one number: after a planted literal at the very
    top of the range the next key is still `SECRET_1`. A literal past the range (ten digits or more) is ignored, and
    so is one whose category is longer than 256 bytes (the config refuses a longer custom-term category).
  - **Bounded:** at most 4,096 reserved numbers per session. **A text holding 4,097 or more distinct
    placeholder-shaped words turns off tool-call values for the rest of the session:** the words past the cap taint
    it (`session.literals_tainted`, `aam.placeholder_literals` in the summary), and no placeholder of any category is
    restored into tool-call arguments from then on, whatever `restore.taint` says. Prose still is, and nothing is
    rejected or sent raw.
  - **Past the range:** only issuing a name moves a counter, so this is out of reach in practice; a new name past it
    would be refused with `aam.placeholders_exhausted`, whatever `fail_mode` says, with a reply that says to start a
    new session.
  - **One request:** make the system prompt and the messages one request (`prepare_request`), as the bundled
    integrations do.
  - **Known originals:** a known original keeps its placeholder. Every `prepare_*` call returns `Prepared.restore` for what it emitted; for
  a request built from several calls pass one set as `emitted=` to each and restore with
  `pipeline.session.restorer(emitted)`. Clients that re-send history (chat SDKs, LiteLLM, Open WebUI,
  Circuitry prompts) get their history's placeholders emitted again. Stateful APIs that don't re-send it
  (Responses `previous_response_id`, stored Responses state) show placeholders for originals from turns not
  re-sent.
- **Tool-call arguments** are restored only for categories whose mode is `all` (`restore.tool_calls`, default
  `all`, overridden per category by `restore.categories`, e.g. `{ EMAIL: prose_only }`), and not for `SECRET`
  once the session is tainted. Prose is restored either way.
- **Taint** (`restore.taint`, default `true`, env `QUIS_RESTORE_TAINT`): after an injection signal
  (`pattern.`, `structural.`, `classifier.`) in a judged document — a tool result, a retrieved chunk, an MCP
  tool definition — no `SECRET` placeholder is restored into tool-call arguments for the rest of that session.
  The summary says so. Taint does not stop an agent with a shell, and an injected instruction can still get
  an original that the conversation itself carries restored into prose.

## Integrations

| Target | File | Hooks relied on |
|---|---|---|
| LiteLLM proxy | `integrations/litellm/aam_guardrail.py` | `async_pre_call_hook`, `async_post_call_success_hook`, `async_post_call_streaming_iterator_hook`, `async_post_call_failure_hook` |
| Open WebUI | `integrations/openwebui/aam_filter.py` | `Filter.inlet`, `Filter.request`, `Filter.stream`, `Filter.outlet` |
| Circuitry | `integrations/circuitry/archangel_circuitry.py` | `Adapter.generate(*, model, prompt, timeout_seconds)` |

### LiteLLM

Copy `aam_guardrail.py` next to `litellm_config.yaml`, install the wheel in the proxy's environment, and merge
`litellm_config.snippet.yaml` (guardrail with `mode: [pre_call, post_call]`, `default_on: true`). **Run LiteLLM
1.103.2, the version it is verified against:** newer ones give their logging callbacks (Langfuse and the like) the
answer with the real values put back, 1.115.1 for one. For a
container deployment of the stock LiteLLM image use the `Dockerfile` beside it: build context is the repo root, and the
proxy config is mounted at `/app/config.yaml` at run time, not baked in (see its header). Behaviour:

- user text → `aam.user`; tool results → `aam.document`, every text-bearing part of them (nested documents
  and search results, Anthropic server-tool results such as `web_fetch_tool_result` and `mcp_tool_result`
  in assistant turns, Responses outputs such as `mcp_call.output`); context a tool injects into a user
  message — Claude Code's leading `<system-reminder>` blocks — → `aam.document`; assistant text →
  forward only, and its tool calls go back as the model wrote them, though the client holds them with the values
  (§4.4; pass the call's id to `restore_json` and `restore_json_text`); system prompt untouched unless `judge_system`; thinking blocks, images, signed or
  encrypted blocks (including `web_search_tool_result`) are never touched. Unknown content types, items
  or roles are withheld whole (`[withheld by Archangel Michael]`), never sent unjudged, unless one holds
  nothing but a type name: key names, ids and nested objects can carry text, so only known binary parts
  are exempt.
- Tool definitions (`tools`, legacy `functions`), by `judge_tools` (`mcp` | `all` | `none`, default `mcp`; env
  `QUIS_JUDGE_TOOLS`): MCP tools — names starting `mcp__`, Responses `type: "mcp"` (its `server_description`),
  Anthropic `mcp_toolset` — have their description and every parameter description judged as documents.
  Built-in definitions are vendor-authored and forwarded as written, like the system prompt.
- Quoted outside text in any role — citations' `cited_text`, `document_title`, `title`, and url-citation
  annotation titles — is judged as a document. OpenAI `prediction.content` and Responses `prompt.variables`
  are judged as user text; a rejected one is withheld, since it is not the newest user turn.
- An invalid AAM config fails closed whatever `fail_mode` says: the guardrail stays loaded and rejects every
  request with `config.invalid`, listing every problem by field and rule — never a value, and never a key
  you wrote. It never falls back to defaults, which would silently drop your custom terms. (LiteLLM itself
  would log a guardrail that fails to start and serve traffic without it.)
- Only the newest user turn can reject. By default the proxy answers chat completions with a synthesized
  assistant message (`mock_response`, streaming or not) and never calls the upstream; `on_reject: error`
  returns HTTP 400. `/v1/messages` and `/v1/responses` always get HTTP 400; `/v1/completions` always gets a
  synthesized completion (LiteLLM logs that endpoint's raw body on any other error, so a 400 there would leak).
- Every copy of the request LiteLLM keeps for logging — `proxy_server_request.body` and the logging object's
  `messages`/`input`/`prompt`, which LiteLLM builds from the raw body before guardrails run — is pointed at
  what AAM let through, on success and on every rejection path. Responses are restored on a *copy*, so
  LiteLLM's logging callbacks only ever see what the model saw. Canary tests cover each route, streamed and not.
- Restore is per call: what AAM emitted into that request's fields. The call is named by a random token AAM puts
  into LiteLLM's request metadata (`aam_call`, overwriting any client value), never by the client's
  `x-litellm-call-id`. Guardrail options
  `restore_tool_calls`, `restore_categories` and `restore_taint` set the §7 `restore` keys. Inline settings are
  the flags layer and override the config file and environment, so the snippet ships them commented out:
  uncomment only what you mean to override.
- Sessions: header `x-quis-session` (also `x-openwebui-chat-id`, `x-litellm-session-id`, LiteLLM's
  `session_id`), namespaced by the authenticated API key and the end user (`x-openwebui-user-id`, the
  key's end user, or the body's `user`); without one each request is its own session (re-judging history
  is deterministic, so placeholders still line up within the request). **One API key is one trust
  domain**: whoever holds it and knows a conversation id can join that session, so give each person or
  tenant their own key. A proxy without auth (no `master_key`) never shares a session between requests.
- Behind Open WebUI (`x-openwebui-chat-id` present), `<source>` blocks inside a `<context>` block, in user
  or system messages, are judged as documents. The guardrail cannot see who wrote that framing: a user who
  types the whole `<context><source>…</source></context>` framing gets an injection inside it censored
  rather than rejected (it still never reaches the model unjudged). Without the header, everything in a
  user message is judged as the user's.
- Limits: a text segment over `max_segment_bytes` (default 1 MiB, about a second of engine time) is never
  judged and fails closed whatever `fail_mode` says — the newest user turn is rejected
  (`aam.segment_too_large`), anything else withheld. Text already judged under the same rules is never judged
  again: the judgment cache holds at most `cache_bytes` per conversation (default 32 MiB, sized for a 20 MB
  conversation), and the conversations of one store (`PipelineStore`: the LiteLLM guardrail's sessions, Open WebUI's
  chats) at most `cache_bytes_total` together (default 1 GiB, `STORE_CACHE_BYTES`; past it the least recently used
  conversations' oldest judgments go first). It is keyed by a SHA-256 digest of the text and what decides its
  judgment (policy and version, synced terms, target model) and keeps no text it was given: nothing for a text the
  judgment left unchanged, else its session text between the first and last change (the session holds the
  originals). When full, the least recently used judgments go first, but never one the current request has used,
  so a conversation larger than the cache re-judges only what does not fit. Judging runs on a worker thread
  (`asyncio.to_thread`), so a large prompt does not stall the proxy's other requests.
- Routes: `/chat/completions` (restore: JSON and SSE chunks, tool-call arguments buffered whole),
  `/completions`, `/v1/messages` (Anthropic: JSON and SSE), `/responses` (judging and non-streaming
  restore only — see limitations).
- Hybrid mode (above): with `remote.url` in the AAM config the guardrail sends each request's new cleaned text to the
  hosted gate in one call, with the request's `model` as `target_model` (`anthropic/…` on `/v1/messages`, `openai/…`
  elsewhere, unless the model names its vendor, as `anthropic/claude-…` does). A hybrid problem at start — no key, or
  a key that may not sync under `fail_mode: closed` — is an invalid config: the guardrail stays loaded and rejects
  every request with `config.invalid`.
- **LiteLLM's own network traffic.** LiteLLM, not this guardrail, downloads its model price list
  (`model_prices_and_context_window.json`) from GitHub when it is imported — the `litellm` command and the stock
  image included — unless `LITELLM_LOCAL_MODEL_COST_MAP=True` is set in the proxy's environment; then it uses the copy
  bundled with the installed LiteLLM (1.103.2's `lite` and `litellm-proxy` commands also use the bundled copy). That
  is the host application's behaviour, so AAM never sets the variable: set it yourself (in the container's
  environment, say) if the proxy must not reach GitHub.

### Open WebUI

First install the wheel you built into Open WebUI's Python environment, from a local directory only —
in the image (`COPY dist/*.whl /wheels/` then `RUN PIP_FIND_LINKS=/wheels pip install --no-index archangel-aam`)
or its venv (`PIP_FIND_LINKS=<dir> pip install --no-index archangel-aam`). The filter's frontmatter has no
`requirements:` line on purpose: Open WebUI would `pip install` whatever has that name on the day it looks,
beside your keys and chats. Then paste `aam_filter.py` into Admin → Functions,
enable it and make it **global**; without the wheel it fails to load, and an unloaded filter judges nothing.
An invalid configuration — the config file or the Valves (a malformed `custom_terms` line, a bad category,
an unknown `fail_mode`, a non-positive limit) — blocks every send with `config.invalid`, listing every
problem by field or line number, never its content, whatever `fail_mode` says.
With native function calling, tool definitions reach the `request` step; Open WebUI marks MCP tools only in
the request metadata (`type: "mcp"`), and the filter uses that marker for `judge_tools` (valve, default `mcp`).
Retrieved chunks (`<source>` blocks inside the RAG template's `<context>`, in the newest user message or — with
`RAG_SYSTEM_CONTEXT` — the system message) are judged as documents in the `request` step: censored, never
rejected. `inlet` runs before Open WebUI splices them in, so everything it sees is the user's own text and is
judged with the user policy; a `<source>` block the user types cannot soften their own injection. `inlet` judges the user's turn; `request` (Open WebUI ≥ 0.11.2) re-enforces on
every model call, including retrieved chunks and tool results; `stream` and `outlet` restore with what inlet
and the request steps emitted for that message (chat id and message id). Sessions are keyed by user and chat
id, in memory. The `restore_taint` valve sets `restore.taint`; `restore.tool_calls` and `restore.categories`
come from the `config_path` file. A rejection raises, which Open WebUI shows as an error. Run one worker.
In hybrid mode (`remote.url` in the `config_path` file or `QUIS_REMOTE_URL`, and the key in Open WebUI's environment)
each model call's new cleaned text goes to the hosted gate in one call, with the chat's model as `target_model`
(`openai/<model>`, the shape of the chat body, unless the model names its vendor).
If Open WebUI fronts a LiteLLM proxy that runs the guardrail instead, set `ENABLE_FORWARD_USER_INFO_HEADERS=true`
on Open WebUI so it sends `X-OpenWebUI-Chat-Id`, which the guardrail uses as the session key. Use one of the two
integrations per path, not both.

### Circuitry

```python
from archangel_circuitry import install, wrap_adapter
handle = install()                       # every adapter build_adapter() returns — fallbacks too — is now wrapped
adapter = wrap_adapter(my_adapter)       # for RunRequest(adapter=...), which bypasses the registry
```

A rejection raises `AamRejectedError` (signal names only) instead of returning a made-up answer. Circuitry's adapter seam carries a single prompt string and no tool definitions, so `judge_tools` has nothing to judge there.
An invalid config file does not raise at setup — a host that caught that would run unjudged: the adapter,
`install()` and the runtime plugin wrap as usual and every call raises `AamRejectedError` with
`config.invalid` and the list of problems (no values).
`runtime.plugins: ["archangel_circuitry:AamRuntimePlugin"]` activates it from `config.json` but is **not
fail-closed**: any load or hook failure leaves the run unjudged. Circuitry only warns and runs on when the
plugin fails to import, when it is missing from `enabled_plugins`, or when its `on_run_start` raises.
`install()` and `wrap_adapter()` are the fail-closed routes. Installs on Circuitry's global registry are
reference-counted, so concurrent runs share one wrap (and one session) and the first to finish does not
unwrap the others; use `wrap_adapter` for a separate session per run. No Circuitry file is modified.
Each call's reply is restored with what AAM put into that call's prompt: a prompt that carries an earlier
step's restored output gets its originals back; one that only types `SECRET_1` does not.
In hybrid mode (`remote.url` in the config `install()` and `wrap_adapter()` load) each call's cleaned prompt goes to
the hosted gate with `generate`'s `model` as `target_model`, prefixed with the adapter's name (`openai/gpt-5.2`)
unless the model names its vendor.

## Privacy (§6)

Maps, originals and raw prompts live in process memory only. This package writes nothing to disk (it reads and
checks `judgment_memory` and `activity` in the shared config, which quis and pi's extension act on), opens no socket
except to the hosted gate in hybrid mode (and sends it only cleaned text), and logs no value; debug logs carry counts, signal names, roles and policy ids. (The host may store
restored text itself — Open WebUI's chat database, Circuitry's run outputs.) Every integration has a canary
test (`sk-test-CANARY-…`) that runs at maximum logging and asserts the canary is in no log line, no
logging-callback payload, no file and no upstream request; in hybrid mode a canary across every shape asserts that
no original, key, header or path reaches the hosted gate (`tests/test_hybrid_canary.py`). A Rust panic prints a fixed line, never its
payload, and the error raised to Python carries no input text.

### Who can use the shield

Restore is limited to what AAM put into each request, so typing `SECRET_1` gets nothing back. But anyone
who can put text through an AAM session shares the restore of what AAM emits into their own requests, and a
request that carries an original (re-sent history) gets it restored. The local `quis` proxy guards its
session with loopback-only access and a per-session token (§6). These integrations run inside servers that
authenticate their own callers, so the rule here is about session namespaces:

- **LiteLLM: one API key is one trust domain.** Sessions are namespaced by the authenticated key and the end
  user. Anyone holding a key who knows or guesses a conversation id (`x-quis-session`, `x-openwebui-chat-id`,
  `x-litellm-session-id`, `session_id`) can join that conversation's session. **Give every person or tenant
  their own key.** A proxy without auth (no `master_key`, JWT or OAuth) never shares a session at all: each
  request gets a throwaway one.
- **Open WebUI:** sessions are keyed by Open WebUI's authenticated user id and chat id; a chat is visible to
  its owner (and to admins with chat access, who can read the restored chat anyway).
- **Circuitry:** in-process, no caller to authenticate. Everything that runs through one installed pipeline —
  every effect and every concurrent run sharing `install()` — shares one session and its originals. Use
  `wrap_adapter` with a pipeline per run, or per user, when runs belong to different people.

## Known limits

- LiteLLM at `DEBUG` prints the client's raw body in two of its own log lines *before* any guardrail runs
  (`add_litellm_data_to_request`, `_debug_log_request_payload`). Run the proxy at INFO. The e2e canary test
  pins exactly those two functions, so any other line holding a raw value fails it.
- Open WebUI's background tasks (titles, tags, follow-ups) call the task model with the raw chat and bypass
  filters. Point the task model at a local model or disable them.
- Streaming restore covers OpenAI chat chunks and Anthropic SSE. OpenAI Responses *streaming* events are
  passed through (placeholders stay visible; nothing leaks).
- Model-mangled placeholders (`Secret_1`, `SECRET-1`) are not restored (§4.5).
- Multi-worker deployments: a restart or a different worker has no map, so replies stay as placeholders.
