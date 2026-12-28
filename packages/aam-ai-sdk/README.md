# @archangelmichael/aam-ai-sdk

Archangel Michael as a language-model middleware for the Vercel AI SDK (`ai` v7, language model
spec v4). Homepage: <https://archangelmichael.app>.

**Not on npm.** A package of this name there isn't ours. Build it from this repository, with Node 24:

```sh
git clone https://github.com/KenanKStipek/quis && cd quis
corepack enable && pnpm install --frozen-lockfile
node packages/aam/scripts/npm-pack.mjs --out /tmp/aam-npm
```

That builds and checks the three packages, into a new folder. Then, in your project (Node 22 or later; `ai` v7 is a peer
dependency), the engine and this one in one command:

```sh
npm install /tmp/aam-npm/archangelmichael-aam-[0-9]*.tgz /tmp/aam-npm/archangelmichael-aam-ai-sdk-*.tgz ai@7
```

Always give both files in one command, also for a newer version: this one works with the engine of its own version alone. If
Node says `Cannot find package '@archangelmichael/aam'`, the engine's file is missing. Never get it from npm, where that name
isn't ours.

It takes `@archangelmichael/aam`, which brings the engine, at exactly its own version.

```ts
import { wrapLanguageModel } from "ai";
import { loadAam, loadConfig, loadEngine } from "@archangelmichael/aam/node";
import { archangelMiddleware, sessionStore, withArchangel } from "@archangelmichael/aam-ai-sdk";

// One conversation (a CLI, a desktop app): one session.
const aam = await loadAam(); // an invalid config blocks every call, listing the problems
const model = withArchangel(openai("gpt-5"), { aam });
// or: wrapLanguageModel({ model, middleware: archangelMiddleware({ aam }) })

// A server: one session per conversation, chosen per call.
const store = sessionStore({ engine: await loadEngine(), config: await loadConfig(), max: 1000 });
const shared = withArchangel(openai("gpt-5"), { session: store.get });
await generateText({ model: shared, prompt, providerOptions: { archangel: { session: conversationId } } });
store.delete(conversationId); // when the conversation ends
```

**Sessions.** With `{ aam }` the middleware is one AAM session: placeholders are stable within it
and its originals live in process memory. **A module-level `{ aam }` instance on a server shares
originals across users** — one user's reply could be restored with another user's value, and every
user's secrets accumulate in one map. On a server use `{ session }`: the session is resolved per call
from `providerOptions.archangel.session`, and a call without that key is refused (the model is not
called) rather than sharing a session. `sessionStore` keeps sessions in memory, evicting the least
recently used past `max`. Their judgment caches share one budget, `cacheBytesTotal` (default 1 GiB,
`DEFAULT_STORE_CACHE_BYTES`): each session's cache holds up to 32 MiB, and past the total the least
recently used sessions' oldest judgments go first, so the store's judgment memory is bounded whatever
`max` is (1,000 full sessions would otherwise be about 32 GiB).

**Restore only what the middleware sent** (§4.5). A reply is restored only with the placeholders
the middleware itself emitted into that call's prompt, by obfuscating a judged segment or
forward-mapping an original. The middleware re-sends history, so earlier turns' placeholders come
back with it and restore as before. A placeholder that the caller only typed (`Repeat SECRET_1`)
is never restored. Providers that keep state server-side instead of re-sending history (OpenAI
`previous_response_id`, stored Responses state) show placeholders for the turns that weren't
re-sent.

What this doesn't stop: an injected instruction inside the conversation (in a tool result, say) can
still get an original that the conversation itself carries restored into prose. The re-sent
history forward-maps that original again, so its placeholder is emitted into the call being
answered. Taint, below, covers only tool-call arguments.

**Hybrid mode** (`remote.url`; `docs/aam-plugin.md` §1). An `Aam` from `loadAam()` with
`remote.url` set (or one given `hybrid` from `attachHybrid()`) judges each call locally, then
sends the locally cleaned text of every new segment to the hosted gate in one call, with the
call's model as `target_model`: the model's provider id up to its first dot and its `modelId`
(`anthropic.messages` + `claude-opus-5-5` → `anthropic/claude-opus-5-5`; a model id that names a
vendor, `anthropic/claude-sonnet-4`, is used as is). The stricter verdict wins; restore stays
local. A hosted failure answers with the rejection reply (its last line says why); `failMode: 'open'`
sends the local verdict instead where no text can have caused it (`openPasses`). A text the engine
itself fails on is rejected either way (`engine.error`). A `sessionStore` built with `hybrid` shares the one hosted
gate and synced terms across its sessions.

**Personal names** (`names`): an experimental opt-in, off by default. Pass a config with names on,
e.g. `{ aam: { engine, config: resolveConfig({ flags: { names: true } }) } }`; the model then sees
`PERSON_n` and the caller gets the names back. Best effort: about nine in ten of the words it marks
on real prompts are names (precision about 0.90: 0.912 and 0.902 on two measured samples of real prompts, below the 0.95 set before measuring), and it misses some.

**Taint** (`restore.taint`, default on; `QUIS_RESTORE_TAINT`). An injection signal (`pattern.`,
`structural.` or `classifier.`) in a tool result, or in an MCP tool definition judged under
`judge_tools`, taints the session. From then on, `SECRET` placeholders stay placeholders in
tool-call arguments for the rest of the session, while prose restore continues. Taint doesn't stop
an agent that has a shell.

**Secrets in tool calls are yours to guard.** The config key `egress_guard` is read and checked, and not used
here: the middleware puts real values back into a tool call's input without asking, since only your
application knows what its tools do. Before one of them sends its input off the machine, ask the person.

| Hook | What it does |
|---|---|
| `transformParams` | Walks the v4 prompt with the §5 role treatment: user text → `aam.user`; text files the user attached (inline text, or `text/*` / JSON / XML bytes, decoded and re-encoded in the same form) → `aam.document`; tool results (text, JSON string leaves **and object keys**, text and text files in content outputs) → `aam.document`; assistant text and tool-call inputs → forward only; system → forward only (judged with `judge_system`) while it leads the prompt, and a system message after the conversation has started (a mid-conversation `role: "system"` message) → `aam.systemMessage`, a document that cannot taint; reasoning, binary files, file URLs and provider references, images, approvals untouched. A rejected newest user turn replaces the whole prompt with the withheld marker |
| `wrapGenerate` | Answers a rejection with a synthesized assistant reply (the model is never called). Rejections are tracked by the params object `ai` hands from `transformParams` to `wrapGenerate`, so no prompt text can fake one. Otherwise restores text parts and tool-call `input` (parse → restore strings and keys → re-serialize). Reasoning untouched |
| `wrapStream` | Same for streams: `text-delta`s through a per-id `StreamRestorer` (flushed at `text-end` or stream end); `tool-input-delta`s buffered per call and emitted once, restored, at `tool-input-end`; the final `tool-call` input restored |

Content shapes (`docs/aam-plugin.md` §5): a leading Claude Code `<system-reminder>` block in user
text is judged as a document; provider-executed tool results that arrive in assistant-role parts
(web fetch, MCP) are judged like tool-role results, as are execution-denied and approval reasons and
the string leaves of `custom` items in tool-result content; part types, tool-output types or roles
the walker does not know are **withheld** whole — unless one holds nothing but a type name — even when
they look binary: key names, ids and nested objects can carry text too (only known binary parts are exempt).
Assistant text is history (forward only), and tool calls go back as the model wrote them, with their
placeholders, though the app holds the values (§4.4), `custom` parts as such calls; reasoning and model-made files are untouched.

**Tool definitions** (`judge_tools`, §5/§7, default `mcp`): `tools` whose name starts `mcp__`, and
provider-native MCP tools (an id like `openai.mcp`, or MCP markers in their args such as a server
description) have their description, server description and every parameter description judged
as documents — censored, never a reason to reject. Every other tool definition is passed on as
the same object, byte-identical. `all` judges every tool, `none` none. (No taint is kept.)

**Quoted outside text and other request text** (§5): citation fields (`cited_text`/`citedText`,
`document_title`/`documentTitle`) anywhere in a part's or message's `providerOptions` are documents.
Call-level `providerOptions.<provider>.prediction.content` and `.prompt.variables` are user text;
they are never the newest user turn, so a rejected one is withheld.

Limits: each text part is judged on its own (a pattern split across two parts is not seen); files
given by URL (the provider fetches them), binary files, images and provider-executed tool results
are not judged. Two tool-result keys that judge to the same text are both kept (the later gets a
` (2)` suffix).

Tests (`test/`) run `generateText`/`streamText` against `MockLanguageModelV4`, including 1-, 2-, 3-,
5-character stream chunkings, and a canary test with console and storage watched.

## License

Apache-2.0. The package comes from this repository alone: it is on no registry.
