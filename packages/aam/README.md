# @archangelmichael/aam

AAM core for TypeScript: `gate-core` compiled to WebAssembly, the session-stable placeholder
namespace, the scan, the stream restorer and the request pipeline. Runs in Node 22+, browsers and
workers; the core entry point imports no Node built-ins. Homepage: <https://archangelmichael.app>.

**Not on npm.** A package of this name there isn't ours. Build it from this repository, with Node 24:

```sh
git clone https://github.com/KenanKStipek/quis && cd quis
corepack enable && pnpm install --frozen-lockfile
node packages/aam/scripts/npm-pack.mjs --out /tmp/aam-npm
```

That builds and checks the three packages, into a new folder. Then, in your project (Node 22 or later, ES modules only):

```sh
npm install /tmp/aam-npm/archangelmichael-aam-[0-9]*.tgz
```

The engine ships inside the package: `wasm/aam_engine.wasm` (gate-core compiled to WebAssembly, about
3.3 MB, 1.2 MB packed) with its stamp, and `NOTICE`, the attributions of the personal-name lexicon
the engine embeds. In Node, `loadEngine()` / `loadAam()` from `@archangelmichael/aam/node` load it. In a
browser or a worker, import `@archangelmichael/aam/engine.wasm` as a URL or bytes through your bundler and
pass it to `WasmEngine.create`. Its SHA-256 is the `wasm` field of `wasm/aam_engine.wasm.stamp.json`,
and `scripts/verify-wasm.sh` rebuilds it from its sources (below).

Semantics are `docs/aam-plugin.md` §4–§7. `conformance/aam/` is the executable definition and every
vector passes here (`test/conformance.test.ts`, including every 1-, 2- and 3-way chunking through the
stream restorer), plus a seeded differential run against `reference.py` (`test/differential.test.ts`).

```ts
import { Aam, resolveConfig } from "@archangelmichael/aam";
import { loadAam } from "@archangelmichael/aam/node"; // Node only

// An invalid config never falls back to defaults: this Aam then blocks every send, and its
// rejection reply lists the problems (aam.configProblems), until the config is fixed.
const aam = await loadAam();

const request = aam.request();                       // one per outgoing model request
const r = await request.user(promptText, { newest: true });
if (r.kind === "rejected") show(r.reply);            // never call the model
else send(r.text);                                    // placeholders in, originals out of the wire

const restore = request.restore();                    // only what this request emitted
const reply = restore.text(modelText);                // text
const stream = restore.stream();                      // one per content block / choice
const args = restore.toolArgs(call.id);               // tool-call arguments (taint applies)

// Later requests hold that call with the values in it: the model gets back what it wrote.
const input = await request.historyCall(call.input, call.id);
```

**Restore only what the plugin sent** (§4.5). `aam.request()` records every placeholder its
segments emit by substitution: absorb renaming (including a cached judgment's renaming, when the
segment is re-sent) and forward mapping. Nothing scans the outgoing text. `request.restore()`
builds a `ReplyRestore` from that set, so a placeholder the caller only typed is never restored.
Text, stream and tool-call restore all come from the same dictionary. A plugin whose traffic
isn't re-sent (the browser) builds its own union of sets and calls `aam.restoreFor(set)`. The
`Aam` segment methods themselves (`aam.user`, `aam.document`, …) judge the same way but record
nothing.

**A tool call goes back as the model wrote it** (§4.4). The app keeps a call with the restored values and
sends it with every later request. The session remembers, by digest and never the value, where which
placeholder stood in each string that `restore.toolArgs(id)` or `restore.toolJson(value, id)` restored, and
`request.historyCall(input, id)` puts them back. In a string nobody remembers (after a restart, or one the
app changed), the local engine hides the values it finds, as in a document, but an attack phrase stays; known
originals are hidden too, of the simple ones (a PIN, a word) a number wherever it stands and a word where a
word names it.

**A new placeholder never takes a name the session has seen** (decided 2026-11-16). A text can
hold a placeholder-shaped word literally: an old summary that kept `SECRET_1`, a file a held-back
tool call wrote, a paste, the model's own reply. Placeholder-shaped means a maximal run of ASCII
word characters `[A-Za-z0-9_]` that matches `^[A-Z][A-Z0-9_]*_[1-9][0-9]*$`, as gate-core reads its
own input (`placeholderWords`). Words are read both as typed and as sent. gate-core drops removable
invisible characters, so `SECRET_<U+200B>1` goes out as `SECRET_1` and is reserved as `SECRET_1`.

Every text a request is handed is reserved for the session (`Session.reserve`), and so are a
thinking block's text and anything passed to `request.reserve(text)`. A new original is numbered
past every reserved number and every number the session has issued: in
`the old key was SECRET_1; new sk-…`, the new key goes out as `SECRET_2`. A literal is never
emitted for a new original, so it is never restored, in prose or in a tool call. The reservation
lasts as long as the session, so an integration that sees one text at a time (the browser) is
covered as well.

A session issues numbers 1 to 999,999,999 per category (`MAX_PLACEHOLDER_NUMBER`: nine digits,
as everywhere else). Per category it keeps the highest number issued and the exact numbers reserved
above it, never a floor. A literal costs one number, never the category: after a planted literal at the
very top of the range the next key is still `SECRET_1`. A literal past the range (ten digits or more) is
ignored, since no name can reach it, and so is one whose category is longer than 256 bytes (the config
refuses a longer custom-term category). The config, and an `Aam` given one built in code, also refuse a
term over 1,024 bytes once NFKC-normalised (the form the engine matches), as quis, Python and the hosted
gate do: `custom_terms[0].value is over 1,024 bytes once NFKC-normalised (terms are matched in that form)`.

The reserved numbers are capped at `MAX_RESERVED` (4,096) per session. **A text holding 4,097 or more
distinct placeholder-shaped words therefore turns off tool-call values for the rest of the session:**
the words past the cap taint the session (`aam.literalsTainted`, `aam.placeholder_literals` in the
summary), and from then on no placeholder of any category is restored into tool-call arguments,
whatever `restore.taint` says. Prose is still restored, and nothing is rejected or sent raw. Only
issuing a name moves a counter, so running out of numbers is out of reach in practice; past the range
a new name would be refused with `aam.placeholders_exhausted`, whatever `fail_mode` says, with a reply
that says to start a new session. A known original keeps its placeholder even when a text pastes that
same name.

Walk the request once with `request.gather(walk)` before the pass that goes out (in every mode; in
hybrid mode the same pass gathers for the hosted gate). Without it, each segment reserves its own
text as it is judged, so a literal that only a later segment holds is missed. A name the request
already emitted that a text gathered later holds literally (a second walk of the same request, as
pi does with system messages) is taken out of `request.emitted`, so it is not restored.

A known original keeps its placeholder: if a text pastes the very name the session already gave
it, the two read alike.

Known gaps, which every integration should document:
- **Prose restore within the conversation.** An injected instruction inside the conversation can
  still get an original that the conversation itself carries restored into prose. Re-sent history
  forward-maps that original again, so its placeholder is emitted into the traffic being answered.
  Restoring only what the plugin sent stops typed placeholders and placeholders from other traffic,
  not this.
- **Stateful APIs.** Providers that keep the conversation server-side instead of re-sending history
  (OpenAI `previous_response_id`, stored Responses state, Assistants threads) show placeholders for
  originals from turns that weren't re-sent.

**Taint** (`restore.taint`, default `true`; `QUIS_RESTORE_TAINT`). An injection signal (`pattern.`,
`structural.` or `classifier.`) in text judged through `document()` or `page()` taints the session
(`aam.tainted`) until `clear()`. That covers tool results, fetched pages, injected
`<system-reminder>` context and MCP tool definitions under `judge_tools`, but not the opt-in judged
system prompt. After that, `ReplyRestore` leaves `SECRET` placeholders out of tool-call arguments;
prose restore continues. Taint doesn't stop an agent that has a shell.

**`egress_guard` isn't used here.** The config file's key (and `QUIS_EGRESS_GUARD`) is read and checked
(`config.egressGuard`), so that one file works everywhere; aam-pi and quis act on it. An `Aam` never asks
before a secret goes back into a tool call. An integration that runs the calls has to do that itself.

**Don't let a kept-back placeholder be written.** A tool call that runs with `SECRET_1` in it writes that
name over the user's text. `ReplyRestore` has what an integration needs to refuse such a call:
`placeholders(text)` names the placeholders a text holds and why each stays out of tool calls
(`settings`, `literals` or `taint`; undefined: it goes in), `heldBy(file, names)` says whose values a file
already holds, `standsAsValue(text)` tells at each place whether a name or its value stands there, and
`toolJsonOnly(args, names)` restores those names alone. The first three return names, never a value. aam-pi uses
them to block the call, and to put a secret back into the file that already holds it
(`packages/aam-pi/src/safe-writes.ts`). The AI SDK middleware doesn't: there the tool runs with the
placeholder.

**Fetched pages.** Use `page()` instead of `document()` for what a web tool brought back. Nobody
reading a page sees its HTML comments, so one is a place to hide an instruction, and `page()`
censors each: one that ends in `-->` or `--!>`, and one that never ends, to the end of the page.
Everything else is judged as in `document()`, with the same policy, and the two never share a
judgment. An engine of your own gets `page: true` in its `JudgeRequest` and must throw if it can't
do it. The AI SDK middleware doesn't call it yet.

**Personal names** (`names`, default `false`; `QUIS_NAMES`; `resolveConfig({ flags: { names: true } })`, and `names: true` on a `JudgeRequest` to the engine). Experimental, and off by default. On,
the engine also finds personal names (`sensitive.person`) and obfuscates them into `PERSON_n`
placeholders under `aam.user` and `aam.document`; replies restore them like any other placeholder.
It is best effort and measured: on real prompts about nine in ten of the words it marks are names
(precision about 0.90: 0.912 and 0.902 on two measured samples of real prompts, below the 0.95 set before measuring), and it misses some names. Known limit: the
session renames every later occurrence of an obfuscated name, across turns, so a name that is also
an everyday word ("Frank") is renamed where it is a word ("Frank feedback") once it was a name in
an earlier turn.

**Per-category tool-call restore** (`restore.tool_calls`: `all` or `prose_only`, default `all`,
env `QUIS_RESTORE_TOOL_CALLS`; `restore.categories`: per-category overrides, keys
`[A-Z][A-Z0-9_]*`, file only). A placeholder is restored into tool-call arguments only when its
category's mode is `all` and taint doesn't withhold it. Prose restore is unaffected. Invalid values
or keys are config problems, so AAM fails closed (`config.invalid`).

**Hybrid mode** (`remote.url`, `docs/aam-plugin.md` §1; as in Rust's `quis`). Each judged segment
is judged locally first; then its **locally cleaned text** — the local output, placeholders in
place — goes to the hosted gate with the role's built-in policy (`aam.user` or `aam.document`) and
the request's `target_model`, so that rules for one model can be used (the service has none yet). Nothing else leaves: never an
original, a map, a custom term's value, a header or a path; the key goes only in `Authorization`
to `remote.url`, redirects are never followed, and no ambient proxy is used (the calls go through
`node:http`/`node:https` agents of their own, so `NODE_USE_ENV_PROXY` with `HTTP(S)_PROXY` never
routes the key through a proxy). The stricter verdict wins: a hosted reject rejects, hosted censor
and redact spans apply over the local placeholders, and restore stays local. The hosted answer is
checked before use: its output may only delete or censor inside the spans it reports, or put a new
placeholder where its original is (never a rewrite, added text, or a placeholder over a local one
and more; one for exactly a local placeholder is folded back to it), an allow changes nothing, and
its signal names must be signal names; anything else is `hosted.invalid`. A long text goes in
pieces of 50,000 characters plus the 4,000 around each cut (a probe withholds only for a pattern,
structural or classifier span across its cut). Texts over 50,000 characters also send the 4,000 characters around each cut (about 1,000 tokens per cut, up to 8% more), counted against the hosted allowance. Text already judged
under the same rules is never judged again: the judgment cache is keyed by a SHA-256 digest of the
text under its policy and version, the synced terms' revision and the target model, and a merged
judgment by the hosted gate's judging version too: every verdict carries `judging_version`, one value
for everything that can change the gate's verdict (its engine, rules, the policy, the account's terms,
the model's rule pack, if there is one). A merged judgment is kept under the version its verdicts carry and looked up
under the last one seen for its policy and target model, taken once per request, so when the gate's
rules change mid-process the next request judges again, once, what was judged under the old version.
A gate that sends no version (or one not of the form `[A-Za-z0-9._:-]{1,128}`) is keyed as before;
once a gate has sent one, a verdict without one (an answer it never judged, such as a fail-mode
answer) is not kept, and a pair with no version yet matches nothing kept before. It keeps no text
it was given: nothing for a text the judgment left unchanged, else the part of the output between its
first and last change; a judgment's map (its originals) stays in memory with it. It stays within a
byte budget (`cacheBytes`, default 32 MiB, sized for a 20 MB session): the least recently used
judgments go first, but never one the current request has used, so a conversation larger than the
cache re-judges only what does not fit. `cacheBudget` (a `CacheBudget`) bounds several `Aam`s'
caches together. A hosted failure is never cached. The local swap of originals for
placeholders still runs on every request.

```ts
const aam = await loadAam(); // remote.url set: the key from QUIS_API_KEY (remote.api_key_env), the terms synced once
const request = aam.request({ targetModel: targetModel("anthropic", body.model) });
await request.gather(walk);        // every new segment judged locally, then in one hosted call
const out = await walk(request);   // the pass that goes out (cached merged judgments)
```

- **Config:** `remote.url` (`https://`, or `http://` only to localhost, 127.0.0.0/8 or [::1]),
  `remote.api_key_env` (default `QUIS_API_KEY`), `remote.timeout_ms` (default 5000, 100–60000, a
  YAML integer; it bounds every call to the gate, plus time for the size of what it sends — 1 s per 256 KiB, a
  long request going in calls of at most 1 MiB, each with its own bound — though not a DNS lookup) and `remote.sync` (default `true`; a
402 on the sync is `hosted.paused` (`hosted_paused`: no active plan, and the trial allowance used up) or
`hosted.no_plan` (`plan_required`: no plan and no active trial), and a 403 the gate didn't write is `hosted.blocked`). The client verifies TLS whatever
`NODE_TLS_REJECT_UNAUTHORIZED` says. With `remote.url` set,
  both policies must be `aam.user` or `aam.document`. No key is a config problem: every send is
  blocked. An `Aam` given a config with `remote.url` but no `hybrid` is blocked too, never
  silently local.
- **`fail_mode`:** closed (the default) rejects the newest user turn with the `hosted.*` signal
  and a last line that says why, and withholds any other segment; open sends the local verdict —
  obfuscated, never the raw text — after a failure no text can cause (`openPasses`: a gate that is out
  of reach or too slow, a rate limit, a plan, a key); every other one refuses under open too. **A text
  the engine fails on is refused under both** (`engine.error`): it would fail every time. An `Engine`
  that isn't there, or didn't answer in time, says so by throwing `EngineUnavailable`; only then does
  open send the text (forward-mapped). `stats().engineErrorsSent` and `hostedErrorsSent` count what
  open sent. A policy-sync problem stops closed judging; open goes on judging
  on the hosted gate with the terms in force (counted in the summary). A synced list over the
  hosted API's limits is not applied; stream errors are read by the contract's stable `code`.
- **The cache:** merged judgments per session, keyed by policy, version, synced-terms revision,
  `target_model` and text, so re-sent history never goes to the gate again; a failure is never
  cached. Without `gather`, a segment is judged on the gate alone.
- **Policy sync:** the account's custom terms (`GET /v1/terms`, with an ETag) on start and every
  5 minutes (15 s while there is no copy), applied locally before anything leaves, in memory only,
  never uploaded. A key without the `sync` scope (403) is a config problem under closed and a
  warning under open. With no copy yet, closed judging waits: `hosted.rate_limited` when the rate
  limit refused the sync to the end of its retries (429), else `hosted.sync_unavailable`. The
  account's policies are read for status only, never applied.
- **The browser extension stays local-only:** it builds its `Aam` from `resolveConfig()` (no file,
  no environment) and never a hosted gate; the HTTP client lives in `@archangelmichael/aam/node` only.

| Module | What |
|---|---|
| `engine.ts` | The only file that talks to gate-core: `Engine` (async), `WasmEngine`, `EngineError`, `EngineUnavailable` |
| `hosted.ts` | Hybrid mode's pure steps, as aam-core's: `targetModel`, `chunks`, `remoteJudge`, `mergeVerdicts`, `apply`, `merge`, `mergeTerms`, the `HostedGate` seam and `Hybrid` (the gate and the synced terms) |
| `hosted-http.ts`, `sync.ts` | (via `@archangelmichael/aam/node`) `HttpHostedGate` (`fetch`, `/v1/process` and `/v1/process/stream`, bounded by `remote.timeout_ms`; `fetchJudgingVersion`, `GET /v1/judging-version` with an ETag, for judgment memory: judging never calls it) and `TermsSyncer` |
| `scan.ts` | The §4.2 scan — restore, forward mapping, session renaming. `restoreText`/`restoreJson` (and `StreamRestorer`/`JsonArgsRestorer`) take the caller's own map, like `quis restore --map`; a session never hands out its whole map (`sessionMaps` is test-only and not exported) |
| `session.ts` | `Session`: `absorb` and `forward` (both can report what they emitted), `restoreDict(emitted)`; counts-only `toJSON`/`inspect` |
| `restore.ts` | `ReplyRestore`: text, stream and tool-call restore for one reply from the emitted set; taint (`TAINT_CATEGORIES`, `isInjectionSignal`); what is kept back and why (`placeholders`, `heldBy`, `standsAsValue`, `toolJsonOnly`) |
| `stream.ts` | `StreamRestorer` (text), `JsonArgsRestorer` (tool-call arguments, buffered and re-serialized) |
| `aam.ts` | `Aam`: per-segment pipeline — role treatment, judgment cache, newest-turn-only rejection, withheld history, fail mode, taint, hybrid mode (`request({ targetModel })`, `request.gather`), `request()` / `restoreFor()`, count-only `summary()` |
| `count.ts` | What an `Aam` tells whoever counts its work (`AamOptions.count`): numbers, categories, signal names |
| `activity.ts`, `activity-node.ts` | (via `@archangelmichael/aam/node`) those counts as the lines and the live file `quis activity` reads (`conformance/aam/activity.json`), and `ActivityRecorder`, which writes them |
| `config.ts` | The §7 schema as a pure resolver (defaults < file < env < flags) |
| `node.ts` | `loadEngine()` (reads the bundled wasm), `loadConfig()` (`QUIS_CONFIG`, else `$XDG_CONFIG_HOME` or `~/.config` + `quis/config.yaml`, `QUIS_*`; every failure is a `ConfigError`), `loadAam()` (an `Aam` that fails closed on an invalid config; hybrid mode when `remote.url` is set), `attachHybrid()` |
| `testing.ts` | `MockObfuscatingEngine` and `MockHostedGate` for tests in this and sibling packages; `testing-node.ts` (`@archangelmichael/aam/testing/node`): a mock hosted gate on loopback (neither is published) |

## The wasm engine

`wasm/` is a plain `cdylib` crate over `apps/gate/gate-core` with a C ABI (ABI 5: `aam_alloc`,
`aam_free`, `aam_judge(ptr,len) -> len`, `aam_result_ptr`, `aam_clear_result`, `aam_build_id`,
`aam_abi_version`; JSON in, JSON out) and a hand-written loader — no wasm-bindgen. The loader
clears the result right after reading it, and the module zeroes request and response bytes it
releases, so no verdict (map included) lingers in linear memory.

**`wasm/aam_engine.wasm` is committed** so the TS packages test without a Rust toolchain, and it is
kept honest by `wasm/aam_engine.wasm.stamp.json`:

- `inputs` — sha256 over gate-core (`src`, `build.rs`, the name lexicon in `data/` that `build.rs`
  compiles, `Cargo.toml`, the `apps/gate` workspace manifest), this crate (`src`, `Cargo.toml`,
  `Cargo.lock`, `rust-toolchain.toml`) and `scripts/build-wasm.sh`: contents and repo-relative paths
  only. The build embeds it and the binary reports it from `aam_build_id()` (`WasmEngine.buildId`);
- `wasm` — sha256 of the binary;
- `toolchain` and `image` — the pinned Rust and the digest-pinned image it was built in.

`test/wasm-stamp.test.ts` recomputes the stamp (no Rust needed), asks the binary for its build id,
checks that crates shared with the gate server are at `apps/gate/Cargo.lock`'s versions and that no
local path is embedded. On drift it fails with *rebuild the wasm: pnpm --filter @archangelmichael/aam
build:wasm*.

**Rebuilding the engine needs Docker** (and node). The committed wasm comes only from
`scripts/build-wasm.sh`, which builds in one digest-pinned image (`rust:1.94.0-slim-trixie@sha256:…`,
the Rust `wasm/rust-toolchain.toml` pins, plus the wasm32 target) with the sources at one fixed path,
`/src`, so the bytes are the same from any checkout: cargo hashes a path dependency's absolute path
(gate-core) into every crate's `-C metadata`, which `--remap-path-prefix` does not reach. Only the
stamp's input files go into the container, with `apps/gate/Cargo.lock` (`wasm/Cargo.lock` is pruned
from it, keeping the gate's versions); every container path is remapped out of the binary, and the
script fails if any survives. Commit the binary, its stamp and `wasm/Cargo.lock` together.

```sh
pnpm --filter @archangelmichael/aam build:wasm      # rebuild (Docker): packages/aam/scripts/build-wasm.sh
pnpm --filter @archangelmichael/aam verify:wasm     # rebuild in a temporary copy and compare, byte for byte
cargo test --manifest-path packages/aam/wasm/Cargo.toml
```

**Anyone can verify it:** `sh packages/aam/scripts/verify-wasm.sh` rebuilds the engine in a
temporary copy of its sources, at another path, and fails unless the binary, its stamp and
`wasm/Cargo.lock` equal the committed ones, naming both hashes. The public repository's CI runs it
on every change, and each release runs it before publishing anything: the engine in pi's extension, which
every quis release brings along, is the one that these sources build. `CARGO_BUILD_JOBS` limits cargo's jobs.

**One platform: `linux/arm64`.** Both scripts pass it to Docker explicitly, and the stamp records
it. The bytes are identical from any checkout path on linux/arm64 (a Mac, and GitHub's arm64
runners in CI and the release); they are **not** claimed identical across architectures: cargo
hashes the build machine's `rustc -vV` `host:` line into the `-C metadata` of build scripts and
proc-macros, and every crate's `-C metadata` mixes in its dependencies'. On an amd64 machine Docker
emulates arm64 (slowly); an arm64 machine is quicker.

Size: 3,334,243 bytes raw, about 1.2 MB gzipped (opt-level `s`, LTO, panic=abort). Most of it is the
personal-name lexicon, the Unicode NFKC tables and the regex engine.

## Privacy

Maps, originals and raw prompts live in memory only. A `Session` and an `Aam` print as counts
(`console.log`, `util.inspect`, `JSON.stringify`); errors never echo input; config problems never echo
custom-term values. `test/privacy.test.ts` runs a canary secret through everything with the console
and storage APIs watched, and checks the core entry point for Node built-ins and storage APIs.

An `Aam` writes nothing to disk by itself. A caller can give it two things that do, both on this machine only:
judgment memory (`memory`: keyed fingerprints of what was judged, never text) and counts of what it did
(`count` tells the caller numbers, categories and signal names; `activityRecorder` from
`@archangelmichael/aam/node` writes them where `quis activity` reads them). `summary()` ends with what is kept.
aam-pi uses both. `activity.local: false` in the config file is for quis and aam-pi: this package reads and
checks the key, and an `Aam` without `count` counts nothing whatever it says.

## License

Apache-2.0; the engine embeds data whose attributions are in `NOTICE`. The package comes from this repository
alone: it is on no registry, and its manifest is `private`, so that `npm publish` refuses it.

## Packing

`scripts/npm-pack.mjs` builds the three packages (`tsc -p tsconfig.build.json` → `dist/`) and packs
them with `pnpm pack`, which applies `publishConfig` (the `dist/` entry points) and turns
`workspace:*` into the exact version; `npm pack` in a package folder would not. It then reads every tarball back and refuses one that
carries anything but the README, LICENSE, NOTICE, `dist/*.js` and `*.d.ts` and the engine, whose
engine differs from its stamp, or whose version, license, dependencies or entry points are wrong.
`scripts/npm-smoke.mjs` installs the tarballs into a scratch project and uses them with the real
engine. A quis release packs the engine and pi's extension the same way into its archives.

```sh
node packages/aam/scripts/npm-pack.mjs --out /tmp/aam-npm --license LICENSE   # test/npm-pack.test.ts
node packages/aam/scripts/npm-smoke.mjs /tmp/aam-npm                           # needs the network
```
