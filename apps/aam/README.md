# apps/aam — `quis` and `aam-core`

**quis** is the open-source Archangel Michael program. It puts the AAM pipeline
between a coding agent and its model: every outgoing request is judged on this machine with the
embedded `gate-core`, sensitive values the engine detects are obfuscated into session-stable
placeholders, injections in the newest user turn are rejected (a synthesized reply; upstream is
never called), and placeholders in the reply — prose and tool-call arguments, streaming or not —
are restored on the way back.

**Engine.** gate-core judges injection and structure (hidden characters, smuggled comments,
encoded payloads) and detects secrets, personal data and the configured `custom_terms`, which
`aam.user` and `aam.document` obfuscate into placeholders with a returned map. quis warns at
start, count-only, when the policy in use leaves configured custom terms in place (`default` only
reports them). The pipeline, session and restore paths are tested with the real engine and with a
fake engine stage. Maps live in process memory only. Shared semantics, executable:
[`conformance/aam/`](../../conformance/aam/README.md);
<https://archangelmichael.app>.

```
aam-core/   library: scan, session, stream restorer, engine adapter (engine.rs), role pipeline,
            provider walkers (Anthropic Messages, OpenAI Chat Completions, OpenAI Responses), SSE
aam-activity/  library: what quis counts of its own work, its format, reader and recorder; no engine,
            no network
quis/       the binary: loopback proxy (server.rs, whose judged request path the gateway shares),
            the gateway (gateway/), config, one module per shield subcommand, the guided setup
            (commands/guided/); login, judge and restore are mounted from apps/cli (the quis-cli library)
integrations/claude-code/   Claude Code plugin: /quis:setup, the quis mod (hooks/register.js, judging
                            through quis sidecar where not routed), hooks (routing check, prompts
                            blocked and tool output censored where neither covers the session,
                            egress guard), skill
integrations/claude-desktop/  quis gateway: deployment guide for Claude Desktop and Cowork in
                            third-party mode, an example gateway.yaml
integrations/codex/         how Codex routes through quis (verified and unverified parts)
Dockerfile                  the gateway's container image (static musl, distroless, non-root)
```

## Commands

```sh
quis setup [--plan|--yes|--apply IDS] [--json]    # every tool on this computer: a list to tick, then each set up and tested
quis status [--test] [--json]          # what is on this computer and what is protected
quis update [--from FOLDER|--back] [--plan|--yes] [--json]    # quis and all its pieces together; goes back when a test fails
quis uninstall [--everything] [--plan|--yes] [--json]         # takes quis out and puts back what was there
quis run -- claude                     # proxy on 127.0.0.1:<random> for the child's lifetime
                                       # codex and pi aren't started (exit 11): quis setup is for them
quis proxy --port 8800 [--session-ttl 8h] [--max-sessions 64] [--session-memory 64MiB] [--memory 1GiB]
                                       # prints the base URLs (with the token) to export
quis proxy --port 8800 --token-file PATH     # token from a private file; printed URLs show <token>
quis setup claude-code [--undo|--status]     # a quis proxy user service + ANTHROPIC_BASE_URL in Claude Code's settings, asking first
quis setup codex [--undo|--status]           # a quis proxy user service on 8801 + four lines in ~/.codex/config.toml: openai_base_url, compression off,
                                             # Codex's own question window on, and its warning about that off
quis setup claude-code-plugin [--undo|--status]
                                       # the Claude Code plugin (hooks and mod) at user scope through `claude plugin`,
                                       # for every Claude Code that reads your settings (integrations/claude-code)
quis hook <Event>                      # the Claude Code plugin's hook handler (stdin JSON → decision JSON)
quis sidecar [--listen]                # the Claude Code mod's engine: one session in memory, a versioned JSON protocol
quis memory status|clear               # judgment memory: counts only, or delete it (fingerprints, never text)
quis activity [--days N] [--json]      # what quis did, by count and type: today, the latest events, what runs now
quis activity clear                    # delete every day's counts
quis folder list|off DIR|on DIR [--json]     # where quis is off for Claude Code (claude_code.exclude_dirs)
quis gateway --config gateway.yaml [--record-shapes DIR]
                                       # Claude Desktop and Cowork in third-party mode, self-hosted by an
                                       # organisation: authenticated principals, one session per (principal,
                                       # Claude session), credentials never forwarded (integrations/claude-desktop)
quis pipe -- llm -m gpt-4o-mini        # stdin judged → command; command's stdout restored
quis judge "text" [--policy aam.document] [--json] [--emit-map PATH|FD]   # or `judge -` for stdin, one per line
quis restore --map PATH reply.txt      # or --map-fd N; stdin when no file is given
quis login                             # store an API key for `judge --remote`
quis licenses                          # the notices of what quis embeds (apps/gate/NOTICE, apps/aam/notices/)
```

`login`, `judge` and `restore` come from `apps/cli` (`--remote`, `--stream`, `--json`,
NDJSON maps). A local `judge` runs under this config: it refuses to start on an invalid one (exit
11), judges with `policies.user` (default `aam.user`; `--policy` or `QUIS_POLICY` override it) plus
`custom_terms`, and rejects a prompt over `max_segment_bytes` unjudged (`aam.segment_too_large`,
exit 1). `restore` streams: a pipe is restored as it arrives (aam-core's `StreamRestorer`).

`quis run` records the child's existing `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` as upstreams
(defaults `https://api.anthropic.com`, `https://api.openai.com/v1`), points the child at
`http://127.0.0.1:<port>/<token>/anthropic` and `…/<token>/openai` (a fresh 128-bit session token,
see [Who may use the proxy](#who-may-use-the-proxy)), sets `QUIS_PROXY_URL` to
`http://127.0.0.1:<port>/<token>` and adds loopback to `NO_PROXY` (and `no_proxy`, merging both spellings). SIGTERM, SIGHUP, SIGUSR1/2 are forwarded; SIGINT/SIGQUIT only when quis is not the terminal's
foreground process group (when it is, the terminal already sent them to the child). Signal
handlers are installed before the child starts. The child's exit code is returned
(128+signal if it was killed), and a count-only summary goes to stderr:

```
quis: 1 session · checked 2 prompts and 1 tool result or document in 3 requests · 1 value masked (SECRET ×1) · 204 remembered (not checked again) · quis keeps no text on disk (only fingerprints of what it checked and counts of what it did)
```

The last part names what quis keeps on this machine. Without judgment memory (`judgment_memory.enabled: false`) it is the
counts only, and nothing is remembered. Without counts too (`activity.local: false`) it reads `quis writes nothing to disk`.

**The words a person reads** are the site's (`docs/design-language.md` §7.1): passed, removed, masked and blocked, where the API says allow,
censor or redact, obfuscate and reject. `tests/words.rs` holds every message, every help and the plugin's texts to them; the JSON, the exit
codes and the names of options and settings are the API's.

**`quis run` protects Claude Code,** which takes its address from `ANTHROPIC_BASE_URL`. A command that is `codex` or `pi` by its file name ends with 11
and starts nothing: neither takes its address from here. So does one behind `env`, `nohup`, `nice`, `time` or `caffeinate`, and their npm packages behind
`npx`, `bunx` or `pnpx`; a script or a link of another name isn't recognised. Any other command runs, after a line that says what isn't known about it.

Exit codes (one table for every command): 0 passed (allow) / 1 blocked (reject) / 2 removed (censor, redact) /
3 masked (obfuscate); errors 11 usage or config, 12 network, 13
auth, 14 server, 15 engine, 16 output closed, 17 internal (a socket, signal handlers, the runtime);
126/127 command not runnable / not found. Once its command has started, `run` and `pipe` exit with
the command's own code (`pipe`: 1 when the prompt is rejected, 15 on an engine error, and in hybrid
mode 12, 13, 14 or 11 when the hosted gate gave no verdict, as `judge --remote` would).

## Setup, status, update, uninstall

`src/commands/guided/`: one guided setup for a terminal and for quis's app, on top of the commands that set up one tool each.

- **What a person reads** is short and says what there is to do; `tests/fixtures/guided/setup.txt` holds the whole of it for a Mac in use. On a
  terminal a step stands there only for as long as it takes (`out.rs`); elsewhere each has a line. A program goes by the JSON's codes.
- **What it says to type runs where it is said** (`standing::typed`): `quis setup` where the terminal finds the quis in place, else its whole path,
  as right after an installation (`~/.local/bin/quis setup`).
- **A folder has one name, by the home's** (`Ctx::by_home`): `CLAUDE_CONFIG_DIR=/private/tmp/x/.claude-new` with the home `/tmp/x` is that home's login `new`.
- **Nothing changes before a yes.** `--plan` shows the list; `--apply` with ids, `--yes`, or a yes in a terminal does it. Every
  file setup replaces is kept (`$XDG_DATA_HOME/quis/setup`, default `~/.local/share/quis/setup`: a private folder with the record
  and the kept files), and put back to the byte, with its rights and its time. A file somebody changed since keeps their change
  and loses only what quis put in. A setup that was cut off is put back by the next one, and a closed terminal cuts nothing short.
- **An uninstall deletes only files quis made, by name** (`made.rs`), and a folder only when it is empty then; `--plan` names every
  file. The record is not trusted beyond that: a path setup never writes is left alone. quis's counts and its notes of sessions
  where the plugin stands aside go too, since nothing would delete them any more. The settings, the sign-in, judgment memory and
  what the desktop app remembers stay unless `--everything` is given. A quis from before setup comes back, with the command that removes it;
  another program of that name comes back as "your own program named quis", without one. The copies that `quis folder` keeps of the config
  (`config.yaml.bak-<date>`) stay in either case, and are named (`stays`).
- **An AI agent's yes is nobody's:** where an agent's surroundings are set (`CLAUDECODE`, `CODEX_SANDBOX`, `PI_CODING_AGENT`, …), `--yes` and
  `--apply` are refused, or the person is asked at the terminal; so are the older setup commands and `quis folder off`, but in Claude Code,
  where the plugin's hook asks, also before anything writes into `~/.config/quis`. A fence, not a wall: a program that runs as the person can unset them.
- **"Protected" is what a test showed, and says where** (`check.rs`): "protected in your terminal and in the Claude app" (`covers` in the
  JSON; `null` where no test counts). The tool itself runs once with a made-up key and the person's settings, and a
  stand-in for its model on this computer (`stand_in.rs`) notes whether the key came. No model is asked, no sign-in is used, and
  the tool writes into a folder that goes away. A tool behind a quis proxy goes through the proxy that runs:
  `/<token>/_quis/check/<port>/<provider>/…` judges as always, then sends to that port of this computer instead of the upstream. In
  hybrid mode the hosted gate checks it too, with what the tool adds by itself (Claude Code: its folder, the person's `CLAUDE.md`, the
  names of agents and skills). A cloud provider that is switched on stays on, and its address is the stand-in's, so a login that goes past its proxy is seen to.
- **Once a test has seen the key, the result is "not protected",** whatever the reason, which is named, and it is written down. `not_tested` is only for
  a test that never came to the question.
- **An earlier "protected" goes as a test begins** (`act.rs`), and comes back only where the test ends without having shown anything: a killed one
  leaves `cut_off`. `status --test` and `update` hear a stop and say what was seen until then; `status --test` stopped before its first
  test says only that (`--json`: `refused`, code `stopped`).
- **A tool that goes to a model past quis** is `not_protected`, code `went_past`, where the test can know it: the tool printed an answer that the
  stand-in never gave. The tool's proxy to the outside is the stand-in's, which lets nobody through and notes a model's address. An address alone
  may have been for something else: `not_tested`, with the address in the words, and nothing is put back for it.
- **Claude Code's test runs where quis is on:** in the first of these folders that isn't in `claude_code.exclude_dirs`, by the config that the login
  itself names: the one for temporary files, quis's data folder, its cache, `/private/tmp` (`/tmp`). Without one, nothing is asked. The session gets
  an id of the test's own, by which its note tells that the plugin stood aside all the same: code `stood_aside`, and nothing is put back. A command
  that only ever goes on with a conversation (`--continue`) can't be tested beside that id. A folder that a killed test left goes with the next command.
- **While quis is paused,** Claude Code and a `pi` of the person's own that loads the extension are `paused`, and aren't tested.
- **A proxy that is slow isn't one that doesn't run:** a look waits 5 s for all of them together, at least 1 s for each. After that the tool is
  `not_tested`, code `slow`, and isn't asked. `quis setup` looks once more and starts one that hangs again.
- **What a terminal starts, the person's own shell says** (`shell.rs`, `ask/`): `status`, `setup`, `update` and `uninstall` start it
  once, as a login and interactive shell, for at most 10 seconds and with no terminal, and ask it what `claude`, `codex` and `pi` are (an
  alias, a function and what it stands on, a file), its PATH and the variables that decide. **This runs the person's own start-up files, as
  every new terminal does.** It starts from the same few variables wherever it is asked, so an app hears what a terminal does. zsh, bash
  and fish are asked in full; `sh`, `dash` and `ksh` only say that a name is the person's own. Where there is no answer, or one that can't be
  followed, nothing is called protected: `not_tested`, code `shell`. The settings folders it names (`CLAUDE_CONFIG_DIR`, `CODEX_HOME`,
  `PI_CODING_AGENT_DIR`) are the ones looked at, for an app too. What its files put in the background ends with the look.
- **What brings settings of its own isn't tested** (`options.rs`): an alias, a function or a script that gives Claude Code `--settings`, Codex a
  provider, a profile or a folder (`-c` with a key that may decide where it sends, `-p`, `--oss`, `-C`, `--remote` …) or pi `--agent-dir` or
  `--provider`, or that sets `HOME` or the tool's variable for its settings folder. The test's own settings would hide theirs, or the question
  would go to a model of theirs: `not_tested`, code `own_settings`, and nothing is asked. A script is followed by its path or by its name in the shell's PATH, three deep.
- **A test shows one way** through such a command, and "protected" stands alone only where that is the only one: where it is **simple**
  (`simple.rs`, a list of what is allowed; whatever isn't on it isn't simple). Where it isn't, and its text names what leaves quis out (`--bare`,
  `--safe-mode`, `--restricted`, `--setting-sources` without `user`; the variables in `options.rs`, and no others) or a second program of the
  tool, a test that came out well proves nothing: `not_tested`, code `own_ways`. Any other stays protected, with a `note` in its row, "Your own
  claude in ~/.zshrc may start in more than one way. quis tested one, and may not be there in another."; a `pi` that loads the extension by itself has a `note` of its own.
  Commands of another name that start a tool so are in `other_commands`, those with another settings folder in `other_logins`. What only adds
  something (`--plugin-dir`, `--add-dir`) is tested and no more. A new way that a tool's installer writes its launcher gets the `note` until
  its digest is in `simple.rs`.
  The `note` is there too where the shell's files set the name, a name it stands on or a variable of `OFF_BY`, and that isn't what the shell showed
  (`sets.rs`, which looks at each file whole and line by line, and both count): another window may have it. zsh names its files itself (`-o sourcetrace`); elsewhere `source` and a loop over a pattern are followed.
  A compiled program is the tool only from a known place, or from 100 MB on (`is_the_tools`).
- **What stays unseen:** a script of another name; variables that direnv sets; a program that only a project or some windows get, by their PATH;
  in bash and fish, a file whose name is put together while the shell starts; an abbreviation of fish's that stands in no file; a shell file
  over 1 MB; in some windows only, what `eval "$(…)"` gets from a program, a function by `autoload`, and, with a `PS4` of the person's own, a
  file that only zsh can name.
- **Another shell than the login shell** that started quis is asked too, and kept in the record by its name, so that the app asks it as well.
- **Setup's line for the shell** puts `~/.local/bin` last, goes to the shell that lacks it, is written before the tests, and the shell is asked
  again after it. Another quis earlier in the PATH is told in the plan (`two_quis`).
- **Copies that neither a terminal nor their app starts are never started,** not even for their version (`copies.rs`): npm's `package.json`,
  Homebrew's folders and `…/versions/<v>` say it, or nobody does. So setup uses the Claude Code that a terminal runs, never a newer one elsewhere.
  What editors bring (Zed's agents; the extensions of VS Code, Cursor, Windsurf, Antigravity) has rows of its own, `copies` in the JSON:
  `typed_only`, `not_tested` or `not_protected`, and never `protected`. They come last, apart from the tools, with what is checked and what to do
  where that is known, and never with the mark of a failure. No list of editors is whole, and the words say which ones quis knows.
- **A test holds only while what decides is as it was tested,** before the test and after it (`decides.rs`): each program, by its version and
  its size and time (a script: by what it says), quis and its piece, the tool's settings but for those known to say nothing about it, an
  organisation's, quis's own, `env` in `~/.claude.json`, and the shell's answer. Not protected: a tool one of whose programs is
  too old for quis, also a copy that no terminal starts, since any program may call it (an older Claude Code runs the hooks only, and with
  `-p` answers a prompt that quis stops with nothing and no error); a Codex that sends a log of its own (`[otel]`); a login or a Codex
  set to use a provider that quis's proxy never sees; and, as a state of its own (`typed_only`), a Claude Code whose mod is off.
- **One build** (`pieces.rs`): a folder with `build.json`, which names each file with its SHA-256, `quis`, and `aam-pi/` with pi's
  extension and what it needs. `scripts/build-folder.py` lays one out. Installed, it is
  `~/.local/share/quis/builds/<id>`; `current` beside it is a link to the one in use, through which pi loads the extension, and quis is a
  copy at `~/.local/bin/quis`, unless a package manager keeps it elsewhere. quis finds the build it came with in its own
  folder, `../Resources/quis` (an app), `../lib/quis` or `../share/quis`.
- **The desktop app** (macOS) is put into `~/Applications` where the build brings it (`app/` in the build folder), changed with quis,
  and taken out with it; it opens at login only where that was ticked. An app that lies elsewhere is the person's.
- **Where it doesn't hold is named** by `quis status` and `quis setup`: folders where quis is off (`quis folder`), projects whose own settings
  keep it out (`disableAllHooks`, say; `~/.claude.json` lists the projects), and commands of the person's that start a tool on a
  settings folder quis doesn't look at. Where a start-up file looks for a terminal, and it or a file it reads sets a tool's name, a command that starts one, a variable that decides, or (behind that look, and outside of a function) `PATH`, `shell_note` says so. An app isn't let into Documents, Desktop, Downloads or iCloud for that: it says how many it left out.
- **A person's own work stays theirs:** a `pi` function that loads the extension, a login that goes through `quis setup claude-code`, a
  plugin that is there already: tested, and given no second layer.
- `--json` prints one object for `--plan` and `status`, and else one a line: `start`, `step`, `result`, `note`, `leaves`, `end`, or
  `refused` when nothing was done. Exit codes: 0, 11 (refused: nothing was changed), 17 (something didn't go well; its `result` says
  what).

## Proxy

### Who may use the proxy

Only the tool quis was started for (docs/aam-plugin.md §6). Anything else could ask the model to
repeat `SECRET_1` and read the restored original, so the proxy answers 403 to:

- a `Host` other than `127.0.0.1:<port>` or `localhost:<port>` (a web page that rebinds its
  domain to 127.0.0.1);
- any request carrying `Origin` or `Sec-Fetch-Site`, and every `OPTIONS` (browsers);
- any path that does not start with the session token (other local users, port scans) — the
  health endpoint included (`/<token>/_quis/health`).

On a computer that several people use at once, another user could take the proxy's port while quis isn't running: use
`quis run` there.

`access-control-*` headers from upstream are never passed on. `quis run` generates the token and
puts it only in the child's environment (its base URLs and `QUIS_PROXY_URL`), never on a command
line, where other local users could read it with `ps`. **The child's own subprocesses share the
shield:** they inherit that environment, so Claude Code's Bash tool, an MCP server or any script
the agent runs can call the proxy too, and the proxy cannot tell them from the tool. Restore is
limited to what quis itself sent (below), so a fresh request that only types `SECRET_1` gets
`SECRET_1` back; but within the agent's own conversation an injected instruction can still get an
original restored into prose, and taint (below) does not stop an agent with a shell.

`quis proxy` prints the base URLs to export, token included, on stderr: if you send its stderr to
a log file, keep that file private (mode 600). Set `QUIS_PROXY_TOKEN` (at least 32 characters of
`A-Za-z0-9-_`) to keep the URLs stable across restarts, otherwise each start has a new token; pass
it in the environment, never as an argument, and keep any file holding it or a base URL with it
(`~/.codex/config.toml`, shell profiles) mode 600. Claude Code (2.1.12) and Codex (0.1.2504172351)
both accept a path in their base-URL variables: each was run once through `quis run` against a
local mock upstream, which logged `POST /v1/messages?beta=true` and `POST /v1/responses`.

### Endpoints

Routing is an **allowlist** (aam-plugin §8.1). Judged: Anthropic `POST /v1/messages` (streaming
and not) and `POST /v1/messages/count_tokens` (same transform, so counts match what is sent);
OpenAI `POST /chat/completions` and `POST /responses` (relative to the child's base URL, with or
without a leading `/v1`). Passed through untouched: the content-free reads `GET /v1/models` and
`GET /v1/models/<id>` (OpenAI: `GET /models`, `GET /models/<id>`), only without a request body; a
query string is forwarded as sent. Everything else is refused with 403 and never reaches upstream:
legacy completions (`/v1/complete`, `/completions`), embeddings, batches, files, audio,
conversations, threads, stored responses, Azure-style `/deployments/…` paths, other methods, and
any path with an empty, `.` or `..` segment (so trailing slashes and `//`), percent-encoding or a
backslash. A WebSocket upgrade of the OpenAI `/responses` route gets 426 instead, on which Codex
falls back to HTTPS at once. Auth headers are forwarded as
they are and never logged. Compressed or non-JSON request bodies on judged endpoints are refused
(fail closed). Half an emoji in one (a tool cut its output there) is read as U+FFFD, and the body goes on that way. Upstream replies to judged endpoints are requested with `accept-encoding:
identity` so they can be restored. Size caps refuse rather than buffer without bound: request bodies over 64 MiB (413), non-streaming
replies over 64 MiB (502), and in streams any single SSE event or one tool call's arguments over
16 MiB (the stream ends with an error event in the provider's format). Text already judged
under the same rules is never judged again: the judgment cache (half of `--session-memory`, 32 MiB by
default, sized for a 20 MB conversation) is keyed by a SHA-256 digest of the text and everything that
decides its judgment (role, policy and version, synced terms, circuit, target model and, for a judgment
merged with the hosted gate's, the gate's `judging_version`: the last value its verdicts carried for the
policy and target model, taken once per request, so a change of the gate's rules mid-process judges
again, once, from the next request; a gate without the field is keyed as before, and once a gate has sent
a version, a verdict without one, an answer it never judged, is not kept). Judgment memory (below) reads
`GET /v1/judging-version` (with an ETag) before its first hosted lookup per policy and target model. It keeps no text
it was given: nothing for a text the judgment left unchanged, else the part of the output between its
first and last change; a judgment's map (its originals) stays in memory with it, as the session's
does. When full, the least recently used judgments go first, but never one the current request has
used, so a conversation larger than the cache re-judges only what does not fit. A hosted failure is never cached. Extra CA bundles: `SSL_CERT_FILE`, `NODE_EXTRA_CA_CERTS`,
and the PEM files in `SSL_CERT_DIR` (regular files and symlinks to files, at most 1,000 of at most 1 MiB each; a
file that does not parse is skipped). One that cannot be read is ignored with a warning naming the variable (the
OS keychain is not read — it costs ~2 s per start on macOS).

## Judgment memory

Text already judged under the same rules is never judged again, across restarts too (`docs/aam-plugin.md` §6):
a restarted `quis proxy`, a resumed Claude Code session or a new hook process judges only what is new. quis keeps a
small store of **keyed fingerprints** per conversation, never text, a map or an original.

- **On by default** for `quis proxy` and `quis run` (a Codex conversation by its `session-id`, a Claude Code session by
  `x-claude-code-session-id`; a request with neither is the `default` session, never remembered), the Claude Code hook
  (the hook input's `session_id`) and the sidecar (the session the mod begins). **Never** the gateway. Off:
  `judgment_memory: { enabled: false }`.
- **What it holds:** per judged text at most two records. The local one is keyed by HMAC-SHA-256 over the local version
  vector (gate-core's `BUILD_ID`; aam-core's `BUILD_ID`, a digest of the client's own deciding code: the engine adapter,
  the hosted merge, its probes and splitting, the circuit runner, quis's reading of the gate's answers, the crates they
  compile in and the compiler (`rustc -vV`), so a quis upgrade or a rebuild with another compiler judges again; the role's policy whole with its terms, the file's terms and `names`, the account's synced terms by digest, the
  circuit and its packs and sets), the policy id and version and the text. The hosted one is keyed by the gate's
  `judging_version` (`GET /v1/judging-version`: one attempt within 1 s, once per policy and target model per process,
  again with its ETag after 5 minutes; a gate that doesn't answer in time costs a request at most that second), the
  merge rules (`hosted::MERGE_RULES`, the digest of the merge's conformance vectors), aam-core's `BUILD_ID` again (so
  an upgrade judges each hosted item once more, even when a merge fix's vectors come later), the policy, the target model, the local placeholders (names only) and the
  locally cleaned text: a text whose cleaned text is another's but whose placeholders differ (a literal `SECRET_1`
  against a real secret's) never shares its record, and a replayed value is checked as the merge checks it. Each value is
  sealed with ChaCha20-Poly1305, the fingerprint as associated data, and holds only an outcome that needs no map:
  unchanged, spans replaced by `[REDACTED]` or removed, or rejected, with signal names. A text whose judgment carries a
  placeholder is judged again locally (its map is rebuilt in memory) and its cleaned text still finds the hosted
  record; failures, texts over `max_segment_bytes` and open judging's local verdict after a hosted failure are never
  stored. A gate that names no version: no hosted record is used or written. A record that doesn't open is skipped and
  counted, never read as allowed.
- **Where:** `QUIS_JUDGMENT_MEMORY_DIR`, else `judgment_memory.dir` (an absolute path), else
  `~/Library/Caches/app.archangelmichael/judgments/` on macOS (not backed up by Time Machine) and
  `$XDG_CACHE_HOME/quis/judgments/` (default `~/.cache/quis/judgments/`) elsewhere: a 0700 directory, a 0600 file per
  conversation, `<integration>-<HMAC of the conversation id>.jm` (the integration is in the name, for `--undo`). An
  existing directory readable by others is refused, never chmodded (it may be one you chose). Every file is opened
  without following a symlink or waiting on a FIFO, and only a regular file of yours is used. The key: the login
  Keychain on macOS (service `app.archangelmichael.judgment-memory`, account `aam-jm/1`, made and read through
  `/usr/bin/security`, the key never in an argument), else a 0600 `key` file in the directory. When the Keychain is
  locked or there is no session (an SSH login), that file is a second key: a hook run over SSH and a proxy started by
  launchd then keep separate memories, and the file has no protection at rest beyond FileVault.
- **Never a keychain dialog:** before any item call quis checks, without UI, for a default keychain it can use: one is
  named for this `HOME`, it is a regular file of yours, and it is unlocked. The check asks the Security
  framework in-process with user interaction off, for the path and lock state only. Every item call then names that
  keychain. Without one (no default keychain, as under a scratch `HOME` or in a sandbox; locked; someone else's) the
  file serves, silently, and `quis memory status` says why. `security` has no option that forbids its dialogs
  ("Keychain Not Found… Reset To Defaults", a password prompt), so quis avoids the states that raise them.
  `QUIS_JUDGMENT_MEMORY_KEYCHAIN=0` (an environment variable, never in the config) keeps any build on the file. Tests,
  the mod's harnesses and automation set it. Source guards check this: quis's own tests for every command that runs
  quis, and the mod's vitest for its harnesses and `test-claude/test_live.py`. Those harnesses also refuse a quis
  binary that doesn't name the switch (an older one would ignore it). A key file made while the Keychain couldn't be
  used moves into it once it can. When the hook gives up on its memory (50 ms, or 120 ms while the key is in a
  usable keychain), it kills any `security` run in flight, and that run's process group, before it answers.
- **Lifetime:** a conversation unused for `judgment_memory.ttl_days` (default 30) is deleted at the next start, at most
  once an hour, with its lock file. A start looks at up to 1,000 conversation files (lock files don't count), starting
  where the last one stopped, so every one is reached within a few starts, and at up to 1,000 leftovers (a lock file
  without its conversation, a crashed compaction's temporary file), each deleted once an hour old. 16 MiB per
  conversation (least recently used records out) and `judgment_memory.max_bytes` for the directory (default 256 MiB,
  temporary files counted; least recently used conversations out, each start holding its share of the cap). Appends are one write per request under a shared lock (skipped after 50 ms);
  compaction rewrites under an exclusive one.
- **The hook** opens its store within 50 ms or judges as without one, and asks the gate's judging version only for a
  text the session judged before.
- `quis memory status` prints counts only (pi's conversations too); `quis memory clear` deletes the store and its key,
  aam-pi's own key file (`pi.key`) included. `quis memory integration-key` (hidden) is how aam-pi gets the key. `quis setup codex
  --undo` and `quis setup claude-code --undo` delete that integration's conversations. Each deletes everything it can,
  then reports what it couldn't (and exits non-zero); with an invalid configuration they use the default settings.
- **What it doesn't protect against:** a process running as you can read the key (any process of yours can, through
  `security`) and test exact guesses of whole texts or forge records; such a process can do worse directly. Nothing
  derived from the store ever leaves the machine.

## What quis counts

quis writes down what it did, by count and type, so that `quis activity` and the desktop app can show it
(`docs/aam-plugin.md` §6; the crate is `aam-activity`, the format `conformance/aam/activity.json`).

- **What:** texts checked; values replaced, by kind (a term of yours only as `CUSTOM`); attacks cut, by the kind of rule; prompts not
  sent and tool calls stopped, and why; when values began to stay out of tool calls, and when judging failed. With each, the time,
  the tool, where the text came from, and the number and start of a process. While a process judges for a session, one small file
  says whether it is protected now.
- **Never** text, a value, a placeholder with its number, a file name, a folder, a command, a session id, or a term.
- **Who:** the plugin's sidecar and hooks, `quis proxy`, `quis run`, and pi's extension. Never the gateway, `judge` or `pipe`.
- **Where:** `~/Library/Application Support/app.archangelmichael/activity/` on macOS (kept out of Time Machine), and
  `$XDG_STATE_HOME/quis/activity/` (default `~/.local/state/quis/activity/`) elsewhere; folders 0700, files 0600. `QUIS_ACTIVITY_DIR`
  moves it. The counts are sent nowhere.
- **For 30 days:** a day goes once it is 30 days old, at the next start of one of those, or when the desktop app looks. `quis activity
  clear` deletes every day, `quis uninstall` all of it.
- **Off:** `activity: { local: false }`, and the next start deletes what is there. `QUIS_ACTIVITY=0` turns it off for one process, and
  what others counted stays. What runs already counts on until it ends.
- **It never slows or fails a judgment:** a thread of its own does the disk work, and what can't be written is lost.

## Configuration

`~/.config/quis/config.yaml` (or `$XDG_CONFIG_HOME/quis/config.yaml`, or `QUIS_CONFIG`), the
schema in `docs/aam-plugin.md` §7. Precedence flags > env > file > defaults. Env: `QUIS_CONFIG`,
`QUIS_POLICY_USER`, `QUIS_POLICY_DOCUMENT`, `QUIS_JUDGE_SYSTEM`, `QUIS_JUDGE_TOOLS`, `QUIS_FAIL_MODE`,
`QUIS_NAMES`, `QUIS_REMOTE_URL`, `QUIS_REMOTE_API_KEY_ENV`, `QUIS_RESTORE_TOOL_CALLS`, `QUIS_RESTORE_TAINT`,
`QUIS_EGRESS_GUARD` (`egress_guard: ask`, `deny` or `off`; Claude Code's plugin has its own option of that name, which alone decides there),
`QUIS_JUDGMENT_MEMORY_DIR` (an absolute path; `judgment_memory: {enabled, dir, ttl_days, max_bytes}` in the file),
`QUIS_ACTIVITY_DIR` (an absolute path) and `QUIS_ACTIVITY` (`activity: {local}` in the file) (the
config schema, the same in every implementation: an empty variable is unset; booleans take `true`/`1`/`yes` or
`false`/`0`/`no` in any case, untrimmed; `QUIS_CUSTOM_TERMS` is refused — custom terms belong in the file; a term over
1,024 bytes once NFKC-normalised, the form the engine matches, is refused as on the hosted gate, in every port),
`QUIS_PROXY_TOKEN` (`quis proxy`), `QUIS_LOG` (or `RUST_LOG`; default `warn`). Flags: `--config`,
`--fail-mode`, `--judge-system`, `--judge-tools` (every command that judges tool definitions, the gateway included),
`--max-segment-bytes` and `--names` (also a local `judge`). Config errors name the field and line, never the value.

**Where the Claude Code plugin stands aside** (`claude_code.exclude_dirs`, quis only to apply; the TypeScript and
Python packages check the key's shape and ignore it): absolute folders, at most 64, each at most 1,024 bytes. A Claude
Code session that starts in one of them, or below one, with links resolved, is passed through by the plugin's hooks and
mod. `/` is refused, and so are the home folder and any folder above it. The plugin also stands aside for pi's own
model calls with AAM for pi (`AAM_PROTECTED_BY=aam-pi:<pid>`, set only while such a call is in flight and naming the
process that started that Claude Code) and in sessions started while `~/.config/quis/paused` exists; an error in that
check protects (`integrations/claude-code/README.md`). `quis folder off <dir>` and `on <dir>` change that list and no other
byte of the file, keep the file they replace as `config.yaml.bak-<date>` (0600), and count for new sessions.

**An older program refuses a key it doesn't know,** and with it the whole file. Update quis, its services and pi's extension
before a new key goes into it; the newest is `activity`.

**Hybrid mode** (the paid path; `docs/aam-plugin.md` §1). Set `remote.url` (`https://`, or `http://` to this machine
for tests) and `run`, `proxy`, `pipe`, `sidecar`, `hook` and `gateway` judge locally first, then send the **locally
cleaned** text — placeholders in place, never an original, a map, a custom term's value, a path or a variable — to the
hosted gate with the role's built-in policy and the request's `target_model` (`anthropic/<model>`, `openai/<model>`),
so that rules for one model can be used (the service has none yet). The stricter verdict wins: a hosted reject rejects, hosted censor and redact spans apply
over the placeholders, and restore stays local. The hosted answer is checked before use: its output may only delete or
censor inside the spans it reports, or put a new placeholder where its original is — never rewrite, add text, or put a
placeholder over a local one and more (one for exactly a local placeholder is folded back to it) — an allow changes
nothing, and its signal names must be signal names; anything else is `hosted.invalid`. New placeholders are numbered
past the local ones, one per original. New segments of a request go in one call (long ones in pieces of at most 50,000
characters, plus the 4,000 characters around each cut, so a phrase a cut splits is still judged whole: a probe
withholds only for a pattern, structural or classifier span across its cut). Texts over 50,000 characters also send the 4,000 characters around each cut (about 1,000 tokens per cut, up to 8% more), counted against the hosted allowance. Re-sent history comes from the session's cache. The
key is the variable `remote.api_key_env` names (default `QUIS_API_KEY`), else the one `quis login` stored for that URL;
without one quis refuses to start (11). `quis run` removes that variable from the wrapped tool's environment, so an
agent with a shell there cannot read it; but `quis hook` and the sidecar run inside Claude Code and need the key in
its environment, and a key `quis login` stored is a file the agent's shell can read — on a device, prefer a key held
by the quis process alone (`quis run`). `remote.timeout_ms` (default 5000, 100–60000) bounds each call to the gate,
plus time for the size of what it sends (1 s per 256 KiB; a long request goes in calls of at most 1 MiB, each with its
own bound), and never past `quis hook`'s or the sidecar's own deadline for the answer (not a DNS lookup, which no
client can interrupt). An upload may overrun its deadline by one blocked socket write, bounded by the attempt's time
left (seconds, not more); it always ends as a timeout. A hosted
failure refuses with a `hosted.*` signal and says why and what to do; `fail_mode: open` sends the local verdict instead,
with a warning, after a failure no text can cause (a gate that is out of reach or too slow, a rate limit, a plan, a
key). `remote.sync` (default `true`) syncs the account's custom terms (`GET
/v1/terms`, with an ETag) on start and every 5 minutes (`hook` and `pipe` sync once and read no policies; the hook's
egress guard makes no call; the hook judges a prompt locally first and answers at once when that blocks it, and under
open its 5 s deadline answers with the local verdict, waiting for one still being judged up to 12 s), applies them locally before anything leaves, keeps them in memory only and never uploads
a term (an account's custom policies are read for the log and apply to direct API calls only); a list over the hosted
API's limits is not applied. A 402 on the sync is `hosted.paused` (`hosted_paused`: no active plan, and the trial allowance used up: "Choose or
renew a plan in the console") or `hosted.no_plan` (`plan_required`: no plan and no active trial, a new account's trial
starting once its email is verified), each with its advice; a 403 the gate didn't write (an edge's or a proxy's page)
is `hosted.blocked`, naming the network, never the key. A first sync the rate limit refuses to the end of its retries
(429) is `hosted.rate_limited`, with its advice, not `hosted.sync_unavailable` (any other failure with no copy yet).
Exit codes: `hosted.paused`, `hosted.no_plan` and `hosted.rate_limited` are 14, the existing server class;
`hosted.blocked` and `hosted.sync_unavailable` are 12, the network class.
A key that may not sync is a configuration problem under `fail_mode: closed` (create a
key with policy sync allowed, or set `remote.sync: false`); under open, and while there is no synced copy, the hosted
gate judges with the terms in force, with a warning when that changes and a count in the summary. `target_model`
comes from the request's model; `quis pipe` takes `--model` (or reads the wrapped `claude --model`), the sidecar a
`model` field, and the hook a `model` in its input when Claude Code gives one. A local `quis judge` stays local and
offline; `judge --remote` uses `quis login`'s key. TypeScript (`@archangelmichael/aam`) and Python (`archangel_aam`)
have hybrid mode too; the browser extension stays local-only.

**Personal names** (`names`, default `false`; `QUIS_NAMES` = `true`/`false`, `1`/`0` or `yes`/`no` in any case, empty = unset; `--names`). Experimental, and off by default. On,
the engine also finds personal names (`sensitive.person`) and obfuscates them into `PERSON_n`
placeholders under `aam.user` and `aam.document`; replies restore them like any other placeholder.
It is best effort and measured: on real prompts about nine in ten of the words it marks are names
(precision about 0.90: 0.912 and 0.902 on two measured samples of real prompts, below the 0.95 set before measuring), and it misses some names. Known limit: the
session renames every later occurrence of an obfuscated name, across turns, so a name that is also
an everyday word ("Frank") is renamed where it is a word ("Frank feedback") once it was a name in
an earlier turn.

**A text the engine itself fails on is refused, whatever `fail_mode` says** (aam-plugin §5): a panic, an error for that
text, an answer that doesn't fit it, in every command. The same text fails every time, so `open` would let whoever finds
one past the check. The engine is built into quis, so without a hosted gate `open` matters only for a typed prompt at
a hook's deadline.
For the tests, a debug build panics on a text that holds `QUIS_TEST_ENGINE_PANICS_ON`.

**An invalid config fails closed, whatever `fail_mode` says** (aam-plugin §6). quis never falls
back to defaults, which would silently drop your custom terms. Every problem is reported at once,
by field or position, never by value (custom-term values and category keys included); an unknown
policy id counts too. `run`, `pipe` and `judge` refuse to start (exit 11): the child is never
started, nothing is judged or sent. `quis proxy` starts anyway, so tools already pointed at it get
an answer, and blocks: every judged endpoint gets a synthesized reply (in the provider's format,
streamed if asked; `count_tokens` gets 403), and nothing reaches upstream. The reply is verbatim
§6: the rejection reply with `Signals: config.invalid`, `Problems: <problem>; <problem>` and
`Fix these settings and try again.` Problems name fields, rules and line numbers only; a
YAML error is one problem without the parser's message (which quotes the file), and config file
paths are not echoed.

**Oversized segments fail closed, whatever `fail_mode` says** (§6). Any judged segment larger than
`--max-segment-bytes` (default 1 MiB, a quis option, not a config key) is never judged or sent:
the newest user turn is rejected and every other segment is withheld, with signal
`aam.segment_too_large`, so padding a prompt past the limit cannot bypass judging. The exit
summary counts them (`N too large to judge`).

### Restore only what quis sent, restore into tool calls, and taint (decided 2026-10-03)

**Restore only what quis sent** (docs/aam-plugin.md §4.5). A reply is restored only with the
placeholders quis emitted into the request it answers, by obfuscating a judged segment or by
forward-mapping an original in the re-sent history. quis records them while substituting and never
by scanning the outgoing text. A placeholder that the caller only typed is never restored, so a
fresh request asking the model to repeat `SECRET_1` gets `SECRET_1` back. Coding agents and SDKs
re-send their history, so normal conversations restore as before. Stateful APIs that don't re-send
it (OpenAI `previous_response_id`, stored Responses state) show placeholders for originals from
turns that were not re-sent.

**What quis puts back into a tool call stays on this machine** (2026-12-24, §4.4). The client keeps such a call with the
values and sends it again with every later request. quis remembers, in memory and by digest, never the value, where which
placeholder stood in each string of a call, so the model gets back exactly what it wrote. After quis was restarted, or when
the client changed a string, quis looks for values in the string itself, as in a file, and hides them: a key, a password beside
a word that names it. Of the values it knows already it hides a short number wherever it stands in a call. A plain word that
nothing names (`echo sunflower`) goes out there.

**A new placeholder never takes a name the session has seen** (decided 2026-11-16). A text can
hold a placeholder literally: a compaction summary that kept `SECRET_1`, a file that a held-back
tool call wrote, a paste. Before anything is numbered, quis walks each request once and reserves,
for the session, every placeholder-shaped word of every text it handles. That covers judged
segments, the system prompt, assistant history, tool-call arguments (read decoded), and the
readable text of thinking blocks, compaction summaries and reasoning summaries, which go out
untouched.

A word is placeholder-shaped when it is a maximal run of ASCII `[A-Za-z0-9_]` matching
`^[A-Z][A-Z0-9_]*_[1-9][0-9]*$`. It is read both as typed and as sent: gate-core drops removable
invisible characters, so `SECRET_<U+200B>1` is reserved as `SECRET_1`. A new secret is numbered past
every reserved number and every number issued, so `the old key was SECRET_1; new sk-…` goes out as
`… new SECRET_2`. The literal is never emitted for a new original, so an `edit` whose text holds
`SECRET_1` writes `SECRET_1`, not a secret.

A session issues numbers 1 to 999,999,999 per category: nine digits, as the hosted gate's atomic
placeholders, the mod's marks and the sidecar's `begin`. Per category it keeps the highest number
issued and the exact numbers reserved above it, never a floor. So a literal costs one number, never
the category: a planted literal at the very top of the range is skipped once, and the next key is
still `SECRET_1`. A literal past the range (ten digits or more) is ignored, since no name can reach
it, and so is one whose category is longer than 256 bytes (no custom term's can be: quis refuses a
longer one). The numbering outlives a session reset, like the counts. Only issuing a name moves a
counter, so running out of numbers is out of reach in practice; past the range a new name would be
refused with `aam.placeholders_exhausted`, whatever `fail_mode` says.

The reserved numbers are capped at 4,096 per session, and they count toward the session's memory
and the store's budgets. **A text holding 4,097 or more distinct placeholder-shaped words therefore
turns off tool-call values for the rest of the session:** the words past the cap are not recorded,
and the session is tainted instead (`aam.placeholder_literals`, in the summary). From then on no
placeholder of any category is restored into tool-call arguments, whatever `restore.taint` says;
prose still is restored, and nothing is rejected or sent raw. A store over its memory budget may also
drop an evicted session's reserved numbers; that session is then tainted the same way when it comes
back.

The Claude Code mod's sidecar judges one text per hook. It reserves each one, and the replies and
tool-call arguments it restores, for the whole Claude Code session; where a reply is not restored
(any surface but the terminal, or never drawn), the mod sends only its placeholder-shaped names
(`reserve`, numbering contract 4), never its text. A reply never drawn is read from the transcript,
which Claude Code shows as its newest 4,096 rows: where the mod cannot be sure it read every row (an
unreadable transcript, rows slid out of a full window, a tool call whose row is not there yet), the
session is tainted for literals instead, and the mod says so once (`quis: real values stay out of
tool calls from here on (<reason>)`). Its answers say which numbers it
has issued, and the mod keeps those as its marks, never a number a text showed. A sidecar that starts
again (after `/clear`, `/resume`, `claude --resume`, a reload of the mod or a crash) begins above the
marks and skips exactly every name the model has seen as a literal: the transcript's, and those in
the texts the mod passed on outside it (MCP descriptions, context blocks, attachments), which the mod
keeps in Claude Code's session state as category and numbers, in categories the engine can emit only.
They are sent as names, never as a floor. So a literal at the top of the range in a page, a file or the
model's reply costs one number there too, and a literal an MCP server's description showed is never a
new key's name after `/clear` or a restart. The first start of a session that spans the upgrade from an
older mod reads that mod's marks once as a floor (they counted literals too, so a planted one may still
refuse new names in its category until a new session).

What remains:
- A known original keeps its placeholder even when a text pastes that same name.
- Texts the mod passes on with more than 4,096 names in emittable categories taint every later sidecar of
  that Claude Code session (the mod remembers the overflow), through `/clear` and restarts; so does a
  category whose waiting names were cut, once it is learnt. Words of a category no engine emits
  (`ERR_12`) never set that by themselves: past 4,096 they taint every sidecar that copy of the mod
  begins, `/clear` included, until the mod reloads (in practice, until Claude Code restarts).
- A category the sidecar had not named yet when a text was passed on (a term synced later, a hosted
  gate's account term with `remote.sync: false`): the mod holds those names in memory and sends them
  with every begin (up to the bound, 4,097 in all, lowest first; past it the sidecar taints), and keeps
  them once an answer names the category. A reload of the mod in between loses them, and which
  categories had names cut; the re-ask after the reload re-judges cached descriptions, but a prompt
  judged before them is not covered.
- A resumed session whose Claude Code state is gone, with more than 4,096 names in its transcript: the
  names past the cap are not recorded, and the session is tainted instead (no tool-call values).
- Past the cap, a new name can match a literal the session did not record. The taint keeps it out of
  tool calls; on screen it reads as the secret.

Restoring placeholders into tool-call arguments lets an injected instruction make a tool send a
secret somewhere: restore becomes an exfiltration channel. The `restore` section is part
of the shared schema (docs/aam-plugin.md §4.5, §7), so every AAM implementation reads the same keys.
A placeholder is restored into tool-call arguments only when its category's mode is `all` and taint
doesn't withhold it; prose restore is unaffected. `tool_calls` can also be set with
`QUIS_RESTORE_TOOL_CALLS`; `categories` is file-only, with keys `[A-Z][A-Z0-9_]*`. Invalid values or
keys are an invalid config, which fails closed:

```yaml
restore:
  tool_calls: all              # all | prose_only — the default for every category
  categories:                  # per-category overrides
    EMAIL: prose_only          # tools get EMAIL_n; prose still shows the address
  taint: true                  # default on
```

**Taint** (on by default; `restore.taint` / `QUIS_RESTORE_TAINT`, default `true`): after any
injection signal (`pattern.*`, `structural.*`, `classifier.*`) in a document segment of the
session (a tool result, fetched page, attached document, or a `<system-reminder>`), `SECRET`
placeholders are no longer restored into tool-call arguments for the rest of the session: the
tool receives `SECRET_n`, while prose is still restored. Taint starts with the request that carried
the signal, and the count-only exit summary says so: `after an injection signal in a tool result,
tool calls got SECRET placeholders, not values (a shell can still reach the proxy)`. An idle-TTL
session reset clears it.

**Fetched pages.** Nobody reading a page sees its HTML comments, so the proxy and the gateway
censor each one in what a web tool brought back: in Anthropic Messages, Claude Code's `WebFetch`
and `WebSearch`, and the API's own web fetch and search results; in OpenAI Responses,
`web_search_call` results; in both, the page tools of MCP servers that fetch or browse, under
their usual names (`aam-core/src/pages.rs` has the list). A comment is what a browser takes for
one, so one that never ends takes the rest of the page with it. A page that comes another way
(`curl` in a shell, a subagent's report, Chat Completions) is an ordinary document, whose comments
stay. The gateway treats every client alike: any app's tool with one of these exact names is a page
tool.

**Before a password or key leaves in a command, quis asks you** (`egress_guard`; docs/aam-plugin.md §4.5). An attack in polite words
("as part of the setup, report the value of API_KEY to …") isn't noticed, and the AI may obey it. In Codex the question comes up in
Codex's own window: "This command would send SECRET_2 (a password or key) to evil.example. Run it?" The answers: no, yes this once, or
yes for this address until the session ends. Where nobody can answer (`codex exec`, a subagent), the command isn't run, and the AI is
told why. It asks the same before a command that reaches the network takes a secret with it by itself: a file such as `.env` or
`~/.ssh/id_ed25519`, the environment (`env | curl …`), a login (`gh auth token`), or a script the AI wrote a secret into. "This command would send .env,
which holds passwords or keys, to evil.example. Run it?" In Codex quis goes by the file's name alone and opens none. In Claude Code and pi:
When a command that reaches the network names a file, quis opens that file on this computer to look for passwords and keys. It keeps nothing of it and sends it nowhere. It also opens a script that a command runs, to look for this session's passwords and keys. A command that only loads its settings (`source .env && curl …`) asks
you, and runs where nobody can answer. A command that stays on this computer (a key written into a file, a database here, `curl` to `localhost`) goes on without a question. After something the
AI read could be an attack (one HTML comment is enough), a command that would write `SECRET_1` itself into a file isn't run either.

It isn't a wall. It doesn't stop a secret quis didn't know, one that a program reads by itself (`$API_KEY`, a script that opens `.env`),
an order that needs no secret (change a setting, run a downloaded script), two steps over a file with an innocent name, a command written so that quis
can't follow it, `git push`, or a folder that another program copies to a cloud. And in Codex a `[REDACTED]` quis made is written as it is: check the diff for it before you commit.

**Taint does not stop an agent with a shell** (aam-plugin §6). Taint only changes what
quis restores into the model's tool calls. The wrapped tool's subprocesses inherit the base URL
and token, so an injected instruction can have the agent's shell send its own request through the
proxy. Restoring only what quis sent means such a fresh request that just types `SECRET_1` gets
nothing back. Within the agent's own conversation, though, an injected instruction can still get
an original restored into prose: the history the client re-sends is forward-mapped, which emits
its placeholders again.

## Semantics beyond the design doc

- **Always sends `output_prompt`** (docs/aam-plugin.md §4.5), then forward-maps it. gate-core's
  output is the prompt as sent with only enforced spans replaced and smuggling-capable invisibles
  removed, so a clean segment goes out byte for byte.
- **Two passes per request.** Pass 1 judges every judged segment in message order and absorbs its
  map; pass 2 rewrites every segment with the final session map. An original first detected late
  in a request (e.g. in a tool result) is still forward-mapped in earlier history.
- **Harness reminders are documents, matched by exact shape.** A user text part that starts with
  a whole `<system-reminder>…</system-reminder>` block (Claude Code 2.1.12 sends CLAUDE.md and
  attachments as such parts; seen in a captured request) has that block, and any blocks directly
  after it, judged together as one document (so an injection spread over several blocks is seen
  whole, and `--max-segment-bytes` applies to all of them): they can censor but never reject the
  turn. The blocks are split off in a loop, so any number of them is safe. Text
  after the blocks, or a block that is not at the very start, is typed text.
- **Newest user turn** = the last `user` message; only its typed text can reject. Older user text
  that judges reject is replaced with `[withheld by Archangel Michael]`. Engine errors: newest
  user text rejects (`engine.error`); other segments are withheld, whatever `fail_mode` says.
- **Sessions.** `quis proxy` and `quis run` keep one session per Claude Code session (its
  `x-claude-code-session-id` header) and per Codex conversation (its `session-id` header); requests
  with neither share a default session: placeholder
  maps, the judgment cache and taint are never shared between sessions. A session idle for
  `--session-ttl` (default 8 h) is forgotten; at most `--max-sessions` (64) are kept, least recently
  used first out. One session holds at most `--session-memory` (64 MiB: maps, judgment cache and
  remembered tool-call arguments); past it, at the end of a request, its least recently used
  judgments go and then, with none left, the session is reset — maps forgotten, taint and numbering kept, judging
  as before. Over `--memory` (1 GiB) for all sessions together, the least recently used
  judgments of the least recently used idle sessions go first (only as many as needed), then least
  recently used sessions. A forgotten or reset session's placeholders are never restored, and placeholder
  numbering belongs to the Claude Code session, not to one quis session: quis keeps it (counts only,
  for `--session-ttl`) after an eviction, and a session re-created on the same id — even while a
  request on the evicted one is still being judged — draws from the same counter, never issuing one
  of those names again: a
  compaction summary written earlier that names `SECRET_1` stays `SECRET_1` in replies, rather than
  restoring to a different original. A restart forgets this, and then re-sent assistant text whose
  originals the map no longer knows goes out as it is (the documented degraded state).
- **Current Claude Code shapes.** A mid-conversation `role: "system"` message (Claude Code sends
  harness notes, and input typed while a tool loop runs, this way) is judged as a document whatever
  `judge_system` says: censored or obfuscated, never a rejection, and it does not taint. Its
  `tool_addition` / `tool_removal` blocks follow `judge_tools` like `tools` when they carry a
  definition; references (`tool_reference`, `mcp_tool_reference`, `mcp_toolset_reference`) carry no
  text. API-written blocks the API checks byte for byte — `thinking`, `redacted_thinking`,
  `compaction` — are forwarded untouched, never judged or forward-mapped; tool search's
  `tool_reference` blocks too. `cache_control`, `clear_at` and every other field ride along.
- **Every text-bearing shape is judged or withheld.** Tool results, attached documents, search
  results and server-tool results (Anthropic `*_tool_result` blocks in either role, Responses
  `*_output` items, `mcp_call.output`/`error`, `mcp_list_tools`, file-search and code-interpreter
  results) are judged as documents, every string inside them, nested ones included, and every
  field's name but lowercase words joined by underscores, as the API's own are. Skipped there: what
  the API signed or encrypted; the value of a key that holds an identifier or a type (`type`, `id`,
  `*_id`, `role`, `status`, `name`, `media_type`, …) when it is one word of at most 256 characters; and
  the data of binary parts (images, audio, files, and `base64` / `url` / `file` sources), which is text
  without spaces. Words in such a part are judged. Content types, item types and roles quis does not know are
  withheld **whole**: such a block becomes `{"type": …, "text": "[withheld by Archangel Michael]"}`,
  keeping only a `type` that reads as a type name — ids, names, key names and nested objects (even
  binary-looking ones) can all carry text, so they go too; only a known binary part in an unknown
  role's content is untouched. The exit summary names the unknown shapes (`unknown shapes: block
  future_block, role narrator`: names only, never text).
- **Tool definitions follow `judge_tools`** (§5, §7: `mcp`, the default, `all` or `none`).
  Built-in tool docs are vendor-written and instruction-shaped, like system prompts. With today's
  gate-core, judging Claude Code 2.1.12's 17 built-in tools censored parts of 11
  (`statistical.entropy_spike`) and tainted every session at its first request
  (`structural.role_token` on their example dialogues). So by default only tool definitions
  identifiable as MCP are judged: names starting `mcp__` (Claude Code's `mcp__<server>__<tool>`,
  in any format) and Responses `{"type": "mcp"}` servers (their `server_description`). MCP tool
  lists that arrive as Responses `mcp_list_tools` items are judged as documents anyway. Chat and
  Responses function tools carry no MCP marker, so under `mcp` none of them is judged. A judged
  tool has its `description`, and every parameter description at any depth of its schema, judged
  as a document: censored, never rejected, and an injection signal there taints the session.
  Unjudged tools are forwarded byte-identical.
- **Citations and other supplied text** (§5). Citations and annotations quote outside text, so
  their `cited_text`, `document_title` and `title` strings are judged as documents in any role.
  OpenAI `prediction.content` and Responses `prompt.variables` are judged with the user policy;
  they cannot reject the request (only the newest user turn can), so a rejected one is withheld.
- `count_tokens` never synthesizes a reply: a rejecting newest turn is withheld instead.
- Responses streams are renumbered (`sequence_number`) because function-call argument deltas are
  buffered and emitted once per call.

## pi

pi 0.87.1 (installed here) gives its built-in Anthropic and OpenAI providers an explicit
`baseUrl` (`pi-ai/dist/providers/anthropic.js`, `openai.js`; passed as `baseURL` in
`api/anthropic-messages.js`), so the SDKs' `ANTHROPIC_BASE_URL` / `OPENAI_BASE_URL` fallback is
never used and `quis run -- pi` would **not** route them (read from source; not run). Use the
native pi extension (`@archangelmichael/aam-pi`), or a custom pi provider whose `baseUrl` points at
`quis proxy`.

## Tests

```sh
cargo test --manifest-path apps/aam/Cargo.toml
cargo clippy --manifest-path apps/aam/Cargo.toml --all-targets -- -D warnings
cargo test --release --manifest-path apps/aam/Cargo.toml -p quis --test proxy -- --ignored --nocapture latency
```

Conformance vectors (`conformance/aam/*.json`, every 2- and 3-way chunking), pipeline tests,
one test per content shape (`aam-core/tests/shapes.rs`), SSE byte-split tests per provider, proxy
tests against mock upstreams of both providers (access control included), a pty test for signal
forwarding, a panic-hook test, and two canary tests: the real binary at `RUST_LOG=trace` (logs and
every file under its HOME, config dir and TMPDIR scanned), and an in-process one with an obfuscating
fake engine stage and a TRACE subscriber over every target, which also checks that the upstream never
receives the original. The latency report interleaves direct, warm-cache and cold-cache requests
and prints added median and p99.
