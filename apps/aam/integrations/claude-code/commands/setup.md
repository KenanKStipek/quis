---
description: Send all of Claude Code through quis for good (a quis program that starts when you log in, and one line in your settings), asking first; when quis is missing, offer to download the release this plugin pins. "/quis:setup undo" puts it all back.
argument-hint: "[undo] [--port N] [--no-settings]"
disable-model-invocation: true
allowed-tools: Bash(${CLAUDE_PLUGIN_ROOT}/hooks/quis-hook.sh --setup --dry-run *)
---

# Set up quis for Claude Code

The user asked to send Claude Code through quis, Archangel Michael's program on this computer. Arguments:
`$ARGUMENTS`

What `quis setup claude-code` plans for this machine (nothing has changed yet):

!`${CLAUDE_PLUGIN_ROOT}/hooks/quis-hook.sh --setup --dry-run $ARGUMENTS`

Follow these steps exactly.

1. If the output above says quis is not installed:
   - If it has no `quis-install: would download` plan, tell the user how to get quis, using its
     own words, and stop.
   - If it has that plan (this plugin pins a quis release), show the user the plan verbatim and
     ask with AskUserQuestion: "Download quis" (the release pinned above, checked against its
     SHA-256 before anything is unpacked, into this plugin's data folder) or "Cancel". Name the
     other way from the output too (building from source). Only if they chose to
     download, run with Bash, exactly:
     `CLAUDE_PLUGIN_DATA="${CLAUDE_PLUGIN_DATA}" "${CLAUDE_PLUGIN_ROOT}/hooks/quis-install.sh"`.
     Report what it printed. If it failed, show the message verbatim and stop: do not retry it
     another way. If it succeeded, run
     `"${CLAUDE_PLUGIN_ROOT}/hooks/quis-hook.sh" --setup --dry-run $ARGUMENTS` with Bash and go on
     with step 2 using that output instead of the one above (if it still says quis is not
     installed, tell the user to restart Claude Code and run `/quis:setup` again, and stop).
   Never download quis from anywhere else, and never build anything yourself.
   Never pass `--force`.
1b. If the output above has a `quis-install: would update` plan, the quis this plugin downloaded is
   not the release it now pins (an update, or a recall of a bad release). Show the user that plan
   verbatim and ask with AskUserQuestion: "Update quis" (replace the downloaded quis with the
   pinned release, checked against its SHA-256 the same way) or "Not now". Only if they chose to
   update, run with Bash, exactly:
   `CLAUDE_PLUGIN_DATA="${CLAUDE_PLUGIN_DATA}" "${CLAUDE_PLUGIN_ROOT}/hooks/quis-install.sh" --update`.
   Report what it printed; if it failed, show the message verbatim and do not retry it another
   way. If the output says the downloaded quis was `left alone`, show that line and do nothing
   about it. Either way, go on with step 2. A quis installed another way (its own installer, cargo) is
   never updated here.
2. If the arguments contain `undo`, skip to step 6.
3. If the output above starts with `quis setup claude-code: refusing`, show the user the reason
   and stop. Do not work around it: it means their organisation's managed policy, a cloud
   provider setting, or the state of their settings file rules this out.
4. Show the user the plan above, verbatim, and ask them to choose with AskUserQuestion:
   - "Set up quis" — the whole plan;
   - "Service only" — the service, but leave Claude Code's settings alone (`--no-settings`);
   - "Cancel".
   Make clear that their Claude Code user settings (`$CLAUDE_CONFIG_DIR/settings.json`, else
   `~/.claude/settings.json`) will contain a URL with the proxy's token, which is why the file
   becomes mode 600, and that a backup is kept.
5. Only if they chose to set up, run with Bash (the arguments are the ones above, minus `undo`):
   `"${CLAUDE_PLUGIN_ROOT}/hooks/quis-hook.sh" --setup --yes [--no-settings] [--port N]`.
   Report what it printed. If it failed, show the message and suggest
   `/quis:setup undo`.
6. For `undo`: ask the user to confirm with AskUserQuestion, then run
   `"${CLAUDE_PLUGIN_ROOT}/hooks/quis-hook.sh" --setup --undo` and report what it printed.
7. Finish by telling the user to restart Claude Code: this session keeps its old routing, and
   the next session's start-up check confirms the new one.

Never read, print or ask for the token file (`~/.config/quis/proxy-token`), never call the
proxy's health endpoint yourself, and never copy the settings file's `ANTHROPIC_BASE_URL`
value into the conversation: it carries the token.
