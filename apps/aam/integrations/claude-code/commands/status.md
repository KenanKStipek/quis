---
description: Is Claude Code sent through quis on this computer? What is set up and what runs, without any value.
disable-model-invocation: true
allowed-tools: Bash(${CLAUDE_PLUGIN_ROOT}/hooks/quis-hook.sh --status)
---

# quis: status

!`${CLAUDE_PLUGIN_ROOT}/hooks/quis-hook.sh --status`

Summarise the status above for the user in a few lines: whether this session is protected (the
"this environment" line), and if it is not, the one next step that fixes it — `/quis:setup`,
loading the service, restarting Claude Code, or installing quis. If the status above is missing
(the command did not run), run `"${CLAUDE_PLUGIN_ROOT}/hooks/quis-hook.sh" --status` with Bash.

The status shows states and paths only. Never read the token file or the settings file's
`ANTHROPIC_BASE_URL` value to add detail: both carry the proxy's token.
