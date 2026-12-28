#!/bin/sh
# Quis ut Deus — the plugin's launcher. It finds quis and hands over to it:
#
#   quis-hook.sh <Event>          exec `quis hook <Event>` with the hook's JSON on stdin
#   quis-hook.sh --file-write     PreToolUse of a file tool: exec `quis hook PreToolUse` only when the
#                                 write holds [REDACTED] (quis's own mark, or the word) or may go
#                                 into quis's own folder, by a link too
#   quis-hook.sh --locate         print where quis is (exit 1 when it is missing)
#   quis-hook.sh --setup [args]   exec `quis setup claude-code [args]` (/quis:setup)
#   quis-hook.sh --status         exec `quis setup claude-code --status` (/quis:status)
#   quis-hook.sh --sidecar [--session-start]
#                                 exec `quis sidecar --listen` with the mod's token on stdin (the mod);
#                                 --session-start: the session's first, which says whether to stand aside
#   quis-hook.sh --data-dir       print the plugin's data folder (exit 1 when it is unknown)
#   quis-hook.sh --update-check   SessionStart: one line when the quis this plugin downloaded is
#                                 not the release it pins (/quis:setup offers the replacement)
#
# All the judging lives in quis. When quis is missing, the session is not
# protected and the hooks say so once (at SessionStart) and allow everything —
# except that require_routing still blocks prompts, since an absent quis
# cannot be routing anything. Nothing here reads the prompt or prints a value.

# The plugin's data folder. Hooks get CLAUDE_PLUGIN_DATA; a command's shell and the mod's
# spawned sidecar do not, so it is derived from where Claude Code keeps an installed plugin:
# <plugins>/cache/<marketplace>/<plugin>/<version>/ holds this file's folder, and
# <plugins>/data/<id>/ is its data, <id> being <plugin>@<marketplace> with every character other
# than letters, digits, _ and - replaced by -. Only where Claude Code keeps its records
# (<plugins>/installed_plugins.json), so a checkout that merely looks like the cache derives nothing.
plugin_data() {
  if [ -n "${CLAUDE_PLUGIN_DATA:-}" ]; then
    printf '%s\n' "$CLAUDE_PLUGIN_DATA"
    return 0
  fi
  root=$(CDPATH='' cd -- "$(dirname -- "$0")/.." 2>/dev/null && pwd) || return 1
  rest=${root%/*}
  plugin=${rest##*/}
  rest=${rest%/*}
  market=${rest##*/}
  rest=${rest%/*}
  [ "${rest##*/}" = cache ] && [ -n "$plugin" ] && [ -n "$market" ] && [ -n "${rest%/*}" ] || return 1
  [ -f "${rest%/*}/installed_plugins.json" ] || return 1
  printf '%s/data/%s\n' "${rest%/*}" "$(printf '%s@%s' "$plugin" "$market" | tr -c 'A-Za-z0-9_-' '-')"
}

find_quis() {
  if [ -n "${QUIS_BIN:-}" ] && [ -x "$QUIS_BIN" ]; then
    printf '%s\n' "$QUIS_BIN"
    return 0
  fi
  found=$(command -v quis 2>/dev/null) && [ -n "$found" ] && [ -x "$found" ] && {
    printf '%s\n' "$found"
    return 0
  }
  for candidate in \
    /opt/homebrew/bin/quis \
    /usr/local/bin/quis \
    "${HOME:-/nonexistent}/.local/bin/quis" \
    "${HOME:-/nonexistent}/.cargo/bin/quis" \
    "$(plugin_data || echo /nonexistent)/bin/quis"; do
    if [ -x "$candidate" ]; then
      printf '%s\n' "$candidate"
      return 0
    fi
  done
  return 1
}

how_to_get_quis="quis is not installed on this machine. Get it with the one line at https://github.com/KenanKStipek/quis in a terminal of your own, or build it from source with Rust: cargo install --locked --path apps/aam/quis"

# The release pinned in quis-release.json (written by the release process, one layout). Read only
# where it is needed, never on the hooks' hot path. With a pin, the message names it. The values
# are checked before use: they end up inside the hooks' JSON.
pinned() {
  sed -n "s/^  \"$1\": \"\\([^\"]*\\)\",\$/\\1/p" "$pin_file" 2>/dev/null | grep -Ex "$2" | head -n 1
}
read_pin() {
  pin_file="$(dirname -- "$0")/../quis-release.json"
  pin_version=$(pinned version '[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.]+)?')
  pin_repository=$(pinned repository '[A-Za-z0-9][A-Za-z0-9-]*/[A-Za-z0-9._-]+')
  if [ -n "$pin_version" ] && [ -n "$pin_repository" ]; then
    how_to_get_quis="quis is not installed on this machine. Get it with /quis:setup, which downloads quis $pin_version from github.com/$pin_repository into this plugin's data folder and checks it against the SHA-256 this plugin pins; or build it from source with Rust: cargo install --locked --path apps/aam/quis. https://github.com/$pin_repository"
  fi
}

# Whether the file that a file tool writes may lie in quis's own folder. quis itself looks closely; this only
# tells whether to start it. A path it can't read as it stands (an escape in the JSON) may.
may_be_quiss() {
  case "$1" in
    *[Qq][Uu][Ii][Ss]* | *"${QUIS_CONFIG:-[REDACTED]}"*) return 0 ;;
  esac
  [ -n "${HOME:-}" ] || return 0
  field() { printf '%s' "$1" | sed -nE "s/^(.*[,{])?[[:space:]]*\"($2)\"[[:space:]]*:[[:space:]]*\"(([^\"\\\\]|\\\\.)*)\".*\$/\\3/p" | head -n 1; }
  file=$(field "$1" 'file_path|notebook_path')
  case "$file" in
    '') return 1 ;;
    *\\*) return 0 ;;
    '~/'*) file=$HOME/${file#"~/"} ;;
    /*) ;;
    *) file=$(field "$1" cwd)/$file ;;
  esac
  # A link's name says nothing of where it leads.
  [ -L "$file" ] && return 0
  folder=${file%/*}
  while [ -n "$folder" ] && [ ! -d "$folder" ]; do
    [ -L "$folder" ] && return 0
    case "$folder" in */*) folder=${folder%/*} ;; *) folder='' ;; esac
  done
  there=$(CDPATH='' cd -P -- "${folder:-/}" 2>/dev/null && pwd -P) || return 0
  for own in "$HOME/.config/quis" "${XDG_CONFIG_HOME:-$HOME/.config}/quis"; do
    own=$(CDPATH='' cd -P -- "$own" 2>/dev/null && pwd -P) || continue
    case "$there/" in "$own"/*) return 0 ;; esac
  done
  return 1
}

quis=$(find_quis) || quis=""

case "${1:-}" in
  --locate)
    if [ -n "$quis" ]; then
      printf '%s\n' "$quis"
      exit 0
    fi
    read_pin
    printf '%s\n' "$how_to_get_quis"
    exit 1
    ;;
  --data-dir)
    plugin_data
    exit
    ;;
  --setup)
    shift
    if [ -z "$quis" ]; then
      read_pin
      printf '%s\n' "$how_to_get_quis"
      # What /quis:setup would download, for it to offer (no network here).
      [ -n "$pin_version" ] && /bin/sh "$(dirname -- "$0")/quis-install.sh" --plan 2>&1
      exit 1
    fi
    # `/quis:setup undo` passes the bare word through.
    dry_run=0
    for arg in "$@"; do
      shift
      [ "$arg" = --dry-run ] && dry_run=1
      if [ "$arg" = undo ]; then set -- "$@" --undo; else set -- "$@" "$arg"; fi
    done
    data=$(plugin_data) || data=""
    if [ "$dry_run" = 1 ] && [ -n "$data" ] && [ "$quis" = "$data/bin/quis" ]; then
      # The quis in use is the one this plugin downloaded: after the plan, what an update would
      # replace (or why it would not), for /quis:setup to offer. Nothing when it is current.
      "$quis" setup claude-code "$@"
      status=$?
      read_pin
      [ -n "$pin_version" ] && /bin/sh "$(dirname -- "$0")/quis-install.sh" --plan --update 2>&1
      exit "$status"
    fi
    exec "$quis" setup claude-code "$@"
    ;;
  --update-check)
    # Once per session (hooks.json: SessionStart, startup, resume and fork), never on the hot path.
    cat >/dev/null 2>&1
    [ -n "$quis" ] || exit 0
    data=$(plugin_data) || exit 0
    [ "$quis" = "$data/bin/quis" ] || exit 0
    read_pin
    [ -n "$pin_version" ] || exit 0
    reported=$("$quis" --version 2>/dev/null | head -n 1)
    [ "$reported" = "quis $pin_version" ] && exit 0
    # Only a version-shaped answer is repeated: it ends up inside JSON.
    printf '%s\n' "$reported" | grep -Eqx 'quis [0-9A-Za-z.+-]+' || reported="an unknown version"
    printf '{"systemMessage": "quis: the quis this plugin downloaded reports %s, but this plugin version pins quis %s (an update, or a recall of a bad release). Run /quis:setup to replace it; it asks first."}\n' "$reported" "$pin_version"
    exit 0
    ;;
  --status)
    [ -n "$quis" ] || { read_pin; printf 'quis setup claude-code: status\n  quis: missing. %s\n' "$how_to_get_quis"; exit 0; }
    exec "$quis" setup claude-code --status
    ;;
  --sidecar)
    # --session-start: the session's first sidecar, which says whether quis stands aside in it.
    if [ -n "$quis" ]; then
      if [ "${2:-}" = --session-start ]; then
        QUIS_SIDECAR_SESSION_START=1 exec "$quis" sidecar --listen
      fi
      exec "$quis" sidecar --listen
    fi
    # The mod reads this hello line and blocks prompts, saying why. The token
    # on stdin is drained, never echoed.
    cat >/dev/null 2>&1
    read_pin
    printf '{"quis_sidecar": 1, "error": "missing", "message": "%s"}\n' "$how_to_get_quis"
    exit 1
    ;;
  --file-write)
    # Every edit comes here, so quis starts only for one that may hold a mark quis made, or
    # change quis's own settings.
    input=$(cat)
    [ -n "$quis" ] || exit 0
    case "$input" in
      *'[REDACTED]'*) ;;
      *) may_be_quiss "$input" || exit 0 ;;
    esac
    printf '%s' "$input" | "$quis" hook PreToolUse
    exit 0
    ;;
  SessionStart | UserPromptSubmit | PreToolUse | PostToolUse)
    event=$1
    ;;
  *)
    printf 'quis-hook.sh: unknown event %s\n' "${1:-(none)}" >&2
    exit 0
    ;;
esac

if [ -n "$quis" ]; then
  exec "$quis" hook "$event"
fi

# quis is missing: not protected. Drain the input so Claude Code never sees a broken pipe.
cat >/dev/null 2>&1
read_pin
case "$event" in
  SessionStart)
    printf '{"systemMessage": "quis: this session is NOT protected: %s"}\n' "$how_to_get_quis"
    ;;
  UserPromptSubmit)
    case "$(printf '%s' "${CLAUDE_PLUGIN_OPTION_REQUIRE_ROUTING:-}" | tr '[:upper:]' '[:lower:]')" in
      true | 1 | yes | on)
        printf '{"decision": "block", "reason": "quis: this session is not sent through quis (quis is not installed), and require_routing is on, so the prompt was not sent. %s", "hookSpecificOutput": {"hookEventName": "UserPromptSubmit", "suppressOriginalPrompt": true}}\n' "$how_to_get_quis"
        ;;
    esac
    ;;
esac
exit 0
