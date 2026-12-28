# What a new bash makes of a few names: see ../shell.rs. $2: the mark each part begins with; $3: this bash, to
# be asked once more as one that is started inside it, which reads .bashrc and no login file.
quis_tell() {
  local IFS=$' \t\n' m=$1 todo next n t a rest v seen=' ' told=' ' i=0
  shift
  todo=$*
  while [ -n "$todo" ]; do
    next=
    for n in $todo; do
      # A path is one word, and no name.
      case $n in *[/~$]*) continue ;; esac
      case $seen in *" $n "*) continue ;; esac
      seen="$seen$n "
      i=$((i + 1))
      [ $i -gt 4000 ] && { builtin printf '%s more\n' "$m"; next=; break; }
      t=
      if builtin alias -- "$n" >/dev/null 2>&1; then
        a=$(builtin alias -- "$n")
        t=$a
        builtin printf '%s alias %s\n%s\n' "$m" "$n" "$a"
      fi
      if builtin declare -F -- "$n" >/dev/null 2>&1; then
        a=$(builtin declare -f -- "$n")
        t="$t $a"
        builtin printf '%s function %s\n%s\n' "$m" "$n" "$a"
      fi
      if builtin type -P -- "$n" >/dev/null 2>&1; then
        builtin printf '%s file %s\n' "$m" "$n"
        builtin type -P -- "$n"
      fi
      # What stands there as a variable, set or not for every program.
      rest=$t
      while [[ $rest == *\$* ]]; do
        rest=${rest#*\$}
        v=${rest#\{}
        v=${v%%[^A-Za-z0-9_]*}
        [[ $v == [A-Za-z_]* && $told != *" $v "* ]] || continue
        told="$told$v "
        a="$v[*]"
        [ -n "${!a}" ] && builtin printf '%s var %s\n%s\n' "$m" "$v" "${!a}"
      done
      next="$next ${t//[^A-Za-z0-9_.\/~\$-]/ }"
    done
    todo=${next# }
  done
  for n in $(builtin compgen -a; builtin compgen -A function); do
    [ "$n" = quis_tell ] && continue
    a="$(builtin alias -- "$n" 2>/dev/null) $(builtin declare -f -- "$n" 2>/dev/null)"
    case $a in *claude* | *codex* | *HOME=* | *CLAUDE_CONFIG_DIR* | *CODEX_HOME* | *PI_CODING_AGENT_DIR*) builtin printf '%s login %s\n%s\n' "$m" "$n" "$a" ;; esac
  done
  builtin printf '%s env\n' "$m"
  /usr/bin/env
}
set +eu -f
quis_tell "$2" claude codex pi
if [ -n "$3" ]; then
  builtin printf '%s inner\n' "$2"
  "$3" -i -c '\builtin shopt -u expand_aliases; \builtin eval "$1"' quis "$1" "$2" ''
fi
builtin printf '%s end\n' "$2"
