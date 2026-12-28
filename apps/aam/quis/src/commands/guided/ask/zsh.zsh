# What a new zsh makes of a few names: see ../shell.rs. $2: the mark each part begins with.
emulate -R zsh
quis_tell() {
  emulate -L zsh
  local m=$1 n t rest v
  local -a todo
  local -A seen told
  shift
  todo=("$@")
  while (( $#todo )); do
    n=$todo[1]
    shift todo
    (( $+seen[$n] )) && continue
    seen[$n]=1
    (( $#seen > 4000 )) && { builtin print -r -- "$m more"; break }
    t=
    # Expanded wherever it stands in an alias.
    (( $+galiases[$n] )) && builtin print -r -- "$m global $n"
    if (( $+aliases[$n] )); then
      t=$aliases[$n]
      builtin print -r -- "$m alias $n"$'\n'"$t"
    fi
    if (( $+functions[$n] )); then
      builtin autoload +X $n >/dev/null 2>&1
      t+=" $functions[$n]"
      builtin print -r -- "$m function $n"$'\n'"$functions[$n]"
    fi
    builtin whence -p -- "$n" >/dev/null && { builtin print -r -- "$m file $n"; builtin whence -p -- "$n" }
    # What stands there as a variable, set or not for every program.
    rest=$t
    while [[ $rest == *\$* ]]; do
      rest=${rest#*\$}
      v=${${rest#\{}%%[^A-Za-z0-9_]*}
      [[ $v == [A-Za-z_]* ]] && (( ! $+told[$v] )) && (( ${(P)+v} )) || continue
      told[$v]=1
      builtin print -r -- "$m var $v"$'\n'"${(P)v}"
    done
    # A path is one word, and no name.
    todo+=(${${=t//[^A-Za-z0-9_.\/~\$-]/ }:#*[\/~\$]*})
  done
  for n in ${(k)aliases[(R)*(claude|codex|HOME=|CLAUDE_CONFIG_DIR|CODEX_HOME|PI_CODING_AGENT_DIR)*]} ${(k)functions[(R)*(claude|codex|HOME=|CLAUDE_CONFIG_DIR|CODEX_HOME|PI_CODING_AGENT_DIR)*]}; do
    [[ $n == quis_tell ]] || builtin print -r -- "$m login $n"$'\n'"$aliases[$n] $functions[$n]"
  done
  builtin print -r -- "$m env"
  /usr/bin/env
  # Where its files are; it need not tell every program.
  (( $+ZDOTDIR )) && builtin print -r -- "ZDOTDIR=$ZDOTDIR"
  builtin print -r -- "$m end"
}
zmodload zsh/parameter
quis_tell "$2" claude codex pi
