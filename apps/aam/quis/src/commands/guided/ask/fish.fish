# What a new fish makes of a few names: see ../shell.rs. $argv[2]: the mark each part begins with.
set -l m $argv[2]
set -l todo claude codex pi
set -l seen
while set -q todo[1]
    set -l n $todo[1]
    set -e todo[1]
    contains -- $n $seen; and continue
    set -a seen $n
    if test (count $seen) -gt 4000
        builtin printf '%s more\n' $m
        break
    end
    if functions -q -- $n
        set -l text (functions -- $n | string collect)
        builtin printf '%s function %s\n%s\n' $m $n "$text"
        # What stands there as a variable, set or not for every program.
        for v in (string match -ra '\$[A-Za-z_][A-Za-z0-9_]*' -- "$text" | string sub -s 2)
            set -q $v; and builtin printf '%s var %s\n%s\n' $m $v "$$v"
        end
        # A path is one word, and no name.
        set -a todo (string match -ra '[A-Za-z0-9_./~$-]+' -- "$text" | string match -rv '[/~$]')
    end
    if command -sq -- $n
        builtin printf '%s file %s\n%s\n' $m $n (command -s -- $n)
    end
end
for n in (functions -n)
    set -l text (functions -- $n | string collect)
    string match -qr 'claude|codex|HOME=|-g?x HOME |CLAUDE_CONFIG_DIR|CODEX_HOME|PI_CODING_AGENT_DIR' -- "$text"; and builtin printf '%s login %s\n%s\n' $m $n "$text"
end
builtin printf '%s env\n' $m
/usr/bin/env
builtin printf '%s end\n' $m
