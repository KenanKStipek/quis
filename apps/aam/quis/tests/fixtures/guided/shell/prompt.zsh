# A prompt that ends in a dollar, and patterns with one.
setopt promptsubst extendedglob
PS1="%n %~ $"
RPS1='$(git branch 2>/dev/null)'
has() { echo "$1" | grep -q "^x$"; }
[[ $TERM == (xterm|screen)* ]] && precmd() { print -Pn "\e]0;%~\a"; }
files=(${(f)"$(print -l ~/*(#i)readme*(N))"})
price="5$ or 6$"
