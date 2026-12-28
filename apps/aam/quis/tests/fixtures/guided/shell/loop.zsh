for f in ${ZDOTDIR:-$HOME}/.zshrc.d/*.zsh(N); do source "$f"; done
[[ -r "${XDG_CONFIG_HOME:-$HOME/.config}/zsh/more.zsh" ]] && source "${XDG_CONFIG_HOME:-$HOME/.config}/zsh/more.zsh"
