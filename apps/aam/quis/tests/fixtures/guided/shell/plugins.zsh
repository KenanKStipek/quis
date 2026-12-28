# A list with comments, as many keep it.
export ZSH="$HOME/.oh-my-zsh"
plugins=(
  git     # don't remove
  docker  # "daily
  z       # it's (the old) one
)
fpath=(~/.zfunc $fpath)
zstyle ':completion:*' matcher-list 'm:{a-z}={A-Z}' # that's all
