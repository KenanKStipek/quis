# The same of a plain shell, which can't show a function: a name of the person's own is told, and the program of that
# name, which it may start.
for n in claude codex pi; do
  w=$(command -v "$n" 2>/dev/null)
  case $w in
    /* | '') ;;
    *)
      printf '%s own %s\n' "$2" "$n"
      w=$(unalias "$n" 2>/dev/null; unset -f "$n" 2>/dev/null; command -v "$n" 2>/dev/null)
      ;;
  esac
  case $w in
    /*) printf '%s file %s\n%s\n' "$2" "$n" "$w" ;;
  esac
done
printf '%s env\n' "$2"
/usr/bin/env
printf '%s end\n' "$2"
