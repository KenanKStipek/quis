# Commands inside of others, with comments and texts in them.
now=$(
  # it's late
  date
)
help=$(cat <<EOF
it's (me
EOF
)
greet="$(printf '%s' "it's $(whoami)")"
echo "${now:-"it's"}" >/dev/null
sum=$(( (1 << 3) + 2 ))
(( sum << 1 )) && :
old=`echo "it's"`
