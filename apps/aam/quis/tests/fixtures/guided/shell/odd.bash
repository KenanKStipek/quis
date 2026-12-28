# What a look at quotes gets wrong easily.
bind '"\e[A": history-search-backward'
PS1='\[\e[32m\]\u\$ '
x=$'it\'s'
y=${x//\'/}
z="${y%\"}"
case $x in \'*) ;; *\") ;; esac
awk '/^#/ { print "\"" $1 }' /dev/null
cat <<-"END" >/dev/null
	it's one that "nobody closes
	END
