probe BEFORE && same "$old" || exit 86
batch "$change" && batch "$change" "$undo" && same "$old" || exit 87
pending=yes
new=
tmsh -q -c "$change" || exit 88
candidate=$(snapshot) && [ "$candidate" != "$old" ] || exit 89
# Only the expected single priority line may differ.
beforeHash=$(awk '{print $5}' <<< "$old")
normalized=$(tmsh -q -c 'cd /; list recursive' | awk '
 $1=="ltm" && $2=="pool" && $3 ~ /^\/?Common\/qa_origin$/ {pool=1}
 pool && $1 ~ /^\/?Common\/qa_backend_b:(8443|pcsync-https)$/ {member=1}
 member && $1=="priority-group" && $2==15 {sub(/15$/, "5"); n++}
 /^}/ {pool=0; member=0}
 {print}
 END {if(n!=1)exit 1}' | digest) || exit 90
[ "$normalized" = "$beforeHash" ] && same "$candidate" || exit 90
new=$candidate
probe CHANGED
health=$?
[ "$health" = 0 ] || [ "$health" = 2 ] || exit 91
same "$new" || exit 91
batch "$undo" && same "$new" || exit 92
pending=no
tmsh -q -c "$undo" && same "$old" || exit 93
probe REVERTED && same "$old" || exit 94
if [ "$health" = 2 ]; then echo RECOVERED_HTTP_503; fi
