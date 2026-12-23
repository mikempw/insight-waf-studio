# Only fixed verbs from the attended MCP runner arrive on descriptor 3.
# Compute the exact expected post-image without sending a device change.
priority_hash(){
 awk '
 $1=="ltm" && $2=="pool" && $3 ~ /^\/?Common\/qa_origin$/ {pool=1}
 pool && $1 ~ /^\/?Common\/qa_backend_b:(8443|pcsync-https)$/ {member=1}
 member && $1=="priority-group" && $2==5 {sub(/5$/, "15"); n++}
 /^}/ {pool=0; member=0}
 {print}
 END {if(n!=1)exit 1}' | digest
}
# Allow both health monitors and the VE priority ramp to settle before
# opening an approval window. The measured probes never discard failures.
sleep 20
same "$old" || exit 86
post=$(tmsh -q -c 'cd /; list recursive' | priority_hash) || exit 86
postScoped=$(scoped_ltm | priority_hash) || exit 86
read -r version build level state original scoped net <<< "$old"
new="$version $build $level $state $post $postScoped $net"
[ "$old" != "$new" ] && same "$old" || exit 87
batch "$change" && batch "$change" "$undo" && same "$old" || exit 88
echo "PLAN $old $post $postScoped"
# Only synthetic empty-lab pool and node data is exported for strict replay.
pool_export(){ tmsh -q -c 'cd /; list ltm node recursive; list ltm pool recursive'; }
pool_export | digest || exit 89
pool_export | base64 -w0 || exit 89
echo
same "$old" || exit 89
echo READY
while IFS= read -r -u 3 -t 240 verb; do
 case "$verb" in
  CLOSE) same "$old" || exit 90; exit 0;;
  INSPECT)
   current=$(snapshot) && same "$current" || exit 91
   tmsh -q show sys failover |grep -q 'Failover active' || exit 92
   ready=$(tmsh -q show sys ready) || exit 92
   for field in config license provision; do
    grep -Eq "^[[:space:]]*$field[[:space:]]+yes[[:space:]]*$" <<< "$ready" || exit 92
   done
   echo "STATE $current";;
  ARM)
   same "$old" || exit 93
   pending=yes
   echo ARMED;;
  APPLY)
   same "$old" || exit 93
   pending=yes
   tmsh -q -c "$change" && same "$new" || exit 94
   echo APPLIED;;
  INVERSE)
   same "$new" && batch "$undo" && same "$new" || exit 95
   pending=no
   tmsh -q -c "$undo" && same "$old" || exit 96
   echo REVERTED;;
  *) exit 97;;
 esac
done
exit 98
