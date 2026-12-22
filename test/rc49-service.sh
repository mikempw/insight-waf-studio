# Reserved, snapshot-backed isolated data interfaces only. fd 3 carries
# acknowledgements from the independent client, never TMSH commands.
exec 3<&0 </dev/null
unset LC_ALL
[ "$mode" = PTY ] && [[ "$first" == '17.5.1.6 0.0.25 nominal Standalone '* ]] || exit 80
ready=$(tmsh -q show sys ready) || exit 80
for field in config license provision; do
 grep -Eq "^[[:space:]]*$field[[:space:]]+yes[[:space:]]*$" <<< "$ready" || exit 80
done
tmsh -q show sys failover | grep -q 'Failover active' || exit 80
levels=$(tmsh -q list sys provision level | awk '$1=="sys"{m=$3} $1=="level"&&$2!="none"{print m}' | sort | paste -sd,) || exit 81
[ "$levels" = asm,ltm ] || exit 81
empty=$(tmsh -q -c 'cd /;list net vlan recursive;list net self recursive;list ltm node recursive;list ltm pool recursive;list ltm virtual recursive;list ltm virtual-address recursive') && [ -z "$empty" ] || exit 82
batch(){ local result; result=$(interactive_check "$@") && [ "$result" = CLEAN ] || { echo "Batch $# $result" >&2;return 1; }; }
same(){ local now; now=$(snapshot) && [ "$now" = "$1" ]; }
probe(){
 local verdict
 echo "$1"
 IFS= read -r -u 3 -t 105 verdict || return 1
 if [ "$1" = CHANGED ] && [ "$verdict" = CHANGED-FAILED ]; then
  return 2
 fi
 [ "$verdict" = "$1-OK" ]
}
batch "${create[@]}" && batch "${create[@]}" "${remove[@]}" && same "$first" || exit 83
done_count=0
states=("$first")
pending=no
cleanup(){
 local rc=$? i
 echo "Setup $done_count status $rc" >&2
 if [ "$pending" = yes ]; then
  if same "$old"; then :
  elif [ -n "$new" ] && same "$new"; then
   tmsh -q -c "$undo" && same "$old" || exit 97
  else exit 97; fi
 fi
 for ((i=done_count;i>0;i--)); do
  same "${states[i]}" || { echo "Mismatch at $i" >&2; exit 98; }
  tmsh -q -c "${remove[8-i]}" || exit 98
 done
 same "$first" || exit 99
 echo RESTORED
 exit "$rc"
}
trap cleanup EXIT
trap 'exit 96' HUP INT TERM
for line in "${create[@]}"; do
 same "${states[done_count]}" || exit 84
 tmsh -q -c "$line" || exit 84
 ((done_count+=1))
 if [ "$done_count" -le 4 ]; then sleep 3; fi
 # Do not journal a transient monitor state as the inverse target.
 if [ "$done_count" = 7 ]; then
  for attempt in {1..30}; do
   healthy=$(tmsh -q list ltm pool /Common/qa_origin members | awk '$1=="state"&&$2=="up"{n++} END{print n+0}') || exit 85
   [ "$healthy" = 2 ] && break
   sleep 1
  done
  [ "$healthy" = 2 ] || exit 85
 fi
 states[done_count]=$(snapshot) || exit 85
done
old=${states[8]}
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
