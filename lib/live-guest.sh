# Executed only inside the fixed priority MCP tool. Do not interpolate user text.
exec 3<&0 </dev/null
unset LC_ALL
same(){ local now; now=$(snapshot) && [[ "$now" = "$1" ]]; }
batch(){ local result; result=$(interactive_check "$@") && [[ "$result" = CLEAN ]]; }
priority_hash(){
 awk -v from="$1" -v to="$2" '
 $1=="ltm" && $2=="pool" && $3 ~ /^\/?Common\/qa_origin$/ {pool=1}
 pool && $1 ~ /^\/?Common\/qa_backend_b:(8443|pcsync-https)$/ {member=1}
 member && $1=="priority-group" && $2==from {sub(/[0-9]+$/, to); n++}
 /^}/ {pool=0; member=0}
 {print}
 END {if(n!=1)exit 1}' | digest
}
[[ "$mode" = PTY && "$first" == '17.5.1.6 0.0.25 nominal Standalone '* ]] || exit 80
levels=$(tmsh -q list sys provision level | awk '$1=="sys"{m=$3} $1=="level"&&$2!="none"{print m}' | sort | paste -sd,) || exit 81
[[ "$levels" = asm,ltm || "$levels" = apm,ltm ]] || exit 81
read -r version build level state full scoped network <<< "$first"
if [[ $action = rollback ]];then from=15; to=5; else from=5; to=15;fi
post=$(tmsh -q -c 'cd /; list recursive' | priority_hash "$from" "$to") || exit 82
localpost=$(scoped_ltm | priority_hash "$from" "$to") || exit 82
other="$version $build $level $state $post $localpost $network"
[[ "$first" != "$other" ]] || exit 82
if [[ $action = rollback ]];then
 old=$other; new=$first
 batch "$undo" || exit 83
else
 old=$first; new=$other
 batch "$change" && batch "$change" "$undo" || exit 83
fi
expected=$first
guard_submission || exit 84
echo "PLAN $levels $boot $old $new"
tmsh -q -c 'cd /; list ltm node recursive; list ltm pool recursive' | base64 -w0 || exit 85
echo
tmsh -q -c 'cd /; list ltm virtual recursive' | base64 -w0 || exit 85
echo
guard_submission || exit 86
echo READY
phase=initial
pending=no
recover(){
 if [[ $pending = yes ]];then
  if same "$old"; then :
  elif same "$new";then
   batch "$undo" && commit_current "$new" "$undo" && same "$old" || exit 97
  else exit 97;fi
 fi
}
trap recover EXIT
trap 'exit 96' HUP INT TERM
while IFS= read -r -u 3 -t 75 verb;do
 case "$verb" in
  CHECK)
   guard_submission || exit 87
   echo CURRENT;;
  APPLY)
   [[ $action = deploy && $phase = initial ]] && guard_submission || exit 88
   pending=yes
   phase=changed
   commit_current "$old" "$change" && same "$new" || exit 89
   expected=$new
   echo APPLIED;;
  RESTORE)
   [[ ( $action = rollback && $phase = initial ) || ( $action = deploy && $phase = changed ) ]] || exit 90
   guard_submission && same "$new" && batch "$undo" || exit 91
   pending=no
   commit_current "$new" "$undo" && same "$old" || exit 92
   expected=$old
   phase=restored
   echo RESTORED;;
  RETAIN)
   [[ $action = deploy && $phase = changed ]] && guard_submission && same "$new" || exit 93
   pending=no
   echo RETAINED
   exit 0;;
  CLOSE)
   [[ ( $action = review && $phase = initial ) || $phase = restored ]] && same "$old" || exit 94
   echo CLOSED
   exit 0;;
  *) exit 95;;
 esac
done
exit 98
