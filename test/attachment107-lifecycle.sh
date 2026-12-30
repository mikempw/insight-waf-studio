# Disposable copy only. On a lost guard, stop. The supervisor discards
# the disk instead of replaying any uncertain write.
exec 3<&0 4>&1 </dev/null
unset LC_ALL
same(){ local now; now=$(snapshot) && [[ "$now" = "$1" ]]; }
batch(){ local status; status=$(interactive_check "$@") && [[ "$status" = CLEAN ]]; }
stable(){
 local stored active ready
 check_lock && tmsh -q show sys failover | grep 'Failover active' >/dev/null || return 1
 stored=$(sha256sum /config/bigip.conf /config/bigip_base.conf | digest) && [[ "$stored" = "$saved" ]] || return 1
 active=$(tmsh -q list sys provision level | awk '$1=="sys"{m=$3} $1=="level"&&$2!="none"{if($2!="nominal")exit 1;print m}'|sort|paste -sd,) &&
  [[ "$active" = "$modules" ]] || return 1
 tmsh -q show sys ready | awk '$1~/^(config|license|provision)$/ && $2=="yes"{s[$1]++}END{exit !(s["config"]==1&&s["license"]==1&&s["provision"]==1)}' &&
 tmsh -q show sys mcp-state | grep full-config-load-succeed >/dev/null &&
 tmsh -q list cm device one-line | awk 'END{exit NR!=1 || $1!="cm" || $2!="device" || NF<4}'
}
permit(){
 local response
 echo "READY $1" >&4 && IFS= read -r -t 12 -u 3 response && [[ "$response" = "SUBMIT $1" ]]
}
sample(){
 local response
 echo "HTTP $1" >&4 && IFS= read -r -t 95 -u 3 response && [[ "$response" = "PASSED $1" ]]
}
baseline(){ stable && same "$first" && empty_objects; }
guard_submission(){
 case "$phase" in
  CREATE) [[ "$1" = "$create" ]] && baseline && permit RULE && baseline ;;
  ATTACH) [[ "$1" = "$attach" ]] && stable && same "$pre" && attach_baseline &&
    permit ATTACH && stable && same "$pre" && attach_baseline ;;
  DETACH) [[ "$1" = "$detach" ]] && stable && same "$post" && attach_retained &&
    permit DETACH && stable && same "$post" && attach_retained ;;
  REMOVE) [[ "$1" = "$remove" ]] && stable && same "$rule_state" && owned &&
    permit REMOVE && stable && same "$rule_state" && owned ;;
  *) return 1 ;;
 esac
}
[[ "$mode" = PTY && "$first" = "17.5.1.6 0.0.25 nominal Standalone $running "* ]] && baseline || exit 81
empty=$(tmsh -q -c 'cd /;list net vlan recursive;list net self recursive;list ltm node recursive;list ltm pool recursive;list ltm virtual recursive;list ltm virtual-address recursive') && [[ -z "$empty" ]] || exit 82
batch "${setup[@]}" && batch "${setup[@]}" "${teardown[@]}" && baseline || exit 83
missing=$(interactive_check "$remove") && [[ "$missing" = "REJECTED 01020036:3" ]] && baseline || exit 84
# MERGE_RULE
rule_state=$(snapshot) && owned && stable && batch "$remove" && same "$rule_state" || exit 87
states=("$rule_state")
for i in {0..7};do
 stable && same "${states[i]}" && permit "SETUP$i" && same "${states[i]}" || exit 88
 tmsh -q -c "${setup[i]}" || exit 89
 if ((i<4)); then sleep 3;fi
 if ((i==6));then
  for attempt in {1..30};do
   healthy=$(tmsh -q list ltm pool /Common/qa_origin members | awk '$1=="state"&&$2=="up"{n++} END{print n+0}') || exit 90
   [[ "$healthy" = 2 ]] && break
   sleep 1
  done
  [[ "$healthy" = 2 ]] || exit 90
 fi
 states[i+1]=$(snapshot) || exit 91
done
pre=${states[8]}
read -r _ _ _ _ attach_running _ <<< "$pre"
sleep 12
stable && same "$pre" && attach_baseline || exit 92
batch "$attach" && batch "$attach" "$detach" && same "$pre" && attach_baseline || exit 93
sample BEFORE || exit 94
phase=ATTACH
result=$(commit_attachment "$attach") && [[ "$result" = CLEAN ]] || exit 95
post=$(snapshot) && [[ "$post" != "$pre" ]] && attach_retained && stable || exit 96
batch "$detach" && same "$post" && attach_retained || exit 97
sample ATTACHED || exit 98
phase=DETACH
result=$(commit_attachment "$detach") && [[ "$result" = CLEAN ]] || exit 99
restored=$(snapshot) && stable && attach_baseline && same "$restored" || exit 100
sample DETACHED && same "$restored" && attach_baseline && retained_object || exit 101
# Only after reconstructing the exact pre-attach digest including the
# original listener timestamp may cleanup bind the observed raw state.
states[8]=$restored
for i in {0..7};do
 stable && same "${states[8-i]}" && permit "CLEANUP$i" && same "${states[8-i]}" || exit 102
 tmsh -q -c "${teardown[i]}" || exit 103
done
phase=REMOVE
same "$rule_state" && owned && batch "$remove" || exit 104
result=$(commit_attachment "$remove") && [[ "$result" = CLEAN ]] || exit 105
baseline && sleep 2 && baseline || exit 106
echo RESTORED
