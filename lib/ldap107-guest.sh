# One detached synthetic LDAP server. No credential input, directory
# operation or client traffic. The helper emits only fixed status markers.
unset LC_ALL HISTFILE
set +x
set -uo pipefail
ulimit -c 0 || exit 75
exec 3<&0 </dev/null 2>/dev/null
[[ $mode = PTY && $first == '17.5.1.6 0.0.25 nominal Standalone '* &&
   $remove = 'delete apm aaa ldap /Common/qa_ldap' ]] || exit 70
same(){ local observed; observed=$(snapshot) && [[ "$observed" = "$1" ]]; }
ldap_clean(){
 local leftovers
 leftovers=$(find -H /var/tmp -maxdepth 1 -name 'studio-ldap-*.conf' -print -quit) && [[ -z "$leftovers" ]]
}
ldap_profile(){
 local current isolated
 current=$(sha256sum /config/bigip.conf /config/bigip_base.conf | digest) && [[ "$current" = "$saved" ]] &&
 isolated=$(tmsh -q -c 'cd /; list net vlan recursive; list net self recursive; list ltm node recursive; list ltm pool recursive; list ltm virtual recursive; list ltm virtual-address recursive') &&
 [[ -z "$isolated" ]] &&
 tmsh -q show sys mcp-state | grep -w full-config-load-succeed >/dev/null &&
 tmsh -q list cm device one-line | awk 'END{exit NR!=1||$1!="cm"||$2!="device"}' &&
 tmsh -q list sys provision level | awk '
  /^sys provision /{if(inside||NF!=4||$4!="{"||seen[$3]++)exit 1;module=$3;inside=1;got=0;next}
  $1=="level"{if(!inside||NF!=2||got++)exit 1
   if($2=="nominal"){active[module]=1;n++}else if($2!="none")exit 1
   next}
  $1=="}"&&NF==1{if(!inside||!got)exit 1;inside=0;next}
  NF{exit 1}
  END{if(inside||!active["ltm"]||!active["apm"]||n!=2)exit 1}'
}
ldap_view(){
 local query
 case "$1" in
  local) query='cd /Common; list apm aaa ldap' ;;
  namespace) query='cd /; list apm aaa ldap recursive' ;;
  root) query='cd /; list recursive' ;;
  *) return 1 ;;
 esac
 timeout -k 2 25 tmsh -q -c "$query" 2>&1 | python3 -I -S -B -c @PROJECT@ "$1" "$2" "$running"
}
ldap_stable(){
 local view summary all body prior= whole=
 [[ $# = 1 && ( $1 = owned || $1 = empty ) ]] &&
 guard_snapshot || return 1
 ldap_profile || return 1
 for view in local namespace root;do
  summary=$(ldap_view "$view" "$1") && [[ $summary =~ ^[0-9a-f]{64}\ [0-9a-f]{64}$ ]] || return 1
  read -r all body <<< "$summary"
  if [[ $view = root ]];then
   [[ "$expected" = "17.5.1.6 0.0.25 nominal Standalone $all $extras" ]] || return 1
  fi
  [[ -z $prior || "$body" = "$prior" ]] || return 1
  prior=$body
  whole+=$all
 done
 if [[ "$1" = owned ]];then
  [[ "$expected" != "$original" ]] || return 1
  if [[ -z $held ]];then held=$whole;fi
  [[ "$whole" = "$held" ]] || return 1
 else [[ "$expected" = "$original" ]] || return 1;fi
 ldap_profile && guard_snapshot
}
ldap_owned(){
 local stamp
 [[ $expected = "$changed" && -n $identity ]] &&
 ldap_stable owned && stamp=$(printf '%s' "$held" | digest) && [[ $identity = "$stamp" ]]
}
guard_submission(){
 [[ $# = 1 && $1 = "$remove" ]] && ldap_owned
}
ldap_reverse(){
 local answer
 ldap_owned && answer=$(interactive_check "$remove") && [[ "$answer" = CLEAN ]] && ldap_owned
}
ldap_restore(){
 local answer
 # One attempt only, even on transport loss or an uncertain response.
 pending=no
 ldap_reverse && answer=$(commit_ldap "$remove") && [[ "$answer" = CLEAN ]] || return 1
 expected=$original
 ldap_stable empty && sleep 15 && ldap_stable empty
}
ldap_finish(){
 local status=$?
 trap - EXIT
 trap '' HUP INT TERM
 if [[ $pending = yes ]];then ldap_restore || status=97;fi
 exit "$status"
}
ldap_merge() (
 [[ $action = deploy ]] && ldap_stable empty || exit 1
 coproc PRIVATE { timeout -k 2 140 python3 -I -S -B -c @HELPER@; }
 local reader=${PRIVATE[0]} writer=${PRIVATE[1]} pid=$PRIVATE_PID marker
 trap 'exec {writer}>&-; wait "$pid" || :' EXIT
 IFS= read -r -t 90 -u "$reader" marker && [[ $marker = VALIDATED ]] &&
 ldap_stable empty && printf 'CREATE\n' >&"$writer" &&
 IFS= read -r -t 45 -u "$reader" marker && [[ $marker = COMMITTED ]] &&
 wait "$pid" || exit 1
 trap - EXIT
)
read_verb(){ IFS= read -r -u 3 -t 110 verb; }
if [[ $action = inspect ]];then
 original=$first
 saved=$(sha256sum /config/bigip.conf /config/bigip_base.conf | digest) || exit 71
else
 [[ $boot = "$approved_boot" ]] || exit 71
fi
ldap_clean || exit 72
held=
expected=$first
pending=no
trap ldap_finish EXIT
trap 'exit 96' HUP INT TERM
read -r _ _ _ _ running extras <<< "$original"
[[ $running =~ ^[a-f0-9]{64}$ && $saved =~ ^[a-f0-9]{64}$ && $extras =~ ^[a-f0-9]{64}\ [a-f0-9]{64}$ ]] || exit 72
if [[ $action = rollback ]];then
 [[ $first = "$changed" ]] && ldap_reverse || exit 73
 state="PRESENT $identity"
else
 [[ $first = "$original" ]] && ldap_stable empty || exit 74
 state=ABSENT
fi
echo "INFO $boot $saved"
printf 'STUDIO107 ldap apm,ltm %s COMPLETE\n' "$state" | base64 -w0 || exit 74
echo
if [[ $action = inspect ]];then ldap_stable empty && echo CLOSED;exit;fi
if [[ $action = review ]];then
 answer=$(timeout -k 2 140 python3 -I -S -B -c @REVIEW@) &&
  [[ $answer = VALIDATED ]] && ldap_clean && ldap_stable empty || { echo FORWARD;exit 75; }
fi
guard_snapshot || exit 76
echo READY
read_verb && guard_snapshot || exit 77
if [[ $action = review ]];then
 [[ $verb = CLOSE ]] && ldap_stable empty && echo CLOSED
 exit
fi
if [[ $action = deploy ]];then
 [[ $verb = APPLY ]] && ldap_merge && ldap_clean || exit 78
 changed=$(snapshot) && [[ $changed != "$original" ]] || exit 79
 expected=$changed
 ldap_stable owned && sleep 2 && ldap_stable owned || exit 80
 identity=$(printf '%s' "$held" | digest) && [[ $identity =~ ^[0-9a-f]{64}$ ]] || exit 81
 # Arm guarded recovery before the first response that can lose its reader.
 ldap_reverse || { echo POST_INVERSE;exit 83; }
 pending=yes
 echo "APPLIED $changed" || exit 82
 printf 'STUDIO107 ldap apm,ltm PRESENT %s COMPLETE\n' "$identity" | base64 -w0 || exit 82
 echo
 echo REVERSIBLE || exit 82
 read_verb && guard_snapshot || exit 84
 if [[ $verb = RETAIN ]];then
  ldap_owned || exit 85
  pending=no
  echo RETAINED
  exit 0
 fi
fi
[[ $verb = RESTORE && ( $action = rollback || $pending = yes ) ]] && ldap_restore || exit 86
echo DETACHED
read_verb && [[ $verb = CONFIRM ]] && ldap_clean && ldap_stable empty || exit 87
echo RESTORED
