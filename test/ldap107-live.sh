# Single-use isolated APM/LTM copy. Never read a password from the operator,
# run an LDAP request, or bind this detached object to an access service.
unset LC_ALL HISTFILE
set +x
set -uo pipefail
ulimit -c 0 || exit 75
exec 3<&0 </dev/null 2>/dev/null
readonly remove='delete apm aaa ldap /Common/qa_ldap'
same(){ local observed; observed=$(snapshot) && [[ "$observed" = "$1" ]]; }
ldap_profile(){
 local current
 current=$(sha256sum /config/bigip.conf /config/bigip_base.conf | digest) && [[ "$current" = "$saved" ]] &&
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
 guard_snapshot || { echo LDAP_CHECK guard;return 1; }
 ldap_profile || { echo LDAP_CHECK profile;return 1; }
 for view in local namespace root;do
  summary=$(ldap_view "$view" "$1") && [[ $summary =~ ^[0-9a-f]{64}\ [0-9a-f]{64}$ ]] || { echo LDAP_CHECK "$view";return 1; }
  read -r all body <<< "$summary"
  if [[ $view = root ]];then
   [[ "$expected" = "17.5.1.6 0.0.25 nominal Standalone $all $extras" ]] || return 1
  fi
  [[ -z $prior || "$body" = "$prior" ]] || return 1
  prior=$body
  whole+=$all
 done
 if [[ "$1" = owned ]];then
  [[ "$expected" != "$first" ]] || return 1
  if [[ -z $held ]];then held=$whole;fi
  [[ "$whole" = "$held" ]] || return 1
 else [[ "$expected" = "$first" ]] || return 1;fi
 ldap_profile && guard_snapshot
}
guard_submission(){
 [[ $# = 1 && "$1" = "$remove" && "$expected" = "$changed" && -n $held ]] &&
 ldap_stable owned
}
ldap_create() (
 # Run only a fixed guest helper. The ephemeral value lives solely in that
 # process and a temporary mode-0600 file on the disposable disk. Neither pipe carries credentials.
 coproc PRIVATE { timeout -k 2 140 python3 -I -S -B -c @HELPER@ || { rc=$?;echo "LDAP_CHECK helper $rc";exit "$rc"; }; }
 local reader=${PRIVATE[0]} writer=${PRIVATE[1]} pid=$PRIVATE_PID marker
 trap 'exec {writer}>&-; wait "$pid" || :' EXIT
 IFS= read -r -t 90 -u "$reader" marker || exit 86
 if [[ "$marker" =~ ^LDAP_CHECK[[:space:]]helper[[:space:]][0-9]{1,3}$ ]];then echo "$marker";exit 86;fi
 [[ "$marker" = VALIDATED ]] &&
 ldap_stable empty && echo 'READY CREATE' &&
 IFS= read -r -t 40 -u 3 marker && [[ "$marker" = CREATE ]] &&
 ldap_stable empty && printf 'CREATE\n' >&"$writer" &&
 IFS= read -r -t 45 -u "$reader" marker && [[ "$marker" = COMMITTED ]] &&
 wait "$pid" || exit 86
 trap - EXIT
)
first=$(snapshot) && [[ "$first" = "17.5.1.6 0.0.25 nominal Standalone $running "* ]] || exit 80
held=
expected=$first
read -r _ _ _ _ before extras <<< "$first"
[[ "$before" = "$running" && $extras =~ ^[a-f0-9]{64}\ [a-f0-9]{64}$ ]] || exit 81
ldap_stable empty || exit 82
ldap_create || exit 86
changed=$(snapshot) && [[ "$changed" != "$first" ]] || exit 87
expected=$changed
ldap_stable owned && sleep 2 && ldap_stable owned || exit 88
echo READBACK
result=$(interactive_check "$remove") && [[ "$result" = CLEAN ]] && ldap_stable owned || exit 89
echo 'INVERSE CLEAN'
echo 'READY REMOVE'
IFS= read -r -t 40 -u 3 permit && [[ "$permit" = REMOVE ]] && ldap_stable owned || exit 90
result=$(commit_ldap "$remove") && [[ "$result" = CLEAN ]] || exit 91
expected=$first
ldap_stable empty && sleep 15 && ldap_stable empty || exit 92
echo RESTORED
