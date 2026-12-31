# Called inside the isolated WAF harness under its writer lock.
# One load attempt, one exact inverse. No service or prior policy trial.
nominal(){
 tmsh -q list sys provision level | awk '
  $1=="sys"&&$2=="provision"&&NF==4&&$4=="{"{if(module)bad=1;module=$3;next}
  $1=="level"{
   if(!module || seen[module]++ || NF!=2 || $2!=((module=="asm"||module=="ltm")?"nominal":"none"))bad=1
   module="";next
  }
  NF && !($1=="}"&&NF==1){bad=1}
  END{exit (module || bad || seen["asm"]!=1 || seen["ltm"]!=1)}
 '
}
fixed_file(){
 [[ -f "$tmp" && ! -L "$tmp" && "$(stat -c %u:%a:%h "$tmp")" = "$EUID:600:1" &&
    "$(digest <"$tmp")" = "$declaration" ]]
}
stable_post(){
 local prior poll
 prior=$(snapshot) || return 1
 for poll in 1 2 3 4 5;do
  sleep 2
  owned && unchanged_files || return 1
  expected=$(snapshot) || return 1
  if [[ "$expected" = "$prior" ]];then
   guard_submission && nominal || return 1
   stable=yes
   return 0
  fi
  prior=$expected
 done
 return 1
}
retained(){
 [[ $stable = yes ]] && guard_submission && unchanged_files && owned
}
check_inverse(){
 local validation
 retained && validation=$(interactive_check 'delete asm policy /Common/qa_guard') &&
  [[ $validation = CLEAN ]] && retained
}
reverse_once(){
 # After an interrupted or ambiguous dispatch, only the exact owned change
 # may be removed. Do not recapture a new post-state on subsequent drift.
 if [[ $stable = no ]];then stable_post || return 1;fi
 check_inverse || return 1
 loaded=uncertain
 tmsh -q delete asm policy /Common/qa_guard >/dev/null 2>&1 || return 1
 sleep 3
 if ! baseline;then
  sleep 3
  if ! baseline;then
   # RC.46 reconciliation only if the generated profile accounts for
   # the complete delta after our parent delete. Never delete BOT directly.
   unchanged_files && no_policies && reconcile_asm >/dev/null || return 1
   reconciled=yes
  fi
 fi
 baseline && sleep 2 && baseline && nominal || return 1
 loaded=no
}
finish(){
 local rc=$?
 trap - EXIT
 trap '' HUP INT TERM
 if [[ $loaded = yes ]];then reverse_once || rc=97;fi
 if [[ $loaded != no ]] || ! baseline;then rc=98;fi
 rm -f -- "$tmp" && [[ ! -e "$tmp" && ! -L "$tmp" ]] || rc=99
 exit "$rc"
}
loaded=no
stable=no
reconciled=no
tmp=$(mktemp /var/tmp/studio-guard.XXXXXXXX) || exit 78
trap finish EXIT
trap 'exit 96' HUP INT TERM
printf '%s' "$payload" | base64 -d >"$tmp" && fixed_file && nominal && baseline || exit 80
response=$(tmsh -q load sys config verify merge file "$tmp" 2>&1) || exit 82
[[ ! "${response,,}" =~ warning|error|invalid:|denied|fail: ]] && baseline || exit 83
echo VERIFIED
approved LOAD && baseline && nominal && fixed_file || exit 84
loaded=yes
response=$(tmsh -q load sys config merge file "$tmp" 2>&1) || exit 85
[[ ! "${response,,}" =~ warning|error|invalid:|denied|fail: ]] || exit 86
# Match the settling window for fixture 44 before the policy export.
sleep 19
stable_post || exit 87
mode=$(inspect_mode107) || exit 88
check_inverse || exit 89
echo "$mode"
echo 'INVERSE CLEAN'
approved REMOVE && retained || exit 90
reverse_once || exit 91
echo "RESTORED $reconciled"
