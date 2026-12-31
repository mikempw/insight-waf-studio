# Only a detached explicit create may precede the service merge. The
# declaration form of the policy is used for syntax verification only.
fixed_merge(){
 local file_hash=$1 data=$2 response
 printf '%s' "$data" | base64 -d >"$tmp" && declaration="$file_hash" fixed_file || return 1
 response=$(tmsh -q load sys config verify merge file "$tmp" 2>&1) || return 1
 [[ ! "${response,,}" =~ warning|error|invalid:|denied|fail: ]]
}
effective(){
 local fingerprint
 retained && readback disabled >/dev/null && retained || return 1
 # The existing guest JSON parser requires the exact policy, partition and
 # enforcement mode. Compare canonical policy bytes locally, never export.
 fingerprint=$(check_export disabled) && [[ $fingerprint =~ ^[a-f0-9]{64}$ ]] || return 1
 retained && mode_is disabled >/dev/null && retained || return 1
 if [[ -z $identity ]];then identity=$fingerprint;fi
 [[ $fingerprint = "$identity" ]]
}
service_inverse(){
 local validation
 [[ $service = yes && $detached = no ]] && retained &&
  validation=$(interactive_check "${remove_service[@]}") && [[ $validation = CLEAN ]] && retained
}
undo_service(){
 # Never delete the parent while a service may still reference it.
 if [[ $stable = no ]];then stable_post || return 1;fi
 service_inverse || return 1
 service=uncertain
 objects=("${services[@]}")
 cleanup || return 1
 objects=('asm policy /Common/qa_guard')
 detached=yes
 stable=no
 sleep 3
 stable_post && [[ $expected = "$policy_snapshot" ]] && retained || return 1
 service=no
}
finish(){
 local rc=$?
 trap - EXIT
 trap '' HUP INT TERM
 # LOAD permissions include a single guarded emergency unwind. An
 # ambiguous delete is never repeated. No partial service is adopted.
 if [[ $service = yes ]];then undo_service || rc=97;fi
 if [[ $service = no && $loaded = yes ]];then reverse_once || rc=97;fi
 if [[ $service != no || $loaded != no ]] || ! baseline;then rc=98;fi
 rm -f -- "$tmp" && [[ ! -e "$tmp" && ! -L "$tmp" ]] || rc=99
 exit "$rc"
}
loaded=no
stable=no
service=no
reconciled=no
identity=''
full=("${objects[@]}")
objects=('asm policy /Common/qa_guard')
tmp=$(mktemp /var/tmp/studio-guard.XXXXXXXX) || exit 78
trap finish EXIT
trap 'exit 96' HUP INT TERM
nominal && baseline && fixed_merge "$declaration" "$payload" && baseline || exit 80
echo 'VERIFIED POLICY'
approved CREATE && baseline && nominal && fixed_file || exit 81
loaded=yes
response=$(tmsh -q -c "$create" 2>&1) || exit 82
[[ ! "${response,,}" =~ warning|error|invalid:|denied|fail: ]] || exit 83
sleep 19
stable_post && effective && check_inverse || exit 84
policy_snapshot=$expected
fixed_merge "$service_hash" "$service_payload" && retained || exit 85
echo 'TRANSPARENT DETACHED'
echo 'VERIFIED SERVICE'
approved ATTACH && retained && declaration="$service_hash" fixed_file || exit 86
objects=("${full[@]}")
service=yes
stable=no
detached=no
response=$(tmsh -q load sys config merge file "$tmp" 2>&1) || exit 87
[[ ! "${response,,}" =~ warning|error|invalid:|denied|fail: ]] || exit 88
sleep 19
stable_post && effective && service_inverse || exit 89
echo 'TRANSPARENT ATTACHED'
echo 'SERVICE INVERSE CLEAN'
approved DETACH && retained || exit 90
undo_service || exit 91
effective && check_inverse || exit 92
echo 'TRANSPARENT DETACHED'
echo 'POLICY INVERSE CLEAN'
approved REMOVE && retained || exit 93
reverse_once || exit 94
echo "RESTORED $reconciled"
