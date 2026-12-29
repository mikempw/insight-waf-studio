# A fixed object or an ordered access policy and profile pair on a disposable copy. The supervisor owns recovery
# of that copy if either write is uncertain. Never guess or retry a write.
unset LC_ALL
same(){ local now; now=$(snapshot) && [[ "$now" = "$1" ]]; }
environment(){
 local files
 check_lock && levels &&
  tmsh -q show sys mcp-state | grep -w full-config-load-succeed >/dev/null &&
  tmsh -q list cm device one-line | awk 'END{exit NR!=1 || $1!="cm" || $2!="device" || NF<4}' &&
  files=$(sha256sum /config/bigip.conf /config/bigip_base.conf | digest) && [[ "$files" = "$saved" ]]
}
baseline(){
 [[ "$expected" = "$first" ]] && environment && empty_objects && guard_snapshot
}
retained(){
 local changed extras
 read -r changed extras <<< "${expected#*Standalone }"
 [[ "$changed" =~ ^[a-f0-9]{64}$ && "$changed" != "$running" &&
    "$expected" = "17.5.1.6 0.0.25 nominal Standalone $changed $extras" &&
    "$first" = "17.5.1.6 0.0.25 nominal Standalone $running $extras" ]] &&
  environment && retained_object && owned && guard_snapshot
}
preimage(){
 case "$phase" in
  CREATE) [[ "$1" = "$create" && "${2:-}" = "$next_create" ]] && baseline ;;
  DELETE) [[ "$1" = "$remove" && "${2:-}" = "$next_remove" ]] && retained ;;
  *) return 1 ;;
 esac
}
# Called from the staged PTY immediately after validate-only and before
# its only submit. A disconnected supervisor cannot release either write.
guard_submission(){
 local permit
 [[ ($# == 1 && -z $next_create && -z $next_remove) ||
    ($# == 2 && -n $next_create && -n $next_remove && -n $2) ]] && preimage "$@" &&
  echo "READY $phase" >&4 &&
  IFS= read -r -t 12 -u 3 permit && [[ "$permit" = "SUBMIT $phase" ]] &&
  preimage "$@"
}
discard(){
 local want=$1 result
 shift
 result=$(interactive_check "$@") && [[ "$result" = "$want" ]] && baseline
}

expected=$first
[[ "$mode" = PTY && "$first" = "17.5.1.6 0.0.25 nominal Standalone $running "* ]] && baseline || exit 81
# Hold on staging errors, inconclusive diagnostics, or accepted removal
# of an absent object. Keep only the actual MCPD rejection identifier.
missing=$(interactive_check "$remove") &&
 [[ $missing =~ ^REJECTED[[:space:]]01[[:xdigit:]]{6}:3$ ]] && baseline || exit 82
echo "MISSING $missing" || exit 83
forward=("$create")
inverse=("$remove")
if [[ -n $next_create ]];then forward+=("$next_create");inverse+=("$next_remove");fi
discard CLEAN "${forward[@]}" || exit 84
discard "$combined" "${forward[@]}" "${inverse[@]}" || exit 85
phase=CREATE
result=$(commit_detached "${forward[@]}") && [[ "$result" = CLEAN ]] || exit 86
expected=$(snapshot) && retained && sleep 2 && retained || exit 87
echo READBACK
result=$(interactive_check "${inverse[@]}") && [[ "$result" = CLEAN ]] && retained || exit 88
echo INVERSE_VALIDATED
phase=DELETE
result=$(commit_detached "${inverse[@]}") && [[ "$result" = CLEAN ]] || exit 89
expected=$first
baseline && sleep 2 && baseline || exit 90
echo RESTORED
