# Slot one disposable copy only. Preserve the same lock and boot across
# both commits. A lost ACK, new boot or unhealthy copy cannot be retried.
[[ "$mode" = PTY ]] || exit 100
read -r _ _ _ _ initial ltm_base network_base <<< "$first"
[[ "$initial" = "$running" && "$ltm_base" =~ ^[a-f0-9]{64}$ && "$network_base" =~ ^[a-f0-9]{64}$ ]] || exit 101
original_saved=$saved
nominal_map=$levels
minimum_map=${nominal_map/asm nominal/asm minimum}
[[ "$minimum_map" != "$nominal_map" ]] || exit 102
saved_pair(){
 sha256sum /config/bigip.conf /config/bigip_base.conf | digest
}
other_saved(){
 if [[ ! -e /config/bigip_gtm.conf && ! -L /config/bigip_gtm.conf ]];then echo ABSENT;return;fi
 [[ -f /config/bigip_gtm.conf && ! -L /config/bigip_gtm.conf ]] && digest </config/bigip_gtm.conf
}
gtm=$(other_saved) && [[ "$gtm" = ABSENT || "$gtm" =~ ^[a-f0-9]{64}$ ]] || exit 103
healthy(){
 local current altered
 read -r _ _ _ _ current _ <<< "$expected"
 [[ "$expected" = "17.5.1.6 0.0.25 nominal Standalone $current $ltm_base $network_base" ]] &&
  baseline && altered=$(other_saved) && [[ "$altered" = "$gtm" ]] &&
  level_inventory "$1" "$running" "$current" "$saved" "$original_saved" && baseline
}
state(){
 case "$1" in
  nominal)
   [[ "$expected" = "$first" && "$saved" = "$original_saved" && "$levels" = "$nominal_map" ]] ;;
  minimum)
   [[ "$expected" = "$held" && "$saved" = "$held_saved" && "$levels" = "$minimum_map" ]] ;;
  *) return 1 ;;
 esac && healthy "$1"
}
clean(){
 local verdict
 verdict=$(interactive_check "$@") && [[ "$verdict" = CLEAN ]]
}
guard_submission(){
 local permit
 [[ $# = 1 && "$1" = "$approved" ]] && state "$before" &&
  printf 'READY %s\n' "$phase" >&4 &&
  IFS= read -r -t 15 -u 3 permit && [[ "$permit" = "SUBMIT $phase" ]] && state "$before"
}
apply_level(){
 local phase=$1 approved before result
 case "$phase" in
  MINIMUM) approved=$change; before=nominal ;;
  NOMINAL) approved=$restore; before=minimum ;;
  *) return 1 ;;
 esac
 state "$before" && result=$(commit_level "$approved") && [[ "$result" = CLEAN ]]
}
ready_services(){
 bigstart status asm mcpd tmm sod </dev/null | awk '
  $1~/^(asm|mcpd|tmm|sod)$/ {
   if(seen[$1]++ || $2!="run")bad=1
  }
  END{exit bad || seen["asm"]!=1 || seen["mcpd"]!=1 || seen["tmm"]!=1 || seen["sod"]!=1}'
}
settled(){
 # Poll only health and inventory. Never retry a write or accept one early
 # ready flag. An Active standalone PTY is required after both transitions.
 local until=$((SECONDS+300)) phase=$1 prompt_result
 sleep 20 || return 1
 while (( SECONDS<until ));do
  check_lock || return 1
  if [[ "$phase" = minimum ]];then
   if ! held=$(snapshot) || ! held_saved=$(saved_pair);then sleep 10 || return 1;continue;fi
   expected=$held; saved=$held_saved; levels=$minimum_map
  else
   expected=$first; saved=$original_saved; levels=$nominal_map
  fi
  if ready_services && state "$phase";then
   # A first ready sample can precede daemon recycling. Start the whole
   # read-only observation interval again if a service goes away. Never
   # repeat a write or overlook a change to a previously seen snapshot.
   for pass in 1 2;do
    sleep 15 && check_lock || return 1
    ready_services || { sleep 10 || return 1;continue 2; }
    state "$phase" || { echo "HOLD SAMPLE $pass";return 1; }
    # A recycled TMM can still be offline after the process is up.
    # Only retry a missing initial Active prompt. No commands have been
    # sent to that PTY. A failed transaction or discard is terminal.
    if prompt_result=$(interactive_check);then
     [[ "$prompt_result" = CLEAN ]] || { echo "HOLD PTY $pass";return 1; }
    elif [[ "$prompt_result" = INITIAL_PROMPT ]];then
     sleep 10 || return 1
     continue 2
    else
     echo "HOLD PTY $pass";return 1
    fi
   done
   state "$phase" && ready_services && (( SECONDS<until )) || { echo "HOLD FINAL 0";return 1; }
   return 0
  fi
  sleep 10 || return 1
 done
 return 1
}
state nominal || exit 104
clean "$change" && state nominal || exit 105
clean "$restore" && state nominal || exit 106
clean "$change" "$restore" && state nominal || exit 107
echo PREVALIDATED
apply_level MINIMUM || exit 108
echo REQUESTED_MINIMUM
settled minimum || exit 109
echo MINIMUM_READY
clean "$restore" && state minimum || exit 110
echo INVERSE_VALIDATED
apply_level NOMINAL || exit 111
echo REQUESTED_NOMINAL
settled nominal || exit 112
echo RESTORED
