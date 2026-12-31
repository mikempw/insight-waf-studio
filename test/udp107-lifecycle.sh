# One disposable standalone copy. Four independent single-command PTYs.
# No guessed inverse or retry after an uncertain guest or supervisor result.
exec 4>&1
stable(){
 unchanged && tmsh -q show sys mcp-state | grep -w full-config-load-succeed >/dev/null &&
 tmsh -q list cm device one-line | awk 'END{exit NR!=1 || $1!="cm" || $2!="device" || NF<4}'
}
clean(){
 local result
 result=$(interactive_check "$@") && [[ "$result" = CLEAN ]]
}
# The listener creates a runtime LTM virtual and virtual address. It
# does not add a saved GTM stanza on the measured standalone profile.
gtm_state(){
 local digest1 digest2
 digest1=$(udp_gtm) && [[ "$digest1" = "$udp_original" ]] &&
  udp_read saved empty "$udp_original" && udp_address "$1" &&
  digest2=$(udp_gtm) && [[ "$digest2" = "$udp_original" ]]
}
state(){
 stable || return 1
 case "$1" in
  EMPTY) [[ "$expected" = "$first" ]] && gtm_state empty && udp_read local empty "$running" &&
   udp_read root empty "$running" ;;
  BASE) [[ "$expected" = "$with_vlan" ]] && udp_vlan && gtm_state empty &&
   udp_read local empty "$base_running" && udp_read root empty "$base_running" ;;
  LIVE) [[ "$expected" = "$with_listener" ]] && udp_vlan && gtm_state owned &&
   udp_read local owned "$base_running" && udp_read root owned "$base_running" ;;
  *) return 1 ;;
 esac
}
wait_gtm(){
 state "$1" && sleep 15 && state "$1"
}
guard_submission(){
 local permit
 [[ $# = 1 && "$1" = "$approved" ]] && state "$before" &&
  printf 'READY %s\n' "$phase" >&4 && IFS= read -r -t 15 -u 3 permit &&
  [[ "$permit" = "SUBMIT $phase" ]] && state "$before"
}
apply_udp(){
 local phase=$1 before approved result
 [[ $# = 1 ]] || return 1
 case "$phase" in
  VLAN) before=EMPTY;approved=$vlan ;;
  CREATE) before=BASE;approved=$change ;;
  DELETE) before=LIVE;approved=$remove ;;
  UNVLAN) before=BASE;approved=$unvlan ;;
  *) return 1 ;;
 esac
 state "$before" && result=$(commit_udp "$approved") && [[ "$result" = CLEAN ]]
}

# Prior scoped LTM and network digests stay fixed during listener work.
read -r _ _ _ _ prior_running prior_ltm prior_net <<< "$first"
[[ "$prior_running" = "$running" && "$prior_ltm" =~ ^[a-f0-9]{64}$ && "$prior_net" =~ ^[a-f0-9]{64}$ ]] || exit 101
udp_original=$(udp_gtm) && listener_inputs && state EMPTY && sleep 15 && state EMPTY || exit 102
# Keep transport errors, CLI diagnostics and a changed preimage distinct.
fixture_check(){
 local base=$1 verdict
 shift
 verdict=$(interactive_check "$@") || exit "$base"
 case "$verdict" in
  CLEAN) ;;
  REJECTED*) exit "$((base+1))" ;;
  STAGE_*) exit "$((base+2))" ;;
  SUBMIT_FAILURE) exit "$((base+3))" ;;
  *) exit "$((base+4))" ;;
 esac
}
fixture_check 130 "$vlan"
# MCPD rejected a tagged create/delete in the same validation batch
# (01070061:3). Let the appliance allocate the tag on the empty fixture.
fixture_check 135 "$vlan" "$unvlan"
state EMPTY || exit 103
apply_udp VLAN || exit 104
sleep 5 && with_vlan=$(snapshot) || exit 105
read -r _ _ _ _ base_running base_ltm base_net <<< "$with_vlan"
[[ "$base_running" =~ ^[a-f0-9]{64}$ && "$base_running" != "$running" &&
   "$base_net" =~ ^[a-f0-9]{64}$ && "$base_net" != "$prior_net" && "$base_ltm" = "$prior_ltm" &&
   "$with_vlan" = "17.5.1.6 0.0.25 nominal Standalone $base_running $prior_ltm $base_net" ]] || exit 105
expected=$with_vlan
state BASE && clean "$unvlan" && sleep 2 && state BASE || exit 106
echo BASELINE || exit 106
# A validation-only missing profile control must give the recorded rejection.
# Check listener absence by inventory and deletion only on the retained object.
missing=$(interactive_check 'create gtm listener /Common/studio_dns_udp address 192.0.2.53 port 53 ip-protocol udp profiles add { /Common/qa_missing { } /Common/udp { } } vlans add { /Common/studio_client } vlans-enabled') || exit 107
[[ "$missing" = 'REJECTED 01020036:3' ]] || exit 118
state BASE || exit 119
echo "MISSING $missing" || exit 107
clean "$change" && state BASE || exit 108
apply_udp CREATE || exit 109
with_listener=$(snapshot) || exit 110
read -r _ _ _ _ live_running live_ltm live_net <<< "$with_listener"
[[ "$live_running" =~ ^[a-f0-9]{64}$ && "$live_running" != "$running" && "$live_running" != "$base_running" &&
   "$live_ltm" =~ ^[a-f0-9]{64}$ && "$live_ltm" != "$prior_ltm" && "$live_net" = "$base_net" &&
   "$with_listener" = "17.5.1.6 0.0.25 nominal Standalone $live_running $live_ltm $base_net" ]] || exit 110
expected=$with_listener
stable && udp_vlan || exit 120
udp_address owned || exit 121
udp_read local owned "$base_running" || exit 122
udp_read root owned "$base_running" || exit 123
gtm_state owned || exit 124
wait_gtm LIVE && sleep 2 && state LIVE || exit 111
echo READBACK || exit 111
clean "$remove" && state LIVE || exit 112
echo INVERSE_VALIDATED || exit 112
apply_udp DELETE || exit 113
expected=$with_vlan
wait_gtm BASE || exit 114
echo BASELINE_RESTORED || exit 114
clean "$unvlan" && state BASE || exit 115
apply_udp UNVLAN || exit 116
expected=$first
sleep 5 && state EMPTY && listener_inputs && sleep 15 && state EMPTY || exit 117
echo RESTORED
