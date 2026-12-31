# One detached object on a disposable copy. The supervisor owns recovery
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
 [[ "$expected" = "$first" ]] && environment && empty_caches && guard_snapshot
}
# Hash everything except the exact measured object. Only the resolver
# includes the default route domain in a root-level recursive listing.
owned(){
 local rest
 rest=$(tmsh -q -c 'cd /; list recursive' | LC_ALL=C awk -v target="$object" '
  {
   header=$0
   sub(/ Common\//," /Common/",header)
   if(header==target " {"){
    if(count++ || getline<=0 || $0!="    description Regional")exit 1
    if(target=="ltm dns cache resolver /Common/studio_resolver" &&
       (getline<=0 || $0!="    route-domain Common/0"))exit 1
    if(getline<=0 || $0!="}")exit 1
    next
   }
   print
  }
  END{if(count!=1)exit 1}' | digest) && [[ "$rest" = "$running" ]]
}
retained(){
 local changed extras
 read -r changed extras <<< "${expected#*Standalone }"
 [[ "$changed" =~ ^[a-f0-9]{64}$ && "$changed" != "$running" &&
    "$expected" = "17.5.1.6 0.0.25 nominal Standalone $changed $extras" &&
    "$first" = "17.5.1.6 0.0.25 nominal Standalone $running $extras" ]] &&
  environment && retained_cache && owned && guard_snapshot
}
preimage(){
 case "$phase" in
  CREATE) [[ "$1" = "$create" ]] && baseline ;;
  DELETE) [[ "$1" = "$remove" ]] && retained ;;
  *) return 1 ;;
 esac
}
# Called from the staged PTY immediately after validate-only and before
# its only submit. A disconnected supervisor cannot release either write.
guard_submission(){
 local permit
 [[ $# == 1 ]] && preimage "$1" &&
  echo "READY $phase" >&4 &&
  IFS= read -r -t 12 -u 3 permit && [[ "$permit" = "SUBMIT $phase" ]] &&
  preimage "$1"
}
discard(){
 local want=$1 result
 shift
 result=$(interactive_check "$@") && [[ "$result" = "$want" ]] && baseline
}

expected=$first
[[ "$mode" = PTY && "$first" = "17.5.1.6 0.0.25 nominal Standalone $running "* ]] && baseline || exit 81
discard 'REJECTED 01020036:3' "$remove" || exit 82
discard 'REJECTED 01020066:3' "$create" "$create" || exit 83
discard CLEAN "$create" || exit 84
discard 'REJECTED 01020036:3' "$create" "$remove" || exit 85
phase=CREATE
result=$(commit_cache "$create") && [[ "$result" = CLEAN ]] || exit 86
expected=$(snapshot) && retained && sleep 2 && retained || exit 87
echo READBACK
result=$(interactive_check "$remove") && [[ "$result" = CLEAN ]] && retained || exit 88
echo INVERSE_VALIDATED
phase=DELETE
result=$(commit_cache "$remove") && [[ "$result" = CLEAN ]] || exit 89
expected=$first
baseline && sleep 2 && baseline || exit 90
echo RESTORED
