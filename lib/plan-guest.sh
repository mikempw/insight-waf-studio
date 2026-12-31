# The invoking MCP tool sets only typed plan arrays and fixed listing flags.
exec 3<&0 </dev/null
unset LC_ALL
[[ $mode = PTY && $first == '17.5.1.6 0.0.25 '*' Standalone '* ]] || exit 80
same(){ local now; now=$(snapshot) && [[ $now = "$1" ]]; }
batch(){ local r; r=$(interactive_check "$@") && [[ $r = CLEAN ]]; }
inventory(){
 if [[ $format = 2 ]]; then scoped_defaults || return 1; else scoped_ltm || return 1; fi
 if [[ $format = 2 && -n ${interface_refs:-} ]]; then scoped_vlans || return 1
 else tmsh -q -c 'cd /; list net vlan recursive' || return 1
 fi
 if [[ $network_plan = yes ]]; then
  tmsh -q -c 'cd /; list net route-domain recursive; list net self recursive; list net route recursive' || return 1
 fi
 if [[ $profiles = yes ]]; then
  if [[ $format = 2 ]]; then scoped_profiles || return 1
  else tmsh -q -c 'cd /; list ltm profile client-ssl recursive; list ltm profile server-ssl recursive' || return 1
  fi
 fi
 return 0
}
# Bind all other objects even for creates with appliance-assigned defaults.
other(){
 if [[ -n ${paired_kind:-} ]];then paired_other "$1";return $?;fi
 if [[ ${extension_kind:-} = 'security bot-defense profile' || ${extension_kind:-} = 'apm url-filter' ]];then
  protection_other "$1";return $?
 fi
 local result media=${2:-raw} category=none
 if [[ ${extension_kind:-} = 'sys url-db url-category' || ${extension_kind:-} = 'auth partition' ]]; then
  category=$(tmsh -q list sys provision level | awk '
   /^sys provision / {module=$3}
   $1=="level" && $2!="none" {if($2!="nominal") exit 1; active[module]++; n++}
   END {if(n!=2||active["ltm"]!=1)exit 1
    if(active["apm"]==1)print "apm";else if(active["asm"]==1)print "asm";else exit 1}') || return 1
 fi
 result=$(tmsh -q -c 'cd /; list recursive' |
 { if [[ $format = 2 ]]; then studio_domain_listing "$1" "$keys" | stable_virtual_time; else cat; fi; } |
 { if [[ $media = active ]]; then studio_media_listing "$interface_refs"; else cat; fi; } | awk -v keys="$keys" -v address="${extension_address:-}" -v kind="${extension_kind:-}" -v profile="$category" -v phase="$1" -v object="${extension_name:-}" '
 BEGIN {n=split(keys,k,"|"); for(i=1;i<=n;i++) touched[k[i]]=1}
 /^[^[:space:]}]/ {
  key=$0
  sub(/ \{.*$/,"",key)
  if(match(key,/ [a-zA-Z0-9_-][a-zA-Z0-9_.-]*\//)) key=substr(key,1,RSTART) "/" substr(key,RSTART+1)
  # A firewall address list is also visible in the network and shared
  # namespaces. All three views must agree, with one empty host entry.
  if (kind=="security firewall address-list" &&
      (key=="net address-list " object || key=="security shared-objects address-list " object || key==kind " " object)) {
   if (phase!="changed" || !length(address) || views[key]++ ||
       $0!=substr(key,1,length(key)-length(object)) substr(object,2) " {" ||
       getline<=0 || $0!="    addresses {" ||
       getline<=0 || $0!="        " address " { }" ||
       getline<=0 || $0!="    }" || getline<=0 || $0!="}")exit 1
   view_count++
   next
  }
  # APM creates exactly two empty classification entries with this name.
  # Refuse a preexisting entry or an entry with any additional properties.
  if (kind=="sys url-db url-category" && (key=="ltm classification category " object || key=="ltm classification url-category " object)) {
   if(phase!="changed" || profile!="apm" || $0!="ltm classification " $3 " " substr(object,2) " { }")exit 1
   generated[$3]++
   next
  }
  # An APM partition creates two stock resource sandboxes. Verify
  # every line before projecting them away. No contents, custom path,
  # additional properties or pre-existing names can be discarded.
  if (kind=="auth partition" && index(key,"apm resource sandbox /" object "/")==1) {
   if (phase!="changed" || profile!="apm")exit 1
   if ($0=="apm resource sandbox " object "/citrix-client-package {") {
    uri="citrix";descr="Sandbox for Citrix client package files";citrix++
   } else if ($0=="apm resource sandbox " object "/hosted-content {") {
    uri="share";descr="Sandbox for static contents";hosted++
   } else exit 1
   if(getline<=0||$0!="    base-uri /" object "/public/" uri||
      getline<=0||$0!="    description \"" descr "\""||
      getline<=0||$0!="    partition " object||getline<=0||$0!="}")exit 1
   next
  }
  skip=(key in touched)
  # Preserve every other property on singletons. Match only a top-level
  # server list and its nested lines, including the empty-list form.
  field=""
  if (skip && key=="sys ntp") field="servers"
  if (skip && key=="sys syslog") field="remote-servers"
  if (skip && key=="sys dns") field="name-servers"
  if (skip && key=="sys url-db download-schedule /Common/urldb") field="status"
  if (field!="") {
   skip=0
   # TMOS prints an empty singleton on one line and a populated one
   # across several. Normalize just the exact empty representation.
   if ($0~/ \{ \}$/) {sub(/ \}$/, "", $0);print;print "}";next}
  }
 }
 field!="" && $0 ~ ("^    " field " ") {
  if (field=="status") {if ($0 !~ /^    status (true|false)$/) exit 1}
  else if ($0 ~ /\{$/) inside=1
  else if ($0 !~ / (none|\{ [^{}]* \})$/) exit 1
  next
 }
 inside && /^    }$/ {inside=0;next}
 inside && /^        / {next}
 inside {exit 1}
 !skip {print}
 END {
  if(inside)exit 1
  if(kind=="security firewall address-list" && phase=="changed" && view_count!=3)exit 1
  if(profile=="apm" && phase=="changed" && kind=="auth partition" && (citrix!=1 || hosted!=1))exit 1
  if(profile=="apm" && phase=="changed" && kind=="sys url-db url-category" && (generated["category"]!=1 || generated["url-category"]!=1))exit 1
 }
 /^}/ {skip=0}' | digest) || return 1
 printf '%s\n' "$result"
}
untouched_after(){
 local value
 value=$(other changed) || return 1
 [[ $value = "$untouched" ]] && return 0
 # A newly bound interface can acquire a negotiated speed. Accept the
 # alternative only if every other byte matches the original projection.
 [[ $format = 2 && -n ${interface_refs:-} ]] &&
 value=$(other changed active) && [[ $value = "$untouched" ]]
}
# The raw snapshot does not cover the separately scoped peer inventory.
# Recheck it after controller waits and inverse rehearsal, and after undo.
has_scoped_peers(){
 [[ -n ${paired_kind:-} || ${extension_kind:-} = 'security bot-defense profile' ||
    ${extension_kind:-} = 'apm url-filter' ]]
}
check_scoped_phase(){
 has_scoped_peers || return 0
 local value
 value=$(other "$1") && [[ $value = "$untouched" ]]
}
attach_submit_guard(){
 [[ $# == 1 ]] && guard_submission || return 1
 if [[ $action = deploy && $phase = original && "$1" = "${forward[0]}" && "$expected" = "$original" ]];then
  check_scoped_phase original
 elif [[ $phase = changed && "$1" = "${reverse[0]}" && "$expected" = "$changed" ]];then
  check_scoped_phase changed
 else return 1;fi
}
expected=$first
guard_submission || exit 81
phase=original
if [[ $action = rollback ]]; then phase=changed; fi
if [[ ${paired_kind:-} = attach ]];then attach_start || exit 82;fi
if [[ ${paired_kind:-} = udp ]];then udp_start || exit 82;fi
rest=$(other "$phase") || exit 82
if [[ $phase = changed && $rest != "$untouched" ]]; then
 untouched_after || exit 82
 rest=$untouched
fi
if [[ ${paired_kind:-} = attach ]];then echo "INFO $boot $rest $attach_stamp"
else echo "INFO $boot $rest";fi
inventory | base64 -w0 || exit 83
echo
[[ $action != inspect ]] || { guard_submission && echo CLOSED; exit; }
if [[ $action = rollback ]]; then
 [[ $first = "$changed" && $rest = "$untouched" ]] && batch "${reverse[@]}" || exit 84
else
 [[ $first = "$original" && $rest = "$untouched" ]] || { echo DRIFT; exit 85; }
 if [[ ${paired_kind:-} = udp ]];then
  udp_preflight || { echo FORWARD; exit 85; }
 elif [[ ${paired_kind:-} =~ ^(rule|template|lsn|napt|fps|link|request)$ ]];then
  file107_preflight || { echo FORWARD; exit 85; }
 elif ! batch "${forward[@]}";then echo FORWARD; exit 85
 elif [[ -n ${paired_kind:-} ]];then
  paired_preflight || { echo INVERSE; exit 85; }
 else batch "${forward[@]}" "${reverse[@]}" || { echo INVERSE; exit 85; }
 fi
fi
guard_submission || exit 86
echo READY
pending=no
commit(){
 local result
 result=$(commit_plan "$@") && [[ $result = CLEAN ]]
}
restore(){
 [[ $expected = "$changed" && $changed != "$original" ]] &&
 guard_submission && untouched_after && batch "${reverse[@]}" || return 1
 pending=no
 check_scoped_phase changed || return 1
 commit "${reverse[@]}" || return 1
 if [[ ${paired_kind:-} = udp ]];then
  udp_wait original && same "$original" || return 1
  expected=$original
  check_scoped_phase original && guard_submission && sleep 15 &&
   check_scoped_phase original && guard_submission
  return $?
 fi
 if [[ ${paired_kind:-} = request ]];then
  same "$original" || return 1
  expected=$original
  check_scoped_phase original && guard_submission && sleep 2 &&
   check_scoped_phase original && guard_submission
  return $?
 fi
 if [[ ${paired_kind:-} = link ]];then
  link_recovered && same "$original" || return 1
  expected=$original
  check_scoped_phase original && guard_submission && sleep 15 &&
   check_scoped_phase original && guard_submission
  return $?
 fi
 if [[ ${paired_kind:-} = attach ]];then
  # Reconstruct both original digests, preserving every sibling and saved
  # file. The raw snapshot is allowed to advance only after these checks.
  local candidate
  candidate=$(snapshot) && [[ $candidate == "17.5.1.6 0.0.25 nominal Standalone "* ]] &&
   check_scoped_phase original && same "$candidate" || return 1
  expected=$candidate
  guard_submission
  return $?
 fi
 if [[ $format = 2 && -n $monitor_keys$reverse_monitor_keys${interface_refs:-} ]]; then
  monitor_keys="$reverse_monitor_keys" wait_monitors "$original" || return 1
 else same "$original" || return 1
 fi
 expected=$original
 check_scoped_phase original && guard_submission
}
# A dropped controller channel rolls back only a known, stable post-image.
cleanup(){
 local rc=$?
 if [[ $pending = yes ]];then restore || exit 97; fi
 exit "$rc"
}
trap cleanup EXIT
trap 'exit 96' HUP INT TERM
read_verb(){ IFS= read -r -u 3 -t 110 verb; }
read_verb && guard_submission || exit 87
if [[ $action = review && $verb = CLOSE ]];then echo CLOSED; exit 0; fi
if [[ $action = deploy && $verb = APPLY ]];then
 check_scoped_phase original || exit 87
 if [[ ${paired_kind:-} =~ ^(rule|template|lsn|napt|fps|link|request)$ ]];then
  file107_apply || exit 88
 else commit "${forward[@]}" || exit 88
 fi
 # A monitor can report "checking" during its first interval. Do not
 # retain that transient state. A settled failure still needs the exact
 # changed snapshot, guarded inverse and controller restoration receipt.
 readiness=REVERSIBLE
 if [[ $format = 2 ]]; then
  wait_monitors || readiness=MONITOR_FAILED
  if [[ -n ${interface_refs:-} ]]; then wait_interfaces || readiness=INVENTORY_FAILED; fi
 fi
 if [[ ${paired_kind:-} = udp ]];then udp_wait changed || exit 89;fi
 if [[ ${paired_kind:-} = link ]];then link_persisted || exit 89;fi
 changed=$(snapshot) && [[ $changed != "$original" ]] && untouched_after || exit 89
 expected=$changed
 phase=changed
 if [[ ${paired_kind:-} = udp ]];then
  [[ "$changed" = "17.5.1.6 0.0.25 nominal Standalone $udp_observed "* ]] &&
   sleep 2 && guard_submission && check_scoped_phase changed || exit 89
 fi
 if [[ ${paired_kind:-} = request ]];then sleep 2 && guard_submission && check_scoped_phase changed || exit 89;fi
 pending=yes
 guard_submission || exit 90
 echo "APPLIED $changed"
 inventory | base64 -w0 || readiness=INVENTORY_FAILED
 echo
 batch "${reverse[@]}" || { echo POST_INVERSE; exit 92; }
 guard_submission || { echo POST_DRIFT; exit 92; }
 echo "$readiness"
 read_verb && guard_submission || exit 93
 if [[ $verb = RETAIN && $readiness = REVERSIBLE ]];then
  if has_scoped_peers;then check_scoped_phase changed && guard_submission || exit 93;fi
  pending=no; echo RETAINED; exit 0
 fi
fi
[[ $verb = RESTORE && ( $action = rollback || $pending = yes ) ]] && restore || exit 94
if [[ ${paired_kind:-} = attach || ${paired_kind:-} = link || ${paired_kind:-} = request || ${paired_kind:-} = udp ]];then
 echo DETACHED
 read_verb && [[ $verb = CONFIRM ]] && guard_submission && check_scoped_phase original && guard_submission || exit 95
fi
echo RESTORED
