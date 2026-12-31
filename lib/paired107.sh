# Independent of policy inputs. This file is loaded only after matching an
# exact command batch. The original snapshot includes the raw root listing.
paired_environment(){
 local field
 tmsh -q show sys mcp-state | grep -w full-config-load-succeed >/dev/null &&
 tmsh -q list cm device one-line | awk 'END{exit NR!=1 || $1!="cm" || $2!="device" || NF<4}' &&
 tmsh -q list sys provision level | awk -v kind="$paired_kind" '
  /^sys provision / {if(inside||NF!=4||$4!="{"||seen[$3]++)exit 1; module=$3;inside=1;got=0;next}
  $1=="level" {if(!inside||NF!=2||got++)exit 1
   if($2=="nominal") {active[module]=1;n++} else if($2!="none")exit 1
   next}
  $1=="}" && NF==1 {if(!inside||!got)exit 1;inside=0;next}
  NF {exit 1}
  END{
   if(inside||!active["ltm"])exit 1
   if(kind=="rule"||kind=="template"||kind=="attach"){
    if(n!=2||active["apm"]+active["asm"]!=1)exit 1
    print active["apm"]?"apm,ltm":"asm,ltm"
   }else if(kind=="lsn"||kind=="napt"){
    if(n!=2||!active["cgnat"])exit 1
    print "cgnat,ltm"
   }else if(kind=="request"){
    if(n!=2||!active["apm"])exit 1
    print "apm,ltm"
   }else if(kind=="udp"){
    count=split("afm apm asm avr cgnat dos fps gtm ilx lc ltm pem sslo swg urldb",required," ")
    for(i=1;i<=count;i++)if(seen[required[i]]!=1)exit 1
    for(id in seen)total++
    if(n!=2||!active["gtm"]||total!=count)exit 1
    print "gtm,ltm"
   }else if(kind=="link"){
    if(n!=2||!active["gtm"]||active["lc"]||!seen["lc"])exit 1
    print "gtm,ltm"
   }else if(kind=="fps"){
    if(n!=2||!active["fps"])exit 1
    print "fps,ltm"
   }else if(n!=3||!active["apm"]||!active["asm"])exit 1
  }'
}
cache_remainder(){
 tmsh -q -c 'cd /; list recursive' | LC_ALL=C awk -v target="$object" '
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
  END{if(count!=1)exit 1}' | digest
}
# Never absorb a simultaneous config save or sibling change into the new
# snapshot. Reconstruct the original file-specific digest from plan-mcp.mjs.
# owned has already checked the actual template namespace minus our object.
file107_peers() (
 set -o pipefail
 local ltm saved107 templates107 network prior107
 if [[ $paired_kind = udp ]];then [[ $# = 2 ]] || exit 1
 else [[ $# = 1 ]] || exit 1;fi
 case "$paired_kind" in
  rule|lsn|napt|fps|attach|request) templates107=none ;;
  udp) templates107=$udp_original ;;
  link) templates107=$link_original ;;
  template)
   templates107=${template_scoped_base:-}
   [[ $templates107 =~ ^[a-f0-9]{64}$ ]] || exit 1 ;;
  *) exit 1 ;;
 esac
 if [[ $paired_kind = attach ]];then ltm=$(attach_ltm) || exit 1
 elif [[ $paired_kind = udp ]];then ltm=$(udp_ltm_snapshot) || exit 1
 else ltm=$(scoped_ltm | digest) || exit 1
 fi
 saved107=$(sha256sum /config/bigip.conf /config/bigip_base.conf | digest) || exit 1
 ltm=$(printf "%s %s %s" "$ltm" "$saved107" "$templates107" | digest) || exit 1
 network=$(tmsh -q -c 'cd /; list net vlan recursive; list net route-domain recursive; list net self recursive' 2>/dev/null | digest) || exit 1
 [[ "$ltm $network" = "$1" ]] || exit 1
 if [[ $paired_kind = udp ]];then
  # The active snapshot binds the real generated service. Reconstruct
  # the empty baseline independently with the same saved files and VLAN.
  prior107=$(udp_empty_ltm) &&
   prior107=$(printf "%s %s %s" "$prior107" "$saved107" "$templates107" | digest) &&
   [[ "$prior107 $network" = "$2" ]] || exit 1
 fi
)
paired_other() (
 local baseline=${original:-$first} running extras scoped actual
 [[ $# == 1 && $baseline == '17.5.1.6 0.0.25 nominal Standalone '* ]] && paired_environment >/dev/null || exit 1
 read -r running extras <<< "${baseline#*Standalone }"
 [[ $running =~ ^[a-f0-9]{64}$ ]] || exit 1
 if [[ $paired_kind = udp ]];then
  udp_other "$1" "$extras"
  exit $?
 fi
 if [[ $paired_kind = request ]];then
  request_other "$1" "$extras"
  exit $?
 fi
 if [[ $paired_kind = attach ]];then
  [[ "$running" = "$attach_running" ]] && attach_other "$1" "$extras"
  exit $?
 fi
 if [[ $paired_kind = link ]];then
  levels && file107_peers "$extras" || exit 1
  case "$1" in
   original) [[ "$link_checkpoint" = "$link_original" ]] || exit 1 ;;
   changed) [[ "$link_checkpoint" != "$link_original" ]] && link_project || exit 1 ;;
   *) exit 1 ;;
  esac
 fi
 scoped=$running
 case "$1" in
  original)
   if [[ $paired_kind = template ]];then template_scoped_base=${untouched:-};fi
   empty_objects || exit 1
   if [[ $paired_kind = template ]];then scoped=$template_scoped_base;fi
   if [[ $paired_kind = linked ]];then scoped=$linked_scoped_base;fi
   actual=$(tmsh -q -c 'cd /; list recursive' | digest) && [[ $actual = "$running" ]] || exit 1 ;;
  changed)
   if [[ $paired_kind = template ]];then
    scoped=$untouched
    template_scoped_base=$scoped
   fi
   if [[ $paired_kind = linked ]];then
    scoped=$untouched
    linked_scoped_base=$scoped
   fi
   retained_object || exit 1
   if [[ $paired_kind = cache || $paired_kind = resolver ]];then
    actual=$(cache_remainder) && [[ $actual = "$running" ]] || exit 1
   else owned || exit 1
   fi
   if [[ $paired_kind = rule || $paired_kind = template || $paired_kind = lsn || $paired_kind = napt || $paired_kind = fps ]];then
    file107_peers "$extras" || exit 1
   fi ;;
  *) exit 1 ;;
 esac
 if [[ $paired_kind = link ]];then
  # Check the complete saved file again after the targeted and root reads.
  actual=$(link_saved) && [[ "$actual" = "$link_checkpoint" ]] || exit 1
  scoped=$link_original
 fi
 if [[ $paired_kind = fps ]];then
  local installed
  installed=$(fps_projection "$1"_scope) && [[ $installed =~ ^[a-f0-9]{64}$ ]] || exit 1
  scoped=$(printf '%s %s' "$running" "$installed" | digest) || exit 1
 fi
 [[ $scoped =~ ^[a-f0-9]{64}$ ]] && printf '%s\n' "$scoped"
)
paired_inventory(){
 local status=ABSENT
 [[ $phase = original || $phase = changed ]] || return 1
 if [[ $phase = changed ]];then status=PRESENT;fi
 local profile=apm,asm,ltm
 if [[ $paired_kind = rule || $paired_kind = template || $paired_kind = attach ]];then
  profile=$(paired_environment) || return 1
  [[ $profile = apm,ltm || $profile = asm,ltm ]] || return 1
 elif [[ $paired_kind = lsn || $paired_kind = napt ]];then
  profile=$(paired_environment) && [[ $profile = cgnat,ltm ]] || return 1
 elif [[ $paired_kind = request ]];then
  profile=$(paired_environment) && [[ $profile = apm,ltm ]] || return 1
 elif [[ $paired_kind = link || $paired_kind = udp ]];then
  profile=$(paired_environment) && [[ $profile = gtm,ltm ]] || return 1
 elif [[ $paired_kind = fps ]];then
  profile=$(paired_environment) && [[ $profile = fps,ltm ]] || return 1
 fi
 printf 'STUDIO107 %s %s %s COMPLETE\n' "$paired_kind" "$profile" "$status"
}
# Negative controls never authorize a submit on their own. Require the
# exact paired receipts in the controller, an empty namespace here and
# a clean forward validation. Validate the inverse again on the postimage.
paired_preflight(){
 local result expected_code=01020036:3
 case "$paired_kind" in
  attach)
   guard_submission && batch "${forward[0]}" "${reverse[0]}" && guard_submission && check_scoped_phase original
   return $? ;;
  dos|linked) expected_code=01070295:3 ;;
  cache|resolver)
   result=$(interactive_check "${forward[0]}" "${forward[0]}") &&
    [[ $result = "REJECTED 01020066:3" ]] && guard_submission || return 1 ;;
  app) ;;
  *) return 1 ;;
 esac
 result=$(interactive_check "${reverse[0]}") && [[ $result = "REJECTED 01020036:3" ]] &&
  guard_submission &&
  result=$(interactive_check "${forward[@]}" "${reverse[@]}") &&
  [[ $result = "REJECTED $expected_code" ]] && guard_submission &&
  result=$(paired_other original) && [[ $result = "$untouched" ]]
}
