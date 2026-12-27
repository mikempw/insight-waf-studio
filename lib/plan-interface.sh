# A recursive listing can abbreviate an untagged member as "1.1 { }".
# Only project that spelling in the model inventory. Raw drift digests and
# the actual configuration must retain the original bytes.
studio_interface_listing(){
 LC_ALL=C awk -v refs="$1" -v proof="$2" '
 function reject(){bad=1;exit 1}
 BEGIN {
  n=split(refs,r,"[|]")
  for(i=1;i<=n;i++){
   if(split(r[i],v,",")!=2 || (v[1] in wanted) || used[v[2]]++)reject()
   wanted[v[1]]=v[2]
  }
 }
 /^net vlan /{
  if(active)reject()
  name=substr($3,1,1)=="/" ? $3 : "/" $3
  if(name in wanted){
   if($0!="net vlan " $3 " {" || seen[name]++)reject()
   active=1;member="        " wanted[name] " {";section=app=mode=untagged=0
  }else if(proof)reject()
 }
 !active {if(proof && NF)reject();print;next}
 /^net vlan / {print;next}
 phase==1 {
  if(!proof && $0==member " }"){
   print member;print "            untagged";print "        }";phase=3;next
  }
  if($0!=member)reject()
  phase=2;print;next
 }
 phase==2 {
  if(proof && $0=="            app-service none" && !app++){}
  else if($0=="            untagged" && !untagged++){}
  else if(proof && $0=="            tag-mode none" && !mode++){}
  else if($0=="        }" && untagged==1 && (!proof || (app==1 && mode==1)))phase=3
  else reject()
  print;next
 }
 phase==3 {if($0!="    }")reject();phase=0;print;next}
 $1=="interfaces" {
  if($0!="    interfaces {" || section++)reject()
  phase=1;print;next
 }
 /^}$/ {if(section!=1)reject();active=0;print;next}
 !/^    / || $1=="tagged" || $1=="untagged" || $1=="tag-mode" {reject()}
 {print}
 END {
  if(bad || active || phase)exit 1
  for(name in wanted)if(seen[name]!=1)exit 1
 }'
}

scoped_vlans(){
 if [[ -z ${interface_refs:-} ]];then tmsh -q -c 'cd /; list net vlan recursive';return;fi
 case "$action" in
  inspect|review) tmsh -q -c 'cd /; list net vlan recursive';return;;
  deploy) if [[ ${pending:-no} != yes ]];then tmsh -q -c 'cd /; list net vlan recursive';return;fi;;
  rollback) ;;
  *) return 1;;
 esac
 local LC_ALL=C ref name vlan_text out
 local -a refs
 [[ $interface_refs != *$'\n'* && $interface_refs != *'|' ]] || return 1
 IFS='|' read -r -a refs <<< "$interface_refs" || return 1
 (( ${#refs[@]}>=1 && ${#refs[@]}<=32 )) || return 1
 for ref in "${refs[@]}";do
  [[ $ref =~ ^(/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*){2,},[1-9][0-9]?\.[1-9][0-9]?$ ]] || return 1
  name=${ref%,*}
  [[ "|$keys|" == *"|net vlan $name|"* ]] || return 1
 done
 for ref in "${refs[@]}";do
  name=${ref%,*}
  ( set -o pipefail
    tmsh -q -c "cd /; list net vlan $name all-properties" 2>/dev/null |
     studio_interface_listing "$ref" 1 >/dev/null
  ) || return 1
 done
 # Buffer until both reads succeeded. A sentinel preserves trailing newlines.
 vlan_text=$(tmsh -q -c 'cd /; list net vlan recursive' && printf '.') || return 1
 out=$(set -o pipefail
  printf '%s\n' "${vlan_text%.}" | studio_interface_listing "$interface_refs" 0 && printf '.') || return 1
 printf '%s' "${out%$'\n.'}"
}
