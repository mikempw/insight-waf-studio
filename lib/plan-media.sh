# Changed-state projection only, after the raw snapshot has been checked.
# The caller must use pipefail and verify the resulting untouched digest.
studio_media_listing(){
 [[ $# == 1 && -n $1 && $1 != *\\* && $1 != *$'\n'* && $1 != *$'\r'* ]] || return 1
 # A truncated line must not acquire its missing newline from awk.
 { cat && printf 'STUDIO_MEDIA_END\n'; } | LC_ALL=C awk -v refs="$1" '
 function reject(){bad=1;exit 1}
 BEGIN {
  n=split(refs,items,"[|]")
  if(!n || n>32)reject()
  for(i=1;i<=n;i++){
   if(split(items[i],pair,",")!=2 ||
      pair[1] !~ /^\/Common\/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*$/ ||
      pair[2] !~ /^[1-9][0-9]?\.[1-9][0-9]?$/)reject()
   # Keep 1.1 and 1.10 distinct even on awk implementations with numeric keys.
   if(names[pair[1]]++ || wanted["port:" pair[2]]++)reject()
  }
 }
 ended {reject()}
 $0=="STUDIO_MEDIA_END" {ended=1;next}
 $1=="net" && $2=="interface" && (("port:" $3) in wanted) {
  if(active || $0!="net interface " $3 " {")reject()
  active="port:" $3
  if(seen[active]++)reject()
  print;next
 }
 active {
  if($0=="}"){
   if(depth || removed[active]!=1)reject()
   active=""
  }else if($1=="media-active"){
   if(depth || $0!="    media-active 10000T-FD" || removed[active]++)reject()
   next
  }else{
   if($0 !~ /^    /)reject()
   if($0 ~ / \{$/)depth++
   if($0 ~ /^ +\}$/ && --depth<0)reject()
  }
 }
 {print}
 END {
  if(bad || !ended || active || depth)exit 1
  for(port in wanted)if(seen[port]!=1 || removed[port]!=1)exit 1
 }'
}

# A new untagged port can negotiate after commit. Do not use the instant
# between activation and the speed appearing as a rollback reference.
wait_interfaces(){
 local deadline=$((SECONDS+30)) previous='' sample i
 [[ -n ${interface_refs:-} ]] || return 1
 for i in {1..12};do
  if sample=$(set -o pipefail
    tmsh -q -c 'cd /; list recursive' 2>/dev/null |
    studio_media_listing "$interface_refs" | stable_virtual_time | digest
   ) && [[ -n $sample ]];then
   if [[ $previous = "$sample" ]] && ((SECONDS<deadline)); then return 0; fi
   previous=$sample
  else previous=''; fi
  ((SECONDS<deadline)) && sleep 2 || return 1
 done
 return 1
}
