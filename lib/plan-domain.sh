# Filter for the untouched-object digest only. Keep raw snapshots intact.
# The caller must check the pipeline status (pipefail) before using its hash.
studio_domain_listing(){
 [[ $# == 2 && ( $1 = original || $1 = changed ) && -n $2 ]] || return 1
 case "|$2|" in
  *'|net vlan '*|*'|net fdb vlan '*) ;;
  *) cat; return ;;
 esac
 [[ $2 != *\\* && $2 != *$'\n'* && $2 != *$'\r'* ]] || return 1
 # The marker must be a new record. A truncated last line must never
 # acquire a newline from awk and silently produce the baseline digest.
 { cat && printf 'STUDIO_DOMAIN_END\n'; } | LC_ALL=C awk -v phase="$1" -v keys="$2" '
 function reject(){bad=1; exit 1}
 BEGIN {
  n=split(keys,k,"[|]")
  for(i=1;i<=n;i++){
   if(!length(k[i]) || keysSeen[k[i]]++ || k[i]=="net route-domain /Common/0")reject()
   if(k[i] !~ /^net (fdb )?vlan /)continue
   if(k[i] !~ /^net (fdb )?vlan \/Common\/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*$/)reject()
   name=k[i]
   sub(/^net (fdb )?vlan \//,"",name)
   if(name=="Common/http-tunnel" || name=="Common/socks-tunnel")reject()
   if(k[i] ~ /^net vlan /){wanted[name]=1; count++}
   else fdb[name]=1
  }
  if(!count || count>32)reject()
  for(name in wanted)if(!(name in fdb))reject()
  for(name in fdb)if(!(name in wanted))reject()
 }
 ended {reject()}
 $0=="STUDIO_DOMAIN_END" {ended=1;next}
 $1=="net" && $2=="route-domain" && $3 ~ /^\/?Common\/0$/ {
  if($0!="net route-domain Common/0 {" || domain++)reject()
  inside=1
  print;next
 }
 members {
  if($0=="    }"){members=0; print;next}
  if($0 !~ /^        [a-zA-Z0-9_-][a-zA-Z0-9_.-]*\/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*$/ || seen[$1]++)reject()
  if($1 in wanted){
   if(phase!="changed")reject()
   added++
   next
  }
  print;next
 }
 inside {
  if($0=="}"){inside=0; print;next}
  if($0 !~ /^    /)reject()
  if($1=="id" && ($0!="    id 0" || id++))reject()
  if($1=="vlans"){
   if($0!="    vlans {" || block++)reject()
   members=1
  }
 }
 {print}
 END {
  if(bad || !ended || inside || members || domain!=1 || id!=1 || block!=1 ||
     !seen["Common/http-tunnel"] || !seen["Common/socks-tunnel"] ||
     added+0!=(phase=="changed" ? count : 0))exit 1
 }'
}
