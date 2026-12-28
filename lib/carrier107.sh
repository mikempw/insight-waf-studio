# Read-only projection for an empty namespace or one newly-created
# detached object. The caller supplies the sys provision level listing.
carrier_inventory() (
 [[ $# == 2 ]] || return 1
 export LC_ALL=C
 local kind=$1 target=$2 query
 [[ $target =~ ^/Common/[A-Za-z][A-Za-z0-9_-]{0,62}$ ]] || return 1
 case "${target,,}" in
  */all|*/none|*/default|*/recursive|*/glob|*/regex) return 1 ;;
 esac
 case "$kind" in
  'ltm lsn-pool') query='cd /; list ltm lsn-pool recursive' ;;
  'pem policy') query='cd /; list pem policy recursive' ;;
  'security anti-fraud profile') query='cd /; list security anti-fraud profile recursive' ;;
  *) return 1 ;;
 esac
 set -o pipefail
 {
  if tmsh -q -c "$query" </dev/null 2>/dev/null; then
   printf 'STUDIO_CARRIER_END\n'
  else
   printf 'STUDIO_CARRIER_ERROR\n'
   return 1
  fi
 } | awk -v kind="$kind" -v target="$target" '
 function fail(){bad=1;exit 1}
 function word(s){
  return s~/^[A-Za-z][A-Za-z0-9_-]*$/ && length(s)<=63 && tolower(s)!~/^(none|all|default)$/
 }
 function subnet(s, a,i){
  if(s!~/\/28$/)return 0
  if(split(substr(s,1,length(s)-3),a,"[.]")!=4)return 0
  for(i=1;i<=4;i++)if(a[i]!~/^(0|[1-9][0-9]?[0-9]?)$/ || a[i]+0>255)return 0
  return a[1]+0>0 && a[1]+0<224 && a[1]+0!=127 && !(a[1]+0==169 && a[2]+0==254) && a[4]%16==0
 }
 function pool(a,n, i,network,key,value){
  i=1
  while(i<=n){
   key=a[i++]
   if(seen[key]++)fail()
   if(key=="members"){
    if(a[i++]!="{" || !subnet(network=a[i++]) || a[i++]!="}")fail()
   }else{
    value=a[i++]
    if(!((key=="mode" && value=="napt") ||
        (key=="translation-port-range" && value=="4000-5000") ||
        (key=="client-connection-limit" && value~/^100$/)))fail()
   }
  }
  if(!network || (n!=4 && n!=10))fail()
  members="members { " network " }"
  return n==4?members:"mode napt " members " translation-port-range 4000-5000 client-connection-limit 100"
 }
 function policy(a,n, i,key,gate){
  i=1
  while(i<=n){
   key=a[i++]
   if(seen[key]++)fail()
   if(key=="status"){
    if(a[i++]!="enabled")fail()
   }else if(key=="rules"){
    if(a[i++]!="{")fail()
    gate=a[i++]
    if(!word(gate) || tolower(gate)~/^(recursive|glob|regex)$/ || a[i++]!="{")fail()
    if(!((a[i]=="precedence" && a[i+1]~/^10$/ && a[i+2]=="gate-status" && a[i+3]=="enabled") ||
         (a[i]=="gate-status" && a[i+1]=="enabled" && a[i+2]=="precedence" && a[i+3]~/^10$/)))fail()
    i+=4
    if(a[i++]!="}" || a[i++]!="}")fail()
   }else fail()
  }
  if(!gate || n!=12)fail()
  return "status enabled rules { " gate " { precedence 10 gate-status enabled } }"
 }
 function project(body, a,n){
  n=split(body,a," ")
  if(kind=="ltm lsn-pool")return pool(a,n)
  if(kind=="pem policy")return policy(a,n)
  if(n!=2 || a[1]!="description" || !word(a[2]))fail()
  return body
 }
 ended || length($0)>1024 || NR>32 {fail()}
 $0=="STUDIO_CARRIER_END" {if(inside)fail();ended=1;next}
 !inside {
  if(count++ || ($0!=kind " " target " {" && $0!=kind " " substr(target,2) " {"))fail()
  inside=1;next
 }
 $0=="}" {entry=project(body);inside=0;next}
 {
  if(!/^    [A-Za-z0-9_.\/{} -]+$/ || !NF || length(body)>512)fail()
  for(i=1;i<=NF;i++)body=body (body==""?"":" ") $i
 }
 END {
  if(bad || inside || !ended)exit 1
  print "# studio-carrier " kind " " target
  if(count)print kind " " target " { " entry " }"
 }'
)
