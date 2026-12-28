# Read only the three AFM families. Keep stock rule bodies on the device.
# The caller lists provisioning and independently binds untouched objects.
afm_inventory() (
 [[ $# == 2 && $2 == /Common/* ]] || return 1
 local kind=$1 target=$2 name=${2#/Common/}
 case "$kind" in
  'security firewall address-list'|'security firewall rule-list'|'security firewall policy') ;;
  *) return 1 ;;
 esac
 [[ $name =~ ^[A-Za-z][A-Za-z0-9_-]{0,62}$ ]] || return 1
 case "${name,,}" in all|none|default) return 1 ;; esac
 export LC_ALL=C
 set -o pipefail
 {
  tmsh -q -c 'cd /; list security firewall address-list recursive' &&
  printf 'STUDIO_RULES\n' &&
  tmsh -q -c 'cd /; list security firewall rule-list recursive' &&
  printf 'STUDIO_POLICIES\n' &&
  tmsh -q -c 'cd /; list security firewall policy recursive' &&
  printf 'STUDIO_END\n'
 } </dev/null 2>/dev/null | awk -v kind="$kind" -v target="$target" '
 function fail(){bad=1;exit 1}
 function path(s){
  return s ~ /^\/Common\/[A-Za-z][A-Za-z0-9_-]*$/ && length(s)<=71 && tolower(s)!~/\/(all|none|default)$/
 }
 function host(s,  a,i){
  if(split(s,a,"[.]")!=4)return 0
  for(i=1;i<=4;i++)if(a[i]!~/^(0|[1-9][0-9]?[0-9]?)$/ || a[i]+0>255)return 0
  return a[1]+0>0 && a[1]+0<224 && a[1]+0!=127 && !(a[1]+0==169 && a[2]+0==254)
 }
 function finish(  a,v){
  inside=0
  if(builtin){stock[name]++;return}
  gsub(/ Common\//," /Common/",body)
  split(body,a," ")
  if(n==1){
   v=a[3]
   if(!host(v) || body!="addresses { " v " { } }")fail()
   body="addresses { " v " }"
  }else if(n==2){
   v=a[13]
   if(!path(v) || body!="rules { qa_allow { action accept ip-protocol tcp source { address-lists { " v " } } } }")fail()
  }else{
   v=a[6]
   if(!path(v) || body!="rules { qa_filter { rule-list " v " } }")fail()
  }
  if(n>1 && previous[n-1]!=v)fail()
  if((family[n]==kind && name!=target) || n>stage || previous[n]!="")fail()
  previous[n]=name
  entries[n]=family[n] " " name " { " body " }"
 }
 BEGIN {
  family[1]="security firewall address-list"
  family[2]="security firewall rule-list"
  family[3]="security firewall policy"
  for(i=1;i<=3;i++)if(kind==family[i])stage=i
  base="/Common/_sys_self_allow_"
  split("all defaults management",suffix," ")
  n=1
 }
 ended || length($0)>4096 || NR>65536 {fail()}
 $0=="STUDIO_RULES" {if(inside || n!=1)fail();n=2;next}
 $0=="STUDIO_POLICIES" {if(inside || n!=2)fail();n=3;next}
 $0=="STUDIO_END" {if(inside || n!=3)fail();ended=1;next}
 inside {
  if($0=="}"){finish();next}
  if(!/^    / || !NF)fail()
  if(builtin)next
  if(length(body)>1024)fail()
  for(i=1;i<=NF;i++)body=body (body!=""?" ":"") $i
  next
 }
 {
  if($0!=family[n] " " $4 " {" && $0!=family[n] " " $4 " { }")fail()
  name=$4
  if(name~/^Common\//)name="/" name
  builtin=(n==2 && name~/^\/Common\/_sys_self_allow_(all|defaults|management)$/)
  if(!builtin && !path(name))fail()
  inside=1;body=""
  if(NF==6)finish()
 }
 END {
  if(bad || inside || !ended || !stage || (stage>1 && previous[stage-1]==""))exit 1
  for(i=1;i<=3;i++)if(stock[base suffix[i]]!=1)exit 1
  print "# studio-afm " kind " " target
  for(i=1;i<=3;i++)print family[2] " " base suffix[i] " { }"
  for(i=1;i<=stage;i++)if(i in entries)print entries[i]
 }'
)
