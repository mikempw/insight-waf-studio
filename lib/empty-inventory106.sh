# Fixed reads only. The caller lists provisioning, hashes the complete
# snapshot and separately binds every untouched object. Inspect membership
# and inherited settings locally before returning name-only stock markers.
empty_inventory() (
 [[ $# = 2 ]] || return 1
 export LC_ALL=C
 local kind=$1 target=$2 name=$2
 case "$kind" in
  'auth partition') ;;
  'cm device-group'|'cm traffic-group')
   [[ $target = /Common/* ]] || return 1
   name=${target#/Common/} ;;
  *) return 1 ;;
 esac
 [[ $name =~ ^[A-Za-z][A-Za-z0-9_-]{0,62}$ ]] || return 1
 case "${name,,}" in
  common|all|none|default|root|recursive|glob|regex|shared|system|datagroup) return 1 ;;
 esac
 if [[ $kind = cm* ]]; then
  case "${name,,}" in
   device_trust_group|datasync-global-dg|traffic-group-1|traffic-group-local-only) return 1 ;;
   gtm|datasync-device-*-dg) [[ $kind != 'cm device-group' ]] || return 1 ;;
  esac
 fi
 set -o pipefail
 {
  case "$kind" in
   'auth partition')
    tmsh -q list auth partition default-route-domain &&
     printf 'STUDIO_FOLDERS\n' &&
     tmsh -q -c 'cd /; list sys folder recursive' ;;
   'cm device-group') tmsh -q -c 'cd /; list cm device-group recursive devices type' ;;
   'cm traffic-group') tmsh -q -c 'cd /; list cm traffic-group recursive description ha-order' ;;
  esac && printf 'STUDIO_END\n'
 } </dev/null 2>/dev/null | awk -v kind="$kind" -v target="$target" '
 function fail(){bad=1;exit 1}
 function emit(body){out=out kind " " name " { " (body!=""?body " ":"") "}\n"}
 function finish(  isTarget,member){
  isTarget=(name==target)
  if(section=="sys folder"){
   if(name=="/"){
    if(body!="device-group none inherited-devicegroup false inherited-traffic-group false traffic-group Common/traffic-group-1")fail()
    root++
   }else if(name=="Common" || isTarget){
    if(body!="device-group none inherited-devicegroup true inherited-traffic-group true traffic-group Common/traffic-group-1")fail()
    if(isTarget)folder++;else common++
   }else if(name!~/^Common\/[A-Za-z0-9_.-]+(\/[A-Za-z0-9_.-]+)*$/)fail()
  }else if(kind=="auth partition"){
   if(body!="default-route-domain 0" || (!isTarget && name!="Common"))fail()
   if(isTarget)partition++;else marker++
   emit(body)
  }else if(kind=="cm device-group"){
   if(isTarget){
    if(body!="devices none type sync-only" && body!="devices { } type sync-only")fail()
    emit("type sync-only")
   }else{
    if(name=="/Common/device_trust_group")marker++
    else if(name!~/^\/Common\/(gtm|datasync-global-dg|datasync-device-[A-Za-z0-9_.-]+-dg)$/)fail()
    if(body!~/^devices [{] \/?Common\/[A-Za-z0-9_.-]+ [{] [}] [}] type sync-only$/)fail()
    split(body,member," ")
    sub(/^\//,"",member[3])
    if(localDevice!="" && localDevice!=member[3])fail()
    localDevice=member[3]
    emit("")
   }
  }else{
   if(isTarget){
    if(body!="description qa ha-order none")fail()
    emit("description qa")
   }else{
    if(name=="/Common/traffic-group-local-only")marker++
    else if(name!="/Common/traffic-group-1")fail()
    if(body!="description none ha-order none")fail()
    emit("")
   }
  }
  inside=0
 }
 BEGIN {section=kind}
 ended || length($0)>4096 || NR>65536 {fail()}
 $0=="STUDIO_FOLDERS" {
  if(inside || section!="auth partition")fail()
  section="sys folder";next
 }
 $0=="STUDIO_END" {if(inside)fail();ended=1;next}
 inside {
  if($0=="}"){finish();next}
  if(!/^    / || !NF || length(body)>8192)fail()
  for(i=1;i<=NF;i++)body=body (body!=""?" ":"") $i
  next
 }
 {
  if($1 " " $2!=section || $3!~/^[A-Za-z0-9_.\/-]+$/ ||
     ($0!=section " " $3 " {" && $0!=section " " $3 " { }"))fail()
  name=$3
  if($1=="cm" && name~/^Common\//)name="/" name
  if(seen[section,tolower(name)]++)fail()
  body="";inside=1
  if(NF==5)finish()
 }
 END {
  if(bad || inside || !ended || marker!=1)exit 1
  if(kind=="auth partition" && (root!=1 || common!=1 || partition+0!=folder+0))exit 1
  printf "%s",out
 }'
)
