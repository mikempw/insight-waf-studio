# Read the selected namespace only. Provisioning is listed by the caller.
# Never forward stock descriptions, diagnostics, or a partial inventory.
profiles_inventory() (
 [[ $# == 2 ]] || return 1
 export LC_ALL=C
 local kind=$1 target=$2 query
 [[ $target =~ ^/Common/[A-Za-z][A-Za-z0-9_-]{0,62}$ ]] || return 1
 case "${target,,}" in
  */all|*/none|*/default|*/recursive|*/glob|*/regex) return 1 ;;
 esac
 case "$kind" in
  'ltm profile analytics') query='cd /; list ltm profile analytics recursive defaults-from' ;;
  'security log profile') query='cd /; list security log profile recursive description' ;;
  *) return 1 ;;
 esac
 set -o pipefail
 { tmsh -q -c "$query" </dev/null 2>/dev/null && printf 'STUDIO_PROFILES_END\n'; } |
 awk -v kind="$kind" -v target="$target" '
 function fail(){bad=1;exit 1}
 BEGIN {
  avr=(kind=="ltm profile analytics")
  if(avr)stock["/Common/analytics"]=1
  else{
   stock["/Common/Log all requests"]=1
   stock["/Common/Log illegal requests"]=1
   stock["/Common/global-network"]=1
   stock["/Common/internal-remote-logger-cloud-security-services"]=1
   stock["/Common/local-bot-defense"]=1
   stock["/Common/local-dos"]=1
  }
  for(s in stock)if(tolower(s)==tolower(target))fail()
 }
 ended || length($0)>4096 || NR>64 {fail()}
 $0=="STUDIO_PROFILES_END" {if(inside)fail();ended=1;next}
 !inside {
  if(index($0,kind " ")!=1 || !/ [{]$/)fail()
  name=substr($0,length(kind)+2,length($0)-length(kind)-3)
  quoted=(name~/^"\/?Common\/Log (all|illegal) requests"$/)
  if(quoted)name=substr(name,2,length(name)-2)
  else if(name!~/^\/?Common\/[A-Za-z][A-Za-z0-9_-]*$/)fail()
  if(substr(name,1,1)!="/")name="/" name
  if((name!=target && !(name in stock)) || seen[name]++)fail()
  inside=1;fields=0;body="";next
 }
 $0=="}" {
  if(fields!=1)fail()
  token=quoted?"\"" name "\"":name
  output=output kind " " token " { " (body==""?"":body " ") "}\n"
  inside=0;next
 }
 {
  if(fields++)fail()
  if(avr){
   if(name==target){
    if($0!~/^    defaults-from \/?Common\/analytics$/)fail()
    body="defaults-from /Common/analytics"
   }else{
    if($0!="    defaults-from none")fail()
    body="defaults-from none"
   }
  }else if(name==target){
   if($0!~/^    description [A-Za-z][A-Za-z0-9_-]*$/ || length($2)>63)fail()
   body="description " $2
  }else if($0!~/^    description ("[^"]*"|[A-Za-z0-9_.\/-]+)$/)fail()
 }
 END {
  if(bad || inside || !ended)exit 1
  for(s in stock)if(seen[s]!=1)exit 1
  printf "%s",output
 }'
)
