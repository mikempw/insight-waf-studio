# Read only one scoped singleton. Never send recursive configuration or
# diagnostics to the controller. Presence and effective defaults are distinct.
settings_inventory(){
 [[ $# == 2 && "$1" == "$2" ]] || return 1
 local kind=$1 heading=$1 expected raw value shape program
 local -a query
 case "$kind" in
  'sys dns')
   query=(sys dns name-servers)
   expected='name-servers none' ;;
  'sys url-db download-schedule urldb')
   heading='sys url-db download-schedule Common/urldb'
   query=(sys url-db download-schedule urldb status)
   expected='status true' ;;
  'analytics global-settings')
   query=(analytics global-settings offbox-protocol offbox-tcp-addresses offbox-tcp-port)
   expected='offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0' ;;
  *) return 1 ;;
 esac
 program='
 function fail(){bad=1;exit 1}
 function host(s,  a,i){
  if(split(s,a,"[.]")!=4)return 0
  for(i=1;i<=4;i++)if(a[i]!~/^(0|[1-9][0-9]?[0-9]?)$/ || a[i]+0>255)return 0
  return a[1]+0>0 && a[1]+0<224 && a[1]+0!=127 && !(a[1]+0==169 && a[2]+0==254)
 }
 function parse(  a,n,i,k,v){
  n=split(body,a," ")
  if(kind=="sys dns"){
   if(n==2 && body=="name-servers none")return body
   if(n==4 && a[1]=="name-servers" && a[2]=="{" && host(a[3]) && a[4]=="}")return body
   fail()
  }
  if(kind=="sys url-db download-schedule urldb"){
   if(body=="status true" || body=="status false")return body
   fail()
  }
  for(i=1;i<=n;){
   k=a[i++];v=a[i++]
   if(k in f)fail()
   if(k=="offbox-tcp-addresses" && v=="{"){
    if(!host(a[i]) || a[i+1]!="}")fail()
    v="{ " a[i] " }";i+=2
   }
   f[k]=v;count++
  }
  if(count!=3)fail()
  if(f["offbox-protocol"]=="none" && f["offbox-tcp-addresses"]=="none" && f["offbox-tcp-port"]=="0")
   return "offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0"
  if(f["offbox-protocol"]=="tcp" && f["offbox-tcp-addresses"]~/^[{] / && f["offbox-tcp-port"]=="514")
   return "offbox-protocol tcp offbox-tcp-addresses " f["offbox-tcp-addresses"] " offbox-tcp-port 514"
  fail()
 }
 inside{
  if($0=="}"){if(!length(body))fail();inside=0;next}
  if(!/^    / || !NF || length($0)>256 || length(body)>512)fail()
  if(raw && kind=="sys dns" && $0=="    description configured-by-dhcp"){
   if(description++ || (length(body) && parse()!=body))fail()
   next
  }
  for(i=1;i<=NF;i++)body=body (body?" ":"") $i
  next
 }
 {
  candidate=(kind=="sys dns" && $1=="sys" && $2=="dns") ||
    (kind=="analytics global-settings" && $1=="analytics" && $2=="global-settings") ||
    (kind=="sys url-db download-schedule urldb" && $1=="sys" && $2=="url-db" && $3=="download-schedule")
  if(candidate){
   if(other || seen++)fail()
   if(raw && $0==heading " { }"){empty=1;next}
   if($0!=heading " {")fail()
   inside=1;next
  }
  if(!raw)fail()
  if(other){
   if($0=="}")other=0
   next
  }
  if(!NF)next
  if(!/^[a-z][a-z0-9-]* .* [{]/)fail()
  if(/ [{]$/)other=1
  else if(!/ [}]$/)fail()
 }
 END{
  if(bad || inside || other || seen!=1)exit 1
  if(empty)print "EMPTY"
  else print parse()
 }'
 # Capture only a validated projection and observe both pipeline exit codes.
 raw=$(set -o pipefail
  tmsh -q -c 'cd /; list recursive' </dev/null 2>/dev/null |
   LC_ALL=C awk -v raw=1 -v kind="$kind" -v heading="$heading" "$program") || return 1
 value=$(set -o pipefail
  tmsh -q list "${query[@]}" </dev/null 2>/dev/null |
   LC_ALL=C awk -v raw=0 -v kind="$kind" -v heading="$kind" "$program") || return 1
 if [[ $raw == EMPTY ]];then
  [[ $value == "$expected" ]] || return 1
  shape=EMPTY
 else
  [[ -n $raw && $raw == "$value" ]] || return 1
  shape=NONEMPTY
 fi
 printf "# studio-recursive %s %s\n%s {\n    %s\n}\n" "$kind" "$shape" "$kind" "$value"
}
