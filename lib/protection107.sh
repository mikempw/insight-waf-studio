# Read-only namespace projection for two fixed lab objects. The caller
# provides provisioning, version, full snapshot and untouched-object checks.
protection_inventory() (
 [[ $# == 2 ]] || return 1
 local kind=$1 target=$2 query body projection state peers hash
 unset LC_ALL
 set -o pipefail
 case "$kind $target" in
  'apm url-filter /Common/qa_filter')
   query='cd /Common; list apm url-filter description'
   body='description qa' ;;
  'security bot-defense profile /Common/qa_bot')
   query='cd /Common; list security bot-defense profile api-access-strict-mitigation'
   body='api-access-strict-mitigation disabled' ;;
  *) return 1 ;;
 esac
 # Validate both arguments independently so their boundary cannot move.
 [[ "$target" = /Common/qa_filter || "$target" = /Common/qa_bot ]] || return 1
 projection=$(
  { tmsh -q -c "$query" </dev/null 2>&1 && printf 'STUDIO_END\n'; } |
  LC_ALL=C awk -v kind="$kind" -v target="$target" -v expected="$body" '
   function fail(){bad=1;exit 1}
   ended || length($0)>1024 || NR>768 {fail()}
   $0=="STUDIO_END" {if(inside)fail();ended=1;next}
   !inside {
    if(index($0,kind " ")!=1 || !/ [{]$/)fail()
    name=substr($0,length(kind)+2,length($0)-length(kind)-3)
    sub(/^\/?Common\//,"",name)
    if(name!~/^[A-Za-z0-9_][A-Za-z0-9_.-]*$/ || length(name)>127)fail()
    name="/Common/" name
    if(seen[tolower(name)]++ || (tolower(name)==tolower(target) && name!=target))fail()
    inside=1;field="";next
   }
   $0=="}" {
    if(field=="")fail()
    if(name==target){
     if(field!=expected)fail()
     found=1
    }else peers=peers name " " field "\n"
    inside=0;next
   }
   {
    if(field!="")fail()
    if(kind=="apm url-filter"){
     if($0!~/^    description ("[^"[:cntrl:]]*"|[A-Za-z0-9_.\/-]+)$/)fail()
    }else if($0!~/^    api-access-strict-mitigation (enabled|disabled)$/)fail()
    field=substr($0,5)
   }
   END{
    if(bad || inside || !ended)exit 1
    printf "%s|%s",(found?"PRESENT":"ABSENT"),peers
   }'
 ) || return 1
 state=${projection%%|*}
 peers=${projection#*|}
 [[ "$state" = PRESENT || "$state" = ABSENT ]] || return 1
 hash=$(printf '%s' "$peers" | sha256sum) || return 1
 hash=${hash%% *}
 [[ "$hash" =~ ^[0-9a-f]{64}$ ]] || return 1
 if [[ "$state" = PRESENT ]]; then
  printf '%s %s { %s }\n' "$kind" "$target" "$body"
 fi
 printf '# studio-protection %s %s %s %s COMPLETE\n' "$kind" "$target" "$state" "$hash"
)
