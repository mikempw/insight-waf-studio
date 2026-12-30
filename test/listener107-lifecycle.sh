# Disposable copy only. Every commit rechecks the guard after an exact
# validate-only response, immediately before submitting the same batch.
# A lost reservation or ambiguous write requires supervisor disk recovery.
exec 4>&1
# GTM autosaves while objects are active. Compare the entire saved file,
# including any generated metadata, at both quiet boundaries only.
gtm_bytes(){
 local value
 [[ -f /config/bigip_gtm.conf && ! -L /config/bigip_gtm.conf ]] &&
 value=$(sha256sum /config/bigip_gtm.conf | cut -c1-64) && [[ "$value" =~ ^[0-9a-f]{64}$ ]] &&
 printf '%s' "$value"
}
gtm_equal(){
 local value
 value=$(gtm_bytes) && [[ "$value" = "$original_gtm" ]] &&
 value=$(link_saved) && [[ "$value" = "$link_checkpoint" ]]
}
gtm_settled(){
 local i
 for i in {1..12};do
  state EMPTY || return 1
  if gtm_equal;then
   sleep 15 || return 1
   state EMPTY && gtm_equal
   return
  fi
  sleep 3 || return 1
 done
 return 1
}
sample(){
 local answer
 printf 'DNS %s\n' "$1" >&4 && IFS= read -r -t 95 -u 3 answer || return 1
 [[ "$answer" = "PASSED $1" ]] && return 0
 # A failed answer is never a pass. Continue only the already rehearsed
 # inverse while isolation, ownership and the management channel are intact.
 [[ "$1" = ACTIVE && "$answer" = "FAILED ACTIVE" ]] || return 1
 traffic=FAILED
}
batch(){
 local verdict
 verdict=$(interactive_check "$@") && [[ "$verdict" = CLEAN ]]
}
stable(){
 unchanged && tmsh -q show sys mcp-state | grep -w full-config-load-succeed >/dev/null &&
 tmsh -q list cm device one-line | awk 'END{exit NR!=1 || $1!="cm" || $2!="device" || NF<4}'
}
empty_dns(){
 local out
 out=$(tmsh -q -c 'cd /Common; list gtm listener' 2>&1) && [[ -z "$out" ]]
}
empty_pool(){
 local out
 out=$(tmsh -q -c 'cd /Common; list gtm pool a; list gtm wideip a' 2>&1) && [[ -z "$out" ]]
}
pool_read(){
 local data
 data=$(gtm_inventory 'gtm wideip a' /Common/qa.example.invalid) &&
 [[ "$data" = 'gtm pool a /Common/qa_dnspool { fallback-ip 198.18.77.3 load-balancing-mode fallback-ip }
gtm wideip a /Common/qa.example.invalid { pools { /Common/qa_dnspool { order 0 } } }
# studio-gtm gtm wideip a COMPLETE' ]]
}
# Scope the read to /Common. Require both listeners and their precise DNS
# fields. TMM metadata outside these fields is bound by the raw snapshot.
dns_read(){
 timeout -k 1 15 tmsh -q -c 'cd /Common; list gtm listener' 2>&1 |
 LC_ALL=C awk '
  function fail(){bad=1;exit 1}
  function norm(s){sub(/^\/?Common\//,"",s);return s}
  function once(k){if(seen[k]++)fail()}
  {
   if(length($0)>1024||NR>160||$0~/[^a-zA-Z0-9_./{} :%	-]/)fail()
   if(!open){
    if($1!="gtm"||$2!="listener"||norm($3)!~/^qa_dns_(udp|tcp)$/||$4!="{"||NF!=4)fail()
    proto=substr(norm($3),8)
    if(used[proto]++)fail()
    open=1;delete seen;block="";next
   }
   if($0=="}"){
    if(block||!seen["address"]||!seen["ip-protocol"]||!seen["port"]||!seen["profiles"]||!seen["dns"]||!seen[proto]||
       !seen["vlans"]||!seen["client"]||!seen["translate-address"]||!seen["translate-port"]||!seen["vlans-enabled"])fail()
    open=0;next
   }
   if(!/^    /)fail()
   if(block){
    if($1=="}"&&NF==1){block="";next}
    if(block=="vlans"){if(NF!=1||norm($1)!="qa_client")fail();once("client");next}
    name=norm($1)
    if((name!="dns"&&name!=proto)||$2!="{"||$3!="}"||NF!=3)fail()
    once(name);next
   }
   once($1)
   if($1=="profiles"||$1=="vlans"){if($2!="{"||NF!=2)fail();block=$1;next}
   if($1=="address"){if(NF!=2||$2!~/^198[.]18[.]77[.]6(%0)?$/)fail();next}
   if($1=="ip-protocol"){if(NF!=2||$2!=proto)fail();next}
   if($1=="port"){if(NF!=2||($2!="53"&&$2!="domain"))fail();next}
   if($1=="translate-address"||$1=="translate-port"){if(NF!=2||$2!="disabled")fail();next}
   if($1=="vlans-enabled"||$1=="enabled"){if(NF!=1)fail();next}
   if($1=="mask"&&NF==2&&$2=="255.255.255.255")next
   if($1~/^(creation-time|last-modified-time)$/&&NF==2&&$2~/^[0-9:-]+$/)next
   if($1=="vs-index"&&NF==2&&$2~/^[0-9]+$/)next
   fail()
  }
  END{exit bad||open||used["udp"]!=1||used["tcp"]!=1}'
}
network_read(){
 tmsh -q -c 'cd /Common; list net vlan; list net self' 2>&1 |
 LC_ALL=C awk '
  $1=="net"&&$2=="vlan"{if($3!="qa_client")bad=1;v++}
  $1=="net"&&$2=="self"{if($3!="qa_front")bad=1;s++}
  $1=="1.1"&&$2=="{"{i++}
  $1=="address"&&$2=="198.18.77.1/29"{a++}
  $1=="vlan"&&$2=="qa_client"{l++}
  END{exit bad||v!=1||s!=1||i!=1||a!=1||l!=1}'
}
state(){
 stable || return 1
 if [[ "$prewrite" = yes ]];then gtm_equal || return 1;fi
 case "$1" in
  EMPTY) [[ "$expected" = "$first" ]] && listener_inputs ;;
  NET) network_read && empty_pool && empty_dns ;;
  POOL) network_read && pool_read && empty_dns ;;
  LIVE) network_read && pool_read && dns_read ;;
  *) return 1 ;;
 esac
}
guard_submission(){
 local answer
 [[ $# == 2 && "$1" = "$left" && "$2" = "$right" ]] && state "$prior" &&
 printf 'READY %s\n' "$action" >&4 && IFS= read -r -t 15 -u 3 answer &&
 [[ "$answer" = "SUBMIT $action" ]] && state "$prior"
}
apply_pair(){
 local action=$1 prior=$2 left=$3 right=$4 result
 [[ $# == 4 ]] && state "$prior" &&
 result=$(commit_dns "$left" "$right") && [[ "$result" = CLEAN ]]
}
capture(){
 local last=$expected
 expected=$(snapshot) && [[ "$expected" != "$last" && "$expected" = "17.5.1.6 0.0.25 nominal Standalone "* ]] && state "$1"
}

traffic=PASSED
prewrite=yes
original_gtm=$(gtm_bytes) && state EMPTY && sleep 15 && state EMPTY || exit 101
batch "${forward[@]}" && state EMPTY || exit 102
batch "${forward[0]}" "${forward[1]}" && batch "${forward[0]}" "${forward[1]}" "${undo[4]}" "${undo[5]}" && state EMPTY || exit 103
batch "${forward[2]}" "${forward[3]}" && batch "${forward[2]}" "${forward[3]}" "${undo[2]}" "${undo[3]}" && state EMPTY || exit 104
sample BEFORE && state EMPTY || exit 105
apply_pair NETWORK EMPTY "${forward[0]}" "${forward[1]}" || exit 106
sleep 5 || exit 107
capture NET || exit 107
network=$expected
batch "${undo[4]}" "${undo[5]}" && state NET || exit 108
apply_pair FALLBACK NET "${forward[2]}" "${forward[3]}" || exit 109
prewrite=no
capture POOL || exit 110
pool=$expected
batch "${undo[2]}" "${undo[3]}" && state POOL || exit 111
batch "${forward[4]}" "${forward[5]}" && state POOL || exit 112
apply_pair LISTEN POOL "${forward[4]}" "${forward[5]}" || exit 113
capture LIVE || exit 114
# Both deletes must validate against the retained state. Never infer
# reversibility from a same-batch listener create/delete.
batch "${undo[0]}" "${undo[1]}" && state LIVE || exit 115
sample ACTIVE && state LIVE || exit 116
apply_pair UNLISTEN LIVE "${undo[0]}" "${undo[1]}" || exit 117
expected=$pool
state POOL || exit 118
apply_pair UNFALLBACK POOL "${undo[2]}" "${undo[3]}" || exit 119
expected=$network
state NET || exit 120
apply_pair UNNETWORK NET "${undo[4]}" "${undo[5]}" || exit 121
expected=$first
state EMPTY && gtm_settled || exit 122
prewrite=yes
sample AFTER && state EMPTY || exit 123
[[ "$traffic" = PASSED ]] || exit 124
echo RESTORED
