# Project only typed plan objects and non-stock listener dependencies.
# Raw recursive and untouched hashes are still checked separately by the guest.
# Keep raw profile text inside this pipe, including on malformed input.
scoped_profiles(){
 local post=0 safe
 [[ -n $keys && -n ${profile_refs+x} ]] || return 1
 case "$action" in
  inspect|review) ;;
  deploy) if [[ ${pending:-no} = yes ]]; then post=1; fi ;;
  rollback) post=1 ;;
  *) return 1 ;;
 esac
 safe=$(set -o pipefail
  tmsh -q -c 'cd /; list ltm profile client-ssl recursive; list ltm profile server-ssl recursive' 2>/dev/null |
  LC_ALL=C awk -v keys="$keys" -v refs="$profile_refs" -v post="$post" '
  function fail(){bad=1;exit 1}
  function path(s){
   if(s !~ /^\/?[a-zA-Z0-9_-][a-zA-Z0-9_.-]*(\/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*)+$/)fail()
   return substr(s,1,1)=="/" ? s : "/" s
  }
  BEGIN{
   stock["/Common/clientssl"]="client-ssl"; stock["/Common/serverssl"]="server-ssl"
   n=split(keys,k,"[|]")
   for(i=1;i<=n;i++)if(k[i] ~ /^ltm profile /){
    if(split(k[i],v," ")!=4 || (v[3]!="client-ssl" && v[3]!="server-ssl"))fail()
    name=path(v[4])
    if(name!=v[4] || name in stock || name in wanted)fail()
    create[name]=1;wanted[name]=v[3]
   }
   n=split(refs,r,"[|]")
   for(i=1;i<=n;i++){
    name=path(r[i])
    if(name!=r[i] || name in stock || (name in wanted && wanted[name]!="client-ssl"))fail()
    wanted[name]="client-ssl"
   }
  }
  /^ltm profile /{
   if(opened || NF!=5 || $5!="{" || ($3!="client-ssl" && $3!="server-ssl"))fail()
   opened=1;kind=$3;name=path($4);include=(name in wanted)
   if(name in stock && (stock[name]!=kind || ++seen[name]!=1))fail()
   if(!include)next
   if(wanted[name]!=kind || ++seen[name]!=1 || (!post && name in create))fail()
   parent=(kind=="client-ssl"?"/Common/clientssl":"/Common/serverssl")
   parents=cert=key=chain=pair=chaincert=chainkey=depth=inherit=ca_inherit=0
   next
  }
  /^}$/{
   if(!opened)fail()
   opened=0
   if(!include)next
   if(depth || parents!=1 || cert!=key || chain!=pair || chaincert!=chain || chainkey!=chain)fail()
   if(inherit=="false" && !cert && !chain)fail()
   print "ltm profile " kind " " name " {"
   print "    defaults-from " parent
   if(inherit!="true" && (cert || chain)){
    print "    cert /Common/default.crt"
    print "    key /Common/default.key"
   }
   print "}"
   next
  }
  NF==0{next}
  !opened || !/^[[:space:]]/{fail()}
  !include{next}
  depth && NF==1 && $1=="}"{depth--;next}
  NF!=2{fail()}
  depth==1{
   if(++pair!=1 || $2!="{" || $1 !~ /^[a-zA-Z0-9_./:-]+$/)fail()
   depth=2;next
  }
  !depth && $1=="defaults-from" && path($2)==parent && ++parents==1{next}
  !depth && $1=="app-service" && $2=="none"{next}
  kind!="client-ssl"{fail()}
  !depth && $1=="inherit-ca-certkeychain" && $2=="true" && ++ca_inherit==1{next}
  !depth && $1=="inherit-certkeychain" && !inherit && ($2=="true" || $2=="false"){inherit=$2;next}
  !depth && $1=="cert-key-chain" && $2=="{" && ++chain==1{depth=1;next}
  $1=="cert" && path($2)=="/Common/default.crt" && (depth?++chaincert:++cert)==1{next}
  $1=="key" && path($2)=="/Common/default.key" && (depth?++chainkey:++key)==1{next}
  ($1=="chain" || $1=="passphrase") && $2=="none"{next}
  {fail()}
  END{
   if(bad || opened)exit 1
   for(name in stock)if(seen[name]!=1)exit 1
   for(name in wanted)if((post || !(name in create)) && seen[name]!=1)exit 1
  }') || return 1
 if [[ -n $safe ]]; then printf '%s\n' "$safe"; fi
}
