# Read-only scoped /Common projection. The caller already checked the
# /Common PTY, emits provisioning levels and binds the full recursive digest.
# Never pass a user-controlled name to tmsh or export unmatched objects.
gtm_inventory() (
 [[ $# = 2 ]] || return 1
 local kind=$1 target=$2 object pool wide
 # Match the PTY locale on tmsh. Restrict the projection parser to ASCII.
 unset LC_ALL
 set -o pipefail
 case "$kind" in
  'gtm datacenter'|'gtm pool a')
   [[ $target =~ ^/Common/[A-Za-z][A-Za-z0-9_-]{0,62}$ ]] || return 1
   case "${target,,}" in */all|*/none|*/default|*/glob|*/recursive|*/regex) return 1 ;; esac ;;
  'gtm wideip a')
   [[ $target =~ ^/Common/[a-z][a-z0-9-]{0,62}(\.[a-z][a-z0-9-]{0,62})+$ &&
      $target != *-.* && $target != *- && ${#target} -le 180 ]] || return 1 ;;
  *) return 1 ;;
 esac
 # Each query must succeed even when the namespace contains zero objects.
 # Project one complete object at most. Diagnostics fail the entire read.
 project(){
  LC_ALL=C awk -v kind="$kind" -v target="$target" -v family="$1" '
   function fail(){bad=1;exit 1}
   function path(name){
    sub(/^\/?Common\//,"",name)
    if(name !~ /^[A-Za-z][A-Za-z0-9_.-]*$/ || length(name)>172)fail()
    return "/Common/" name
   }
   function label(name){
    return length(name)<=63 && name~/^[A-Za-z][A-Za-z0-9_-]*$/
   }
   function ip(value,   a,i){
    if(split(value,a,"[.]")!=4)return 0
    for(i=1;i<=4;i++)if(a[i]!~/^(0|[1-9][0-9]?[0-9]?)$/ || a[i]+0>255)return 0
    return a[1]+0>0 && a[1]+0<224 && a[1]+0!=127 && !(a[1]+0==169 && a[2]+0==254)
   }
   {
    if(length($0)>512 || NR>32 || $0~/[^a-zA-Z0-9_./{} \t-]/)fail()
    for(i=1;i<=NF;i++)a[++n]=$i
   }
   END{
    if(bad)exit 1
    if(!n)exit 0
    if(a[1]!="gtm" || a[n]!="}")fail()
    if(family=="gtm datacenter"){
     if(n!=7 || a[2]!="datacenter" || path(a[3])!=target || a[4]!="{" ||
       a[5]!="description" || !label(a[6]))fail()
     print family,target,"{ description",a[6],"}"
    }else if(family=="gtm pool a"){
     if(n!=10 || a[2]!="pool" || a[3]!="a" || a[5]!="{")fail()
     name=path(a[4])
     if(!label(substr(name,9)) || (kind=="gtm pool a" && name!=target))fail()
     if(a[6]=="fallback-ip" && a[8]=="load-balancing-mode" && a[9]=="fallback-ip")value=a[7]
     else if(a[6]=="load-balancing-mode" && a[7]=="fallback-ip" && a[8]=="fallback-ip")value=a[9]
     else fail()
     if(!ip(value))fail()
     print family,name,"{ fallback-ip",value,"load-balancing-mode fallback-ip }"
    }else{
     if(kind!="gtm wideip a" || n!=14 || a[2]!="wideip" || a[3]!="a" || path(a[4])!=target ||
        a[5]!="{" || a[6]!="pools" || a[7]!="{" || a[9]!="{" || a[10]!="order" ||
        a[11]!="0" || a[12]!="}" || a[13]!="}")fail()
     name=path(a[8])
     if(!label(substr(name,9)))fail()
     print family,target,"{ pools {",name,"{ order 0 } } }"
    }
   }'
 }
 if [[ $kind = 'gtm datacenter' ]];then
  object=$(tmsh -q -c 'cd /Common; list gtm datacenter' </dev/null 2>&1 | project 'gtm datacenter') || return 1
  [[ -z $object ]] || printf '%s\n' "$object"
 else
  pool=$(tmsh -q -c 'cd /Common; list gtm pool a' </dev/null 2>&1 | project 'gtm pool a') || return 1
  wide=$(tmsh -q -c 'cd /Common; list gtm wideip a' </dev/null 2>&1 | project 'gtm wideip a') || return 1
  if [[ $kind = 'gtm wideip a' ]];then
   [[ -n $pool ]] || return 1
  fi
  [[ -z $pool ]] || printf '%s\n' "$pool"
  [[ -z $wide ]] || printf '%s\n' "$wide"
 fi
 printf '# studio-gtm %s COMPLETE\n' "$kind"
)
