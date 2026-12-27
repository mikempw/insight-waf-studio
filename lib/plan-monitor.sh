# A pool's recursive configuration includes asynchronous monitor results.
# Wait before taking the definitive post-image. Never normalize member state.
# monitor_keys includes only the pools assigned a monitor by this direction
# of the transaction. With an argument also require the exact old snapshot.
wait_monitors(){
 local goal=${1-} sample previous='' attempt deadline=$((SECONDS+40))
 [[ $# = 0 || ( $# = 1 && -n $goal ) ]] || return 1
 [[ ${monitor_keys+x} && $monitor_keys != *\\* && $monitor_keys != *$'\n'* && $monitor_keys != *$'\r'* ]] || return 1
 [[ -n $monitor_keys || -n $goal ]] || return 0
 for ((attempt=0;attempt<16 && SECONDS<deadline;attempt++));do
  if [[ -n $monitor_keys ]];then
   sample=$(
    set -o pipefail
    { timeout -k 1 6 tmsh -q -c 'cd /; list ltm pool recursive' 2>/dev/null && printf 'STUDIO_POOLS_END\n'; } |
    LC_ALL=C awk -v keys="$monitor_keys" '
    function reject(){bad=1;exit 1}
    function absolute(path){return substr(path,1,1)=="/" ? path : "/" path}
    BEGIN {
     n=split(keys,k,"[|]")
     if(!n || n>32)reject()
     for(i=1;i<=n;i++){
      if(k[i] !~ /^(\/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*)+\/[a-zA-Z0-9_-][a-zA-Z0-9_.-]*$/ || wanted[k[i]]++)reject()
     }
    }
    ended {reject()}
    $0=="STUDIO_POOLS_END" {ended=1;next}
    /^ltm pool / {
     if(pool)reject()
     path=absolute($3)
     if(!(path in wanted))next
     if(NF!=4 || $4!="{" || seen[path]++)reject()
     pool=path
     members=monitor=count=0
    }
    !pool {next}
    {data=data $0 "\n"}
    $0=="}" {
     if(block || member || !count || monitor!=1)reject()
     pool=""
     next
    }
    member {
     if($0=="        }"){
      if(!state)pending=1
      member=""
     }else if($1=="state"){
      if(state++ || NF!=2)reject()
      if($2!="up")pending=1
     }else if($1=="session"){
      if(session++ || NF!=2)reject()
      if($2!="monitor-enabled")pending=1
     }else if($0 !~ /^            [^ ]/ || /[{}]/)reject()
     next
    }
    block {
     if($0=="    }"){block=0;next}
     if($0 !~ /^        [^[:space:]]+ \{$/ || names[pool,absolute($1)]++)reject()
     member=$1
     state=session=0
     count++
     next
    }
    $1=="members" {
     if(members++ || $0!="    members {")reject()
     block=1
     next
    }
    $1=="monitor" {
     if(NF!=2 || $2=="none" || monitor++)reject()
    }
    END {
     if(bad || pool || !ended)exit 1
     for(path in wanted)if(seen[path]!=1)exit 1
     if(!pending)printf "%s",data
    }'
   ) || return 1
  else
   # Removing a monitor can also take time to clear the old state.
   sample=unmonitored
   previous=$sample
  fi
  if [[ -n $sample && $sample = "$previous" ]] &&
    { [[ -z $goal ]] || same "$goal"; } && (( SECONDS<deadline ));then
   return 0
  fi
  previous=$sample
  (( attempt<15 && SECONDS<deadline )) || return 1
  sleep 2 || return 1
 done
 return 1
}
