# Enrich only the model inventory. Keep scoped_ltm verbatim for drift checks.
scoped_defaults(){
 case "|${keys}|" in
  *"|ltm node /"*|*"|ltm pool /"*) ;;
  *) scoped_ltm; return ;;
 esac
 local listing properties out
 # Keep the final newline(s) across command substitution.
 listing=$(scoped_ltm && printf '.') || return 1
 properties=$(tmsh -q -c 'cd /; list ltm node recursive connection-limit; list ltm pool recursive monitor' 2>/dev/null) || return 1
 out=$(awk -v keys="$keys" '
 BEGIN {
  n=split(keys,k,"[|]")
  for(i=1;i<=n;i++) if(k[i] ~ /^ltm (node|pool) \//){
   if(k[i] in wanted)exit 1
   wanted[k[i]]=1
  }
 }
 {
  query=(NR==FNR)
  if(!query&&FNR==1&&active)exit 1
  if(/^[^[:space:]}]/){
   if(active)exit 1
   id=$1 " " $2 " " ($3 ~ /^\// ? $3 : "/" $3)
   if(id in wanted){
    if(NF!=4||$4!="{"||++seen[query,id]!=1)exit 1
    active=id
    field=($2=="node" ? "connection-limit" : "monitor")
    fallback=field " " ($2=="node" ? "0" : "none")
    present=0
   }
  }else if(active&&/^}/){
   if($0!="}")exit 1
   if(!present){
    if(query||proof[active]!=fallback)exit 1
    print "    " fallback
   }
   active=""
  }else if(active){
   if($0 ~ ("^    " field "([[:space:]]|$)")){
    if(present++||NF<2)exit 1
    value=substr($0,5)
    if(query)proof[active]=value
    else if(proof[active]!=value)exit 1
   }else if(query||($1==field&&$0 !~ /^        /))exit 1
  }
  if(!query)print
 }
 END {
  if(active)exit 1
  for(id in wanted)if(seen[0,id]!=seen[1,id])exit 1
  printf "."
 }' <(printf '%s\n' "$properties") <(printf '%s\n' "${listing%.}")) || return 1
 printf '%s' "${out%$'\n.'}"
}
