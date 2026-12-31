// Exact /Common and root inventory. No submitted commands.
const check=ok=>{if(!ok)throw Error('CACHE_107_SCOPE')};
const families=['cache','resolver'];
const kind=id=>id==='cache'?'transparent':'resolver';
const key=id=>'ltm dns cache '+kind(id)+' /Common/studio_'+id;
const selected=state=>{
 check(['empty','retained-cache','retained-resolver'].includes(state));
 return state==='empty'?families:[state.slice(9)];
};
export function inventory(state){
 const [id]=selected(state);
 const retained=state!=='empty';
 const common=retained?key(id).replace('/Common/',''):'';
 const global=retained?key(id).replace('/Common/','Common/'):'';
 // The resolver renders its default route domain relative to the
 // current folder. Neither default is valid for a transparent cache.
 const resolver=state==='retained-resolver';
 const localRoute=resolver?'   NR==3 && $0=="    route-domain 0" {next}\n':'';
 const globalRoute=resolver?'  phase==2 {if($0!="    route-domain Common/0")bad=1;phase=3;next}\n':'';
 return String.raw`cache_inventory(){
 local kind expected
 for kind in transparent resolver validating-resolver; do
  expected=''
  if [[ $kind = ${retained?kind(id):'none'} ]]; then
   expected='${common}'
  fi
  tmsh -q -c "cd /Common; list ltm dns cache $kind" </dev/null 2>&1 | LC_ALL=C awk -v want="$expected" '
   NR==1 && want!="" && $0==want " {" {next}
   NR==2 && $0=="    description Regional" {next}
${localRoute}   NR==${resolver?4:3} && $0=="}" {next}
   {bad=1}
   END{exit bad || NR!=(want==""?0:${resolver?4:3})}' || return 1
 done
 tmsh -q -c 'cd /; list recursive' </dev/null 2>&1 | LC_ALL=C awk -v want='${global}' '
  phase==1 {if($0!="    description Regional")bad=1;phase=2;next}
${globalRoute}  phase==${resolver?3:2} {if($0!="}")bad=1;phase=0;next}
  # This singleton is not a cache. Its complete bytes remain part
  # of both the baseline and the post-create remainder.
  $0=="ltm dns cache global-settings { }" {if(settings++)bad=1;next}
  tolower($0)~/^[ \t]*\/?ltm[ \t]+dns[ \t]+cache([ \t]|$)/ {
   if(want=="" || $0!=want " {" || found)bad=1
   phase=1;found=1;next
  }
  /^[a-z][a-z0-9-]* [a-z][a-z0-9-]* .*\{( \})?$/ {other=1}
  END{exit !other || bad || phase || found!=(want!="")}' || return 1
}`;
}
