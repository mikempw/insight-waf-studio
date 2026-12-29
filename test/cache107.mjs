// Fixed validation-only controls. No transport or fixture creation here.
// The supervisor must bind the disposable copy, isolated management path,
// exact scope and freshly observed baseline before releasing each CHECK.
import {createHash} from 'node:crypto';
import {diagnosticVectors} from './module106-diagnostics.mjs';
import {combinedSurveyProgram,surveyProgram} from './module106-survey.mjs';
import {trialProfile} from './profile107.mjs';

const check=ok=>{if(!ok)throw Error('CACHE_107_SCOPE')};
const profiles=['afm,asm,avr,gtm,ltm',trialProfile];
const families=['cache','resolver'];
const kind=id=>id==='cache'?'transparent':'resolver';
const key=id=>'ltm dns cache '+kind(id)+' /Common/studio_'+id;
const selected=state=>{
 check(['empty','retained-cache','retained-resolver'].includes(state));
 return state==='empty'?families:[state.slice(9)];
};
function trials(state){
 return selected(state).flatMap(id=>{
  const [create,remove]=diagnosticVectors(id,'empty')[4].commands;
  check(create==='create '+key(id)+' description Regional'&&remove==='delete '+key(id));
  const pair=(suffix,a,b)=>[id+'-'+suffix,[a],[b]];
  // Keep the wizard creation fixed. Compare /Common vs PTY-relative
  // names and ltm vs /ltm command paths on the inverse side only.
  const local=remove.replace('/Common/','');
  const root=s=>s.replace('delete ltm ','delete /ltm ');
  const spellings=[['exact',remove],['local',local],['root',root(remove)],['root-local',root(local)]];
  if(state==='empty')return [
   pair('absent',remove,create),
   [id+'-duplicate',[create,create],[remove,remove]],
   ...spellings.map(([suffix,undo])=>pair(suffix,create,undo))
  ];
  // A separately prepared, freshly inspected object is essential. The
  // validation-only create above cannot populate this second control.
  return [pair('exists',create,remove),
   ...spellings.map(([suffix,undo])=>pair('retained-'+suffix,undo,create))];
 });
}
export function cacheVectors(state){
 check(arguments.length===1);
 return trials(state);
}
export function cacheScope(state){
 check(arguments.length===1);
 const scope=['cache-107',profiles,state,trials(state),inventory(state)];
 return createHash('sha256').update(JSON.stringify(scope)).digest('hex');
}

// A recursive type-specific read can report success with no objects
// while a committed cache exists. Require both Common and global views.
// Neither view prints configuration data or tolerates another cache.
export function emptyCacheInventory(){
 check(arguments.length===0);
 return inventory('empty');
}
function inventory(state){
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
export function cacheProgram(ref,state){
 check(arguments.length===2&&ref?.disposableCopy===true&&['F5BIGIP1','F5BIGIP2'].includes(ref.name)&&
  profiles.includes(ref.modules)&&[ref.target,ref.config,ref.point,ref.running,ref.saved,ref.boot].every(
   v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v)));
 const rows=trials(state);
 const program=ref.modules===profiles[0]?surveyProgram(ref):combinedSurveyProgram(ref);
 const start=program.indexOf('\nprobe_pair ');
 const guard='\nunchanged(){\n';
 check(start>0&&program.split(guard).length===2&&program.endsWith('\nunchanged && echo UNCHANGED'));
 const header=program.slice(0,start).replace(guard,'\n'+inventory(state)+guard+' cache_inventory || return 1\n');
 check(header.includes('\nprobe_pair(){')&&header.includes('guard_submission && levels &&')&&
  header.includes('unchanged || exit 88')&&header.includes('submit cli transaction validate-only'));
 const script=[header,...rows.map(([id,forward,inverse])=>
  'probe_pair '+id+' '+forward.length+' '+[...forward,...inverse].map(cmd=>"'"+cmd+"'").join(' ')),
 'unchanged && echo UNCHANGED'].join('\n');
 check(!/submit cli transaction(?! validate-only)|\bcommit(?:_\w+)?\b|\b(?:save|load) sys config/.test(script));
 return script;
}

const rejected=s=>/^REJECTED 01[0-9a-fA-F]{6}:3$/.test(s);
const verdict=s=>typeof s==='string'&&(['CLEAN','STAGE','INCONCLUSIVE'].includes(s)||rejected(s));
function classify(id,state,checks){
 const empty=state==='empty';
 const [control,duplicate]=checks;
 const pairs=checks.slice(empty?2:1);
 const [direct]=pairs;
 const controls=empty?[control,duplicate]:[control];
 let status;
 if(controls.some(c=>c.forward==='CLEAN'))status='NEGATIVE_ACCEPTED';
 else if(!controls.every(c=>rejected(c.forward))||(empty&&control.forward!=='REJECTED 01020036:3'))
  status='NEGATIVE_UNCONFIRMED';
 else if(empty&&pairs.some(p=>p.forward!==direct.forward))status='INCONSISTENT_FORWARD';
 else if(direct.forward!=='CLEAN')status=rejected(direct.forward)?'FORWARD_REJECTED':'FORWARD_UNCONFIRMED';
 else if(direct.combined==='CLEAN')status=empty?'COMBINED_CLEAN':'DELETE_RECREATE_CLEAN';
 else if(pairs.some(p=>p.combined==='CLEAN'))status='ALTERNATIVE_ONLY';
 else if(!rejected(direct.combined))status='COMBINED_UNCONFIRMED';
 else status=empty?'COMBINED_REJECTED':'DELETE_CLEAN_RECREATE_REJECTED';
 return {id,status,cleanPairs:pairs.filter(p=>p.combined==='CLEAN').map(p=>p.id)};
}
// This parser accepts only redacted, ordered result lines after the
// supervisor verifies the PTY header, target, grant and scope. In
// particular a clean delete in the retained control does not relax the
// controller's mandatory combined check on the empty baseline.
export function cacheResults(state,lines,exitCode){
 check(arguments.length===3&&exitCode===0&&Array.isArray(lines));
 const rows=trials(state);
 check(lines.length===rows.length+1&&lines.at(-1)==='UNCHANGED');
 const checks=rows.map(([id],i)=>{
  check(typeof lines[i]==='string'&&lines[i].length<=128);
  const [name,forward,combined,...extra]=lines[i].split('|');
  check(name===id&&!extra.length&&verdict(forward)&&(forward==='CLEAN'?verdict(combined):combined==='SKIPPED'));
  return {id,forward,combined};
 });
 const findings=selected(state).map(id=>classify(id,state,checks.filter(c=>c.id.startsWith(id+'-'))));
 return {scope:cacheScope(state),state,checks,findings,validationOnly:true,rollbackVerified:false,
  deploymentEnabled:false,productionApproved:false};
}
