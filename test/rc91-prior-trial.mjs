// Fixed paired check. Do not stage provisioning, LDAP or any caller value.
// A clean batch only records submit validate-only and discard on this VE.
import {createHash} from 'node:crypto';
import {execFile} from 'node:child_process';
import {lstatSync} from 'node:fs';
import {isDeepStrictEqual} from 'node:util';
import {singletons} from './rc46-platform.mjs';
import {singletonScript,pairedTransport} from './rc88-singletons.mjs';
import {pairObserver} from './rc88-trial.mjs';
import {readback} from './rc88-readback.mjs';
import {validateListing} from './rc88-settings.mjs';

const check=ok=>{if(!ok)throw Error('Prior setting evidence incomplete. Preserve both holds.')};
const hash=s=>createHash('sha256').update(s).digest('hex');
const profiles=['asm,ltm','apm,ltm'];
const ids=['ntp','analytics','schedule'];
const rows=()=>[...singletons.values()];
const pin='e722963bad2976ab53e8914b0a90d6bd2f46a9047bcf99d1b6f1f8f42625a610';
const batches=ids.flatMap(id=>['forward','inverse','combined'].map(phase=>id+'/'+phase));
const fixed={result:'OBSERVED',purpose:'prior-discard',status:'HOLD',version:'17.5.1.6',build:'0.0.25',
 suite:pin,validationOnly:true,unchanged:true,quarantines:2,rollbackVerified:false,exclusiveWriterProven:false,
 serviceRecoveryVerified:false,historicalRecoveryVerified:false,deploymentEnabled:false,reentryAuthorized:false};
const snapshot=s=>typeof s==='string'&&/^17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [0-9a-f]{64}){3}$/.test(s);
const q=x=>"'"+x.replaceAll("'","'\\''")+"'";

export function priorScript(modules){
 check(arguments.length===1&&profiles.includes(modules)&&hash(JSON.stringify([...singletons]))===pin);
 const original=singletonScript();
 check(hash(original)==='c358e20c9711eae59326a903878b5d65019e190e3853527a867497ba2196b7e5');
 const end=original.indexOf("\nstable\nsetting 'list sys ntp");
 check(end>0);
 const guard=original.slice(0,end).replace('= asm,ltm ]','= '+modules+' ]');
 check(guard.includes('= '+modules+' ]'));
 const prior=rows().map(([fields,before],i)=>'setting '+q('list '+fields)+' '+q(before)+' || exit '+(81+i));
 // No stanza text leaves the device. The effective listing above and the
 // presence check below are separate, including when defaults are returned.
 const presence=String.raw`
presence(){
 tmsh -q -c 'cd /; list recursive' </dev/null | awk '
  NF{seen=1}
  /^sys ntp [{]/ {n[1]++;if($0=="sys ntp { }")e[1]++}
  /^analytics global-settings [{]/ {n[2]++;if($0=="analytics global-settings { }")e[2]++}
  /^sys url-db download-schedule urldb [{]/ {n[3]++;if($0=="sys url-db download-schedule urldb { }")e[3]++}
  /^sys provision sslo [{]/ {n[4]++;if($0=="sys provision sslo { }")e[4]++}
  END{
   if(!seen)exit 1
   for(i=1;i<=4;i++){
    if(n[i]>1)exit 1
    printf "%s%s",(i>1?" ":""),(!n[i]?"ABSENT":e[i]?"EMPTY":"NONEMPTY")
   }
   print ""
  }'
}
stable
prior_shape=$(presence) || exit 75
printf 'SHAPE %s\n' "$prior_shape"`;
 const lines=[guard,presence,...prior];
 for(const [i,[,,forward,inverse]] of rows().slice(0,3).entries()){
  for(const batch of [[forward],[inverse],[forward,inverse]]){
   lines.push('stable',prior[i],'interactive_check '+batch.map(q).join(' ')+' || exit 76',
    'stable',prior[i],'after=$(presence) || exit 75','[[ "$after" = "$prior_shape" ]] || exit 75');
  }
  lines.push('echo DISCARDED '+ids[i]);
 }
 lines.push(...prior,'stable','echo UNCHANGED');
 const script=lines.join('\n')+'\n';
 check(!/modify sys provision|modify apm|save sys|load sys/.test(script));
 return script;
}

export function confirmPrior(output,expected){
 check(snapshot(expected)&&typeof output==='string');
 const [pty,line,...rest]=output.split('\n');
 check(pty==='PTY '+expected&&/^SHAPE(?: (?:EMPTY|NONEMPTY|ABSENT)){4}$/.test(line));
 check(isDeepStrictEqual(rest,[...ids.flatMap(id=>['CLEAN','CLEAN','CLEAN','DISCARDED '+id]),'UNCHANGED','']));
 return Object.fromEntries([...ids,'sslo'].map((id,i)=>[id,line.split(' ')[i+1]]));
}
export function discardPriorBatches(args,binding){
 const transport=pairedTransport(args,binding),st=lstatSync(transport[1]);
 check(st.isSocket()&&st.uid===process.getuid()&&(st.mode&0o077)===0);
 const script=priorScript(binding.modules);
 return new Promise((resolve,reject)=>{
  const child=execFile('/usr/bin/ssh',[...transport,'/bin/bash -c '+q(script)],{timeout:360000,maxBuffer:4096},
   (err,stdout)=>{
    try{check(!err);resolve(confirmPrior(stdout,binding.snapshot))}
    catch{reject(Error('Prior setting verification incomplete'))}
   });
  child.stdin.on('error',()=>{});
  child.stdin.end(binding.snapshot+'\n');
 });
}
export function checkPriorReceipt(receipt){
 const {started,finished,reports,evidence}=receipt;
 check(Number.isSafeInteger(started)&&Number.isSafeInteger(finished)&&started>0&&finished>started&&
  finished<=Date.now()&&finished-started<=1800000&&typeof evidence==='string'&&/^[a-f0-9]{64}$/.test(evidence));
 check(Array.isArray(reports)&&reports.length===2);
 for(const [i,row] of reports.entries()){
  const modules=profiles[i],{stanzas}=row;
  const expected=Object.fromEntries([...ids,'sslo'].map(id=>[id,stanzas[id]]));
  check(Object.values(expected).every(s=>['EMPTY','NONEMPTY','ABSENT'].includes(s)));
  check(isDeepStrictEqual(row,{modules,stanzas:expected,effective:{ntp:'MATCH',analytics:'MATCH',schedule:'MATCH',sslo:'MATCH'},
   accepted:batches,script:hash(priorScript(modules))}));
 }
 check(isDeepStrictEqual(receipt,{...fixed,started,finished,evidence,reports}));
 return receipt;
}
export async function priorTrial(host,pins,sockets,anchor,args){
 check(arguments.length===5);
 const {observe,bind,samples}=pairObserver(host,pins,sockets,anchor,args,true);
 observe();
 const inputs=[bind(0),bind(1)];
 const before=inputs.map(pair=>readback(...pair));
 before.forEach((r,i)=>check(validateListing(r,profiles[i])));
 const outcomes=await Promise.allSettled(inputs.map(pair=>discardPriorBatches(...pair)));
 const after=inputs.map(pair=>readback(...pair));
 observe();
 check(isDeepStrictEqual(before,after)&&outcomes.every(r=>r.status==='fulfilled'));
 const reports=profiles.map((modules,i)=>{
  const {analyticsStanza,...effective}=before[i].settings,stanzas=outcomes[i].value;
  check(stanzas.analytics===analyticsStanza);
  return {modules,stanzas,effective,accepted:batches,script:hash(priorScript(modules))};
 });
 return checkPriorReceipt({...fixed,started:samples[0].started,finished:samples[1].finished,reports,
  evidence:hash(JSON.stringify(['rc91/prior',samples,before,after,reports]))});
}
