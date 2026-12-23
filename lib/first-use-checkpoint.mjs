import {readFileSync,statSync} from 'node:fs';
import {runInNewContext} from 'node:vm';

const limit=8*1024*1024;
const changes=new Map([
 ['analytics','analytics global-settings { offbox-protocol tcp offbox-tcp-addresses { 192.0.2.18 } offbox-tcp-port 514 }'],
 ['sslo','sys provision sslo { level nominal }']
]);
const advice={
 INVALID_INPUT:'Supply the four complete UTF-8 captures from the same 17.5.1.6 build 0.0.25 standalone trial.',
 BASELINE_DRIFT:'Stop. Reinspect the device and rebuild the baseline and approval from the current full listing.',
 ABSENT_ENTRY:'Keep first use blocked. Prove separate full-state recovery on a matching isolated VE before reconsidering.',
 AMBIGUOUS_INPUT:'Recover a complete, unambiguous declaration listing. Check for duplicate objects and fields.',
 NO_CHANGE:'Omit this edit. Do not reset an existing configuration to defaults.',
 POST_CHANGE_DRIFT:'Reconcile the observed change, including unrelated objects. Do not retry the edit or assume the inverse applies.',
 RESTORE_DRIFT:'Keep the incident open. Compare full raw listings including empty entries, retained fields and unrelated state.',
 UNCONFIRMED:'Withhold recovery. Verify the worker build, capture format and coverage before retrying the diagnostic.',
 CHECKPOINT_ONLY:'Keep the complete previous entry. A declaration replay cannot prove appliance rollback or service recovery.'
};
function report(reason,kind){
 const hint=kind==='sslo'?' Check allocation and readiness through the maintenance window. Never disable previously active SSLO as a default inverse.':
  kind==='analytics'?' Retain the previous protocol, complete address list and port together.':'';
 return {decision:'BLOCK',reason,remediation:advice[reason]+hint,nativeVerified:false,
  rollbackVerified:false,deploymentEnabled:false};
}

// Offline replay of two fixed RC.52 changes. Only the packaged worker is
// executable. Never return capture data, a TMSH inverse or a deployment plan.
export async function checkExistingEntry(input){
 const {kind,base,before,after,restored}=input??{};
 const change=changes.get(kind);
 if(!change||![base,before,after,restored].every(v=>typeof v==='string'&&
    v.trim()&&!v.includes('\0')&&Buffer.byteLength(v)<=limit))return report('INVALID_INPUT',kind);
 const fail=reason=>report(reason,kind);
 if(before!==base)return fail('BASELINE_DRIFT');
 try{
  const c={TextEncoder,TextDecoder,atob,postMessage:value=>{c.result=value}};
  runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),c);
  async function inspect(mode,network,target){
   c.result=null;
   await c.onmessage({data:{mode,strict:true,base,change,network,target}});
   const r=c.result;
   if(r?.native_verified!==false||r.rollback_gate?.verified!==false)throw Error();
   return r;
  }
  const key=change.split(' {')[0];
  const merge=await inspect(1,'','17.5.1.6');
  if(merge.findings.some(f=>f.code==='FIRST_USE_RESIDUE'&&f.object===key)||
     merge.changes.some(row=>row.object===key&&row.action==='create'))return fail('ABSENT_ENTRY');
  const replay=await inspect(13,before,after);
  if(['AMBIGUOUS_INPUT','NO_CHANGE','POST_CHANGE_DRIFT'].includes(replay.reason))
   return fail(replay.reason);
  if(merge.changes.length!==1||merge.changes[0].action!=='update'||merge.changes[0].object!==key||
    replay.reason!=='MATCH'||replay.status!=='REVIEW'||replay.matches_baseline!==true||
    replay.restored_objects!==1)return fail('UNCONFIRMED');
  return fail(restored===base?'CHECKPOINT_ONLY':'RESTORE_DRIFT');
 }catch{return fail('UNCONFIRMED')}
}

if(import.meta.main){
 let result=report('INVALID_INPUT');
 try{
  const [kind,...files]=process.argv.slice(2);
  if(files.length!==4||!changes.has(kind))throw Error();
  const [base,before,after,restored]=files.map(file=>{
   const meta=statSync(file);
   if(!meta.isFile()||meta.size>limit)throw Error();
   return new TextDecoder('utf-8',{fatal:true,ignoreBOM:true}).decode(readFileSync(file));
  });
  result=await checkExistingEntry({kind,base,before,after,restored});
 }catch{}
 console.log(JSON.stringify(result));
 process.exitCode=result.reason==='CHECKPOINT_ONLY'?2:1;
}
