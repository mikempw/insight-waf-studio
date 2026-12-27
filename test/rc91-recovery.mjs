// Only reachable through an enrolled Studio inspection with an attended
// pair reservation. Authenticate the original copy before observing either VE.
import {userInfo} from 'node:os';
import {isDeepStrictEqual} from 'node:util';
import {readFileSync} from 'node:fs';
import {original} from '../scripts/rc88-admission.mjs';
import {readBackupKey,readDiskKey,protectedFile,verifyBundle,verifyDirectory,sha} from '../lib/rc88-saved-config.mjs';
import {reviewPair} from './rc58-review.mjs';
import {diagnoseUpdates} from '../lib/update-signals.mjs';
import {comparePair} from './rc88-pair.mjs';
import {checkpoint,checkpointFile,deriveCheckpointKey,makeCheckpoint} from '../lib/rc91-paired-checkpoint.mjs';
import {planFile} from '../lib/rc91-recovery-plans.mjs';
import {verifySaved91,readback} from './rc88-readback.mjs';

const check=ok=>{if(!ok)throw Error('Recovery inspection incomplete')};
export function openRecovery(parent,receipt,key,binding){
 verifyDirectory(parent);
 const {id,pin,result,purpose,byteRestoreChecked,savedFiles}=JSON.parse(protectedFile(receipt,65536));
 check(result==='OBSERVED'&&purpose==='saved-pair'&&byteRestoreChecked===true&&savedFiles===4&&
  typeof id==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(id));
 const dir=parent+'/saved-'+id;
 verifyBundle(dir,key,pin,id);
 const bytes=protectedFile(dir+'/manifest.json',65536);
 check(sha(bytes)===pin);
 const m=JSON.parse(bytes);
 check(m.inventory===binding.inventory&&m.incident===binding.journalDigest);
 return m;
}
// A failed comparison is exactly when an operator needs the file checks.
// Keep this diagnostic outside pairObserver and the prospective receipt path.
// reviewPair authenticates the archive, scoped LTM/network hashes and VM mapping.
// No raw snapshot from this function can qualify a transaction.
export function diagnosticPair(input){
 const {targets,first,last,runtime,started,finished}=input;
 check(targets.length===2&&targets.map(t=>t.modules).join('/')==='asm,ltm/apm,ltm'&&
  finished>started&&finished-started<60000);
 const observations=targets.map((target,i)=>diagnoseUpdates(target,first[i],runtime[i],last[i]));
 const drift=observations.map(p=>p.reason),resolvers=observations.map(p=>p.resolvers);
 const unknown=drift.includes('UNEXPLAINED_DRIFT');
 const state=unknown?null:comparePair(input).stateDigest;
 const bindings=targets.map((t,i)=>({host:t.host,modules:t.modules,
  snapshot:first[i].split('\n')[0].split(' ').slice(2).join(' ')}));
 return {drift,state,bindings,resolvers,started,finished,challenge:input.challenge};
}
export function stableDiagnostic(a,b,now){
 check(a.challenge!==b.challenge&&a.finished<b.started&&b.finished-a.started<=1800000&&
  b.finished<=now&&now-b.finished<=10000&&a.state===b.state&&
  isDeepStrictEqual(a.bindings,b.bindings)&&isDeepStrictEqual(a.drift,b.drift)&&isDeepStrictEqual(a.resolvers,b.resolvers));
 return {started:a.started,finished:b.finished,historicalBaselineMatched:a.drift.every(r=>r==='RAW_MATCH'),
  unresolvedDrift:a.drift.includes('UNEXPLAINED_DRIFT')};
}
export async function recoverPair(host,pins,sockets,anchor,args,receipt,mode='inspect'){
 const maintenance=['servicecheck','growcopy','groworiginal','checkcopy','checkoriginal','appdata','return114','trial124','postcapture','postcompare','postssl','postcapacity','postprovision','postheld','postfixes'].includes(mode);
 check(maintenance||['inspect','capture','compare','requalify','diskcheck','diskread','capacitycheck','provisioncheck','reviewlist'].includes(mode));
 const before=original(),parent=userInfo().homedir+'/.local/state/insight-studio';
 const key=readBackupKey();
 let m,localKey,archives;
 const trial=maintenance||mode==='requalify'||mode==='diskcheck'||mode==='reviewlist'||mode==='provisioncheck'||mode==='capacitycheck'||mode==='diskread';
 try{
  m=openRecovery(parent,receipt,key,before.binding);
  if(mode==='diskcheck'){
   console.error('Authenticating both encrypted VM disks');
   const {verifyDiskPair}=await import('../scripts/rc88-vm-backup.mjs');
   const {archive}=JSON.parse(protectedFile(parent+'/'+planFile,32768));
   const diskKey=readDiskKey();
   let disks;
   try{
    check(!diskKey.equals(key));
    disks=await verifyDiskPair(archive.id,archive.pin,diskKey);
   }finally{diskKey.fill(0)}
   check(disks.verifiedStreams===2&&disks.disks.length===2&&disks.disks.every(d=>
    d.vmIdentityMatched===true&&d.attachedDisks===1&&d.bootSignature===true&&d.guestRestoreTested===false));
   check(isDeepStrictEqual(before,original()));
   archives={verifiedStreams:2,bootSignatures:2,vmIdentitiesMatched:2,guestRestoreTested:false};
  }
  if(mode!=='inspect')localKey=deriveCheckpointKey(key);
 }finally{key.fill(0)}
 return withCheckpointKey(localKey,async()=>{
  const sample=()=>inspect(host,pins,sockets,anchor,args,parent,before,m,trial?'compare':mode,localKey);
  if(!trial)return sample().result;
  if(maintenance){
   if(mode==='servicecheck'){
    const {serviceCheck}=await import('./rc94-service-check.mjs');
    return serviceCheck(sample,parent,localKey);
   }
   if(['growcopy','groworiginal','checkcopy','checkoriginal'].includes(mode)){
    const {storagePair}=await import('./rc94-storage.mjs');
    return storagePair(sample,parent,localKey,sockets[2],anchor,mode);
   }
   if(mode==='appdata'){
    const {appdataPair}=await import('./rc93-appdata.mjs');
    return appdataPair(sample,parent,localKey,sockets[2],anchor);
   }
   if(mode==='return114'){
    const {returnPair}=await import('./rc91-maintenance.mjs');
    return returnPair(sample,parent,localKey,sockets[2],anchor);
   }
   if(mode==='trial124'){
    const {copyPair}=await import('./rc91-maintenance.mjs');
    return copyPair(sample,parent,localKey,sockets[2],anchor);
   }
   const {maintenancePair}=await import('./rc91-maintenance.mjs');
   const layout=mode==='postcapture'?readDiskKey().toString('hex'):null;
   return maintenancePair(sample,parent,localKey,mode,layout);
  }
  if(mode==='provisioncheck'||mode==='capacitycheck'){
   const {checkProvisionPair}=await import('./rc91-provision-check.mjs');
   return checkProvisionPair(sample,mode==='capacitycheck');
  }
  if(mode==='diskread'){
   const {readDiskPair}=await import('./rc91-local-admission.mjs');
   return readDiskPair(sample);
  }
  if(mode==='reviewlist'){
   const {readReviewPair}=await import('./rc91-local-admission.mjs');
   return readReviewPair(sample);
  }
  const {requalifyLocal}=await import('./rc91-local-admission.mjs');
  const {runChecklist}=await import('../lib/rc88-sandbox-progress.mjs');
  return await runChecklist(()=>requalifyLocal(sample),archives);
 });
}
// Keep the derived key available through the second observation even when
// the operation returns a promise. Erase it on every exit, including errors.
export async function withCheckpointKey(localKey,operation){
 try{return await operation()}
 finally{localKey?.fill(0)}
}
function inspect(host,pins,sockets,anchor,args,parent,before,m,mode,localKey){
 const raw=readFileSync(parent+'/rc57-incidents/expectations.json');
 check(sha(raw)===anchor&&m.inventory===anchor);
 const {targets}=JSON.parse(raw);
 const observe=()=>reviewPair(host,pins,sockets,anchor,diagnosticPair,true);
 const profiles=[],inputs=[];
 console.error('Recovery baseline');
 const a=observe();
 let b;
 try{
  for(const slot of [0,1]){
   const binding=a.bindings[slot];
   const transport=['-S',sockets[slot],'-oBatchMode=yes','-oProxyCommand=false',...args.slice(0,-1),'root@'+binding.host];
   check(binding.host===targets[slot].host);
   inputs.push([transport,binding]);
   const expected=m.files.slice(slot*2,slot*2+2).map(f=>f.sha256);
   console.error('Recovery file check',slot);
   const saved=verifySaved91(transport,binding,targets[slot].mac,expected);
   console.error('Recovery module check',slot);
   profiles.push({...readback(transport,binding),saved,drift:a.drift[slot]});
  }
 }finally{
  console.error('Recovery postcheck');
  b=observe();
 }
 console.error('Recovery consistency');
 const stability=stableDiagnostic(a,b,Date.now());
 check(isDeepStrictEqual(before,original()));
 const result={result:'OBSERVED',purpose:'saved-recovery',status:'HOLD',validationOnly:true,unchanged:true,
  ...stability,version:'17.5.1.6',build:'0.0.25',profiles,byteRestoreChecked:true,
  archiveStateMatched:a.state===null?null:m.state===a.state,scopedBaselineMatched:true,
  quarantines:2,exclusiveWriterProven:false,rollbackVerified:false,serviceRecoveryVerified:false,
  reentryAuthorized:false,deploymentEnabled:false};
 let current;
 if(mode!=='inspect'){
  const binding=sha(JSON.stringify([before.binding,sha(protectedFile(parent+'/'+planFile,32768)),sha(JSON.stringify(m))]));
  current=makeCheckpoint(binding,a,b,result);
  result.checkpoint=checkpoint(parent,mode,localKey,current);
  result.purpose='checkpoint-'+mode;
 }
 // The full raw values above always drive checkpoint comparisons and
 // stability. Only the copy diagnostic can compare the independently
 // classified software-update status with its archived peer.
 let peerBeforeStatus;
 if(mode==='compare'&&a.drift[0]==='SOFTWARE_UPDATE_STATUS_ONLY'){
  const {saved,drift,...listing}=profiles[0];
  const fields=a.bindings[0].snapshot.split(' ');
  fields[4]=targets[0].running;
  peerBeforeStatus={identity:current.targets[0].identity,snapshot:sha(fields.join(' ')),
   readback:sha(JSON.stringify([listing,'RAW_MATCH',a.resolvers[0]]))};
 }
 return {result,inputs,current,peerBeforeStatus,checkpointDigest:mode==='compare'?sha(protectedFile(parent+'/'+checkpointFile,8192)):null};
}
