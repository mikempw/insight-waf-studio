// Called inside the enrolled Studio reservation and original journal lock.
// Only fixed validate-only and discard batches can use this local admission.
import {isDeepStrictEqual as same} from 'node:util';
import {reviewFamilies,reviewListing} from './rc88-readback.mjs';
import {diskListing,checkDiskFields} from './rc91-disk-readback.mjs';
import {validateListing} from './rc88-settings.mjs';
import {discardPriorBatches} from './rc91-prior-trial.mjs';
const check=ok=>{if(!ok)throw Error('Local sandbox qualification incomplete')};
const modules=['asm,ltm','apm,ltm'];
const settings=['ntp','analytics','schedule','sslo'];
const batches=settings.slice(0,3).flatMap(setting=>['forward','inverse','combined'].map(action=>setting+'/'+action));
const scope='prior-settings-discard';
export function stableInspection(r){
 check(r.result==='OBSERVED'&&r.validationOnly===true&&r.unchanged===true);
 checkHeldProfile(r);
}
export function checkHeldProfile(r){
 check(r.version==='17.5.1.6'&&r.build==='0.0.25'&&r.status==='HOLD'&&
  r.byteRestoreChecked===true&&r.scopedBaselineMatched===true&&
  r.reentryAuthorized===false&&r.deploymentEnabled===false&&r.rollbackVerified===false&&
  r.exclusiveWriterProven===false&&r.serviceRecoveryVerified===false&&r.quarantines===2&&
  Number.isSafeInteger(r.started)&&Number.isSafeInteger(r.finished)&&r.started>0&&r.started<r.finished&&
  // The 1,999-file verify-merge receipt spans the whole paired run.
  // Individual inspections and every other operation keep the 30 min cap.
  r.finished-r.started<=(r.purpose==='postheld'?10800000:1800000)&&r.finished<=Date.now()&&r.profiles.length===2);
 const saved=r.checkpoint;
 check(saved.action==='COMPARED'&&Number.isSafeInteger(saved.capturedAt)&&
  saved.capturedAt>0&&saved.capturedAt<r.started);
 for(const [i,{saved,drift,...listing}] of r.profiles.entries()){
  check(validateListing(listing,modules[i])&&same(saved,{files:[true,true],matched:true})&&
   ['RAW_MATCH','SOFTWARE_UPDATE_STATUS_ONLY','UNEXPLAINED_DRIFT'].includes(drift)&&
   !Object.values(listing.namespaces).includes('UNKNOWN'));
 }
 check(r.unresolvedDrift===r.profiles.some(p=>p.drift==='UNEXPLAINED_DRIFT')&&
  r.historicalBaselineMatched===r.profiles.every(p=>p.drift==='RAW_MATCH'));
}
export function matched(r){
 stableInspection(r);
 check(r.checkpoint.comparison==='MATCH'&&same(r.checkpoint.compared,
  modules.map(modules=>({modules,runningMatched:true,readbackMatched:true}))));
}
export function verifyLocalResult(r){
 matched(r);
 check(r.purpose==='local-requalification'&&r.authorization==='STUDIO_OPERATOR'&&
  r.independentApprovalRequired===false&&r.qualifiedScope===scope&&r.deviceWritesEnabled===false&&
  r.reports.length===2);
 for(const [i,row] of r.reports.entries()){
  check(row.modules===modules[i]&&same(row.accepted,batches)&&
   same(Object.keys(row.stanzas),settings)&&row.stanzas.analytics===r.profiles[i].settings.analyticsStanza&&
   settings.every(k=>['ABSENT','EMPTY','NONEMPTY'].includes(row.stanzas[k])));
 }
 return r;
}
export function requireMatch(sample){
 const {result,inputs,checkpointDigest}=sample;
 matched(result);
 check(result.purpose==='checkpoint-compare'&&/^[a-f0-9]{64}$/.test(checkpointDigest)&&
  Date.now()-result.finished<10000&&inputs.length===2&&
  inputs.every(([,binding],i)=>binding.modules===modules[i])&&inputs[0][1].host!==inputs[1][1].host);
}
export async function requalifyLocal(inspect){
 const first=inspect();
 requireMatch(first);
 console.error('Local sandbox settings verification');
 // Wait for both transports to settle even when one fails. Never issue
 // another transaction on an unknown outcome. Always do the final read.
 const results=await Promise.allSettled(first.inputs.map(async pair=>discardPriorBatches(...pair)));
 const last=inspect();
 requireMatch(last);
 requireStable(first,last);
 check(results.every(s=>s.status==='fulfilled'));
 return verifyLocalResult({...last.result,started:first.result.started,purpose:'local-requalification',
  authorization:'STUDIO_OPERATOR',independentApprovalRequired:false,qualifiedScope:scope,deviceWritesEnabled:false,
  reports:results.map(({value},i)=>({modules:modules[i],stanzas:value,accepted:batches}))});
}

export function requireStable(first,last){
 check(first.result.finished<last.result.started&&first.checkpointDigest===last.checkpointDigest&&
  same(first.result.checkpoint,last.result.checkpoint)&&same(first.result.profiles,last.result.profiles)&&
  same(first.inputs,last.inputs));
}
export function verifyReviewListing(result){
 matched(result);
 check(result.purpose==='review-listing'&&result.listings.length===2&&result.deviceWritesEnabled===false&&
  result.authorization==='STUDIO_OPERATOR'&&result.independentApprovalRequired===false);
 return verifyListings(result);
}
function verifyListings(result){
 for(const [i,listing] of result.listings.entries()){
  const original=result.profiles[i];
  check(listing.modules===original.modules&&listing.unchanged===true&&
   same(Object.keys(listing.namespaces),reviewFamilies)&&same(listing.settings,original.settings)&&
   Object.entries(original.namespaces).every(([k,v])=>listing.namespaces[k]===v)&&
   Object.values(listing.namespaces).every(v=>['READABLE','HIDDEN','UNKNOWN'].includes(v)));
 }
 return result;
}
export function readReviewPair(inspect){
 const first=inspect();
 requireMatch(first);
 let listings,last;
 try{
  listings=first.inputs.map((pair,i)=>{
   console.error('Review family check',i);
   return reviewListing(...pair);
  });
 }finally{
  last=inspect();
  requireMatch(last);
  requireStable(first,last);
 }
 return verifyReviewListing({...last.result,started:first.result.started,purpose:'review-listing',
  authorization:'STUDIO_OPERATOR',independentApprovalRequired:false,deviceWritesEnabled:false,listings});
}

// Distinct read-only diagnostic. No operation that stages a transaction
// accepts this result, and the original reference is never superseded.
export function diskObservation(r){
 stableInspection(r);
 checkDiskMismatch(r);
}
export function checkDiskMismatch(r){
 const c=r.checkpoint;
 check(c.comparison==='DRIFT'&&same(c.compared,[
  {modules:modules[0],runningMatched:true,readbackMatched:true},
  {modules:modules[1],runningMatched:false,readbackMatched:true}
 ])&&r.unresolvedDrift===true&&r.archiveStateMatched===null&&
  same(r.profiles.map(p=>p.drift),['RAW_MATCH','UNEXPLAINED_DRIFT']));
}
export function verifyDiskListing(r){
 diskObservation(r);
 check(r.purpose==='disk-readback'&&r.deviceWritesEnabled===false&&r.authorization==='STUDIO_OPERATOR'&&
  r.independentApprovalRequired===false&&r.capacityValidated===false&&r.transactions===0&&
  r.listings.length===2&&r.disks.length===2);
 for(const disk of r.disks)checkDiskFields(disk);
 return verifyListings(r);
}
export function readDiskPair(inspect){
 function passive(){
  const sample=inspect();
  const {result,inputs,checkpointDigest}=sample;
  diskObservation(result);
  check(result.purpose==='checkpoint-compare'&&/^[a-f0-9]{64}$/.test(checkpointDigest)&&
    Date.now()-result.finished<10000&&inputs.length===2&&inputs[0][1].host!==inputs[1][1].host&&
    inputs.every(([,binding],i)=>binding.modules===modules[i]));
  return sample;
 }
 const first=passive();
 let disks,listings,last;
 try{
  disks=first.inputs.map(pair=>diskListing(...pair));
  listings=first.inputs.map((pair,i)=>{
   console.error('Passive review listing',i);
   return reviewListing(...pair);
  });
  check(same(disks,first.inputs.map(pair=>diskListing(...pair))));
 }finally{
  last=passive();
  requireStable(first,last);
 }
 return verifyDiskListing({...last.result,started:first.result.started,purpose:'disk-readback',
  deviceWritesEnabled:false,authorization:'STUDIO_OPERATOR',independentApprovalRequired:false,
  transactions:0,capacityValidated:false,disks,listings});
}
