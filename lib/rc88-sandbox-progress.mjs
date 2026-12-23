// Diagnostic for the attended controller only. There is no client-supplied
// progress, checkpoint or authority state. Recompute on every invocation.
import {isDeepStrictEqual} from 'node:util';
import {original} from '../scripts/rc88-admission.mjs';
import {compareProspective} from './rc88-prospective.mjs';

const requirements=[
 ['history','ORIGINAL_PAIR_UNCONFIRMED'],
 ['baseline','FRESH_PAIRED_RECEIPTS_REQUIRED'],
 ['backups','PROTECTED_DEVICE_BACKUPS_AND_RESTORE_PROOF_REQUIRED'],
 ['changes','AUTHENTICATED_AUTHORITY_EXCLUSIVE_FENCE_AND_CONTROLLED_CHANGE_REQUIRED'],
 ['rollback','COMMITTED_MCPD_ROLLBACK_REQUIRED'],
 ['restoration','EXACT_CONFIGURATION_AND_SERVICE_RESTORATION_REQUIRED'],
 ['eligibility','INDEPENDENT_SANDBOX_REQUALIFICATION_REQUIRED']
];

function report(evidence,blocker){
 const steps=requirements.map(([id,reason],index)=>{
  if(index<evidence.length)return {id,state:'EVIDENCED',reason:evidence[index]};
  if(index===evidence.length)return {id,state:'REQUIRED',reason:blocker??reason};
  return {id,state:'WAITING',reason};
 });
 // Neither a restored controller journal nor a discarded transaction proves
 // appliance recovery. No authenticated RC88 source completes step three.
 return {schema:1,status:'HOLD',steps,next:steps[evidence.length].id,
  historicalRecoveryVerified:false,exclusiveWriterProven:false,rollbackVerified:false,
  serviceRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false};
}

export function sandboxProgress(...receipts){
 try{
  const start=Date.now(),before=original();
  const {watermark,quarantined,controllerHolds,dispositions,recovery}=before.summary;
  if(!Number.isSafeInteger(start)||!Number.isSafeInteger(watermark)||watermark<=0||watermark>start||
   quarantined!==2||![0,1].includes(dispositions)||recovery.openChanges!==2||
   recovery.missingPlans!==2||recovery.missingAuthorityPairs!==1||recovery.missingChallenges!==1)
   return report([]);
  if(controllerHolds!==0)return report([],'CONTROLLER_HELD');
  if(!isDeepStrictEqual(before,original()))return report([],'CONTROLLER_CHANGED_OR_STALE');
  const now=Date.now();
  if(!Number.isSafeInteger(now)||now<start||now-start>=10000)return report([],'CONTROLLER_CHANGED_OR_STALE');
  const history=['BOTH_ORIGINAL_QUARANTINES_PRESERVED'];
  if(!receipts.length)return report(history);
  if(receipts.length!==2)return report(history,'PAIRED_RECEIPTS_UNCONFIRMED');
  try{
   // Opaque observations can demonstrate consistency only. Never repurpose
   // the comparison as an original RC58 match, management lock or approval.
   const comparison=compareProspective(receipts[0],receipts[1],now);
   if(comparison.started<=watermark||comparison.stateMatched!==true)
    return report(history,'PAIRED_RECEIPTS_UNCONFIRMED');
   return report([...history,'FRESH_PROSPECTIVE_COMPARISON_ONLY']);
  }catch{return report(history,'PAIRED_RECEIPTS_UNCONFIRMED')}
 }catch{return report([])}
}
