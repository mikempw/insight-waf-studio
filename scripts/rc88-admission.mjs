// Read-only split-commit diagnostic. The independent archive can acknowledge
// a retirement before the SQLite transaction commits. A zero local count
// alone cannot tell an operator whether another decision can be requested.
import {original,readSnapshot} from '../lib/rc91-original-journal.mjs';
import {withStudioReservation} from '../lib/rc91-studio-policy.mjs';
export {original};
import {verify} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
import {broker,compareCandidate,installedBroker} from '../lib/disposition-broker.mjs';
import {auditDisposition} from '../lib/incident-audit.mjs';
import {exactFields} from '../lib/incident-review.mjs';
import {retirementPayload} from '../lib/incident-retirement.mjs';

const check=ok=>{if(!ok)throw Error('Unconfirmed admission evidence')};
const hold=reason=>({status:'HOLD',reason,historicalRecoveryVerified:false,
 exclusiveWriterProven:false,reentryAuthorized:false,deploymentEnabled:false});

// The only remote action is a signed read from the installed local broker.
// No prepare, window, review, archive write or device inspection is requested.
export function diagnoseAdmission(readOriginal,openBroker,clock=Date.now){
 let reason='ORIGINAL_PAIR_UNCONFIRMED';
 try{
  const start=clock(),before=readOriginal();
  const {path,summary,binding}=before;
  check(Number.isSafeInteger(start)&&start>0&&summary.watermark<=start&&
   summary.quarantined===2&&[0,1].includes(summary.dispositions));
  if(summary.controllerHolds!==0)return hold('CONTROLLER_HELD');
  reason='INSTALLED_AUTHORITY_UNCONFIRMED';
  const {policy,exchange}=openBroker();
  const bytes=Buffer.from(JSON.stringify(policy));
  compareCandidate(bytes,binding);
  const {keys}=broker(policy);
  reason=summary.dispositions?'LOCAL_DISPOSITION_ARCHIVE_UNCONFIRMED':'NO_LOCAL_DISPOSITION_ARCHIVE_UNCONFIRMED';
  const stored=exchange('retrieve',{pair:structuredClone(binding.pair),journalDigest:binding.journalDigest});
  reason='INDEPENDENT_RECEIPT_UNCONFIRMED';
  const now=clock();
  check(Number.isSafeInteger(now)&&now>=start&&now-start<10000&&
   exactFields(stored,['policy','request','recordedAt'])&&
   JSON.stringify(stored.policy)===bytes.toString()&&JSON.stringify(policy)===bytes.toString());
  const {request,recordedAt}=stored;
  check(Number.isSafeInteger(recordedAt)&&recordedAt<=now&&
   exactFields(request,['observation','attestation','decidedAt','signature'])&&
   typeof request.signature==='string'&&/^[a-f0-9]{128}$/.test(request.signature));
  const {challenge,evidence}=request.observation;
  const trust={...keys,pair:binding.pair,journalDigest:binding.journalDigest,
   challenge,evidence,activeEpoch:request.attestation.epoch};
  if(summary.dispositions){
   reason='LOCAL_AND_INDEPENDENT_RECORDS_UNCONFIRMED';
   check(auditDisposition(path,{request,recordedAt,trust},now).disposition==='VERIFIED_ARCHIVE');
  }else{
   // Check the signed bytes against the two original scopes and trace even
   // when no local retirement exists. Never replay or insert the receipt.
   const payload=readSnapshot(path,db=>retirementPayload(db,request,trust,recordedAt));
   check(verify(null,Buffer.from(payload),keys.disposition,Buffer.from(request.signature,'hex')));
  }
  reason='CONTROLLER_CHANGED_OR_STALE';
  check(isDeepStrictEqual(before,readOriginal()));
  const end=clock();
  check(Number.isSafeInteger(end)&&end>=now&&end-start<10000);
  return hold(summary.dispositions?'ARCHIVE_MATCH_ONLY_FRESH_REVIEW_REQUIRED':'ARCHIVE_WITHOUT_LOCAL_DISPOSITION');
 }catch{return hold(reason)}
}

export async function inspectStudioPair(){
 return withStudioReservation('local-check',async()=>{
  const {binding,summary:{quarantined,dispositions,recovery}}=original();
  const {sandboxClosure}=await import('./rc94-audit.mjs');
  const sandbox=sandboxClosure(binding);
  return {...hold(sandbox?'PRODUCTION_ADMISSION_REQUIRED':'COMMITTED_RECOVERY_UNVERIFIED'),
   ...(sandbox?{sandbox}:{}),quarantined,dispositions,missingPlans:recovery.missingPlans,
   authorization:'STUDIO_OPERATOR',independentApprovalRequired:false,localLock:'SAMPLED_AND_RELEASED'};
 });
}

if(import.meta.main){
 const args=process.argv.slice(2);
 let result=hold('ORIGINAL_CONTROLLER_ONLY');
 if(process.platform==='linux'){
  if(args.length===1&&args[0]==='--enterprise')result=diagnoseAdmission(original,installedBroker);
  else if(!args.length){
   try{result=await inspectStudioPair()}
   catch(error){result=hold(error.code==='STUDIO_CONTROLLER_BUSY'?'CONTROLLER_HELD':'ORIGINAL_CONTROLLER_UNCONFIRMED')}
  }
 }
 console.log(JSON.stringify(result));
 process.exitCode=['ARCHIVE_MATCH_ONLY_FRESH_REVIEW_REQUIRED','ARCHIVE_WITHOUT_LOCAL_DISPOSITION',
  'CONTROLLER_HELD','COMMITTED_RECOVERY_UNVERIFIED'].includes(result.reason)?1:2;
}
