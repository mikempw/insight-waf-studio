// Read-only split-commit diagnostic. The independent archive can acknowledge
// a retirement before the SQLite transaction commits. A zero local count
// alone cannot tell an operator whether another decision can be requested.
import {createHash,verify} from 'node:crypto';
import {lstatSync,readFileSync,realpathSync} from 'node:fs';
import {userInfo} from 'node:os';
import {DatabaseSync} from 'node:sqlite';
import {isDeepStrictEqual} from 'node:util';
import {broker,compareCandidate,installedBroker} from '../lib/disposition-broker.mjs';
import {auditDisposition} from '../lib/incident-audit.mjs';
import {exactFields} from '../lib/incident-review.mjs';
import {retirementPayload} from '../lib/incident-retirement.mjs';
import {inspectJournal} from '../lib/journal-integrity.mjs';
import {labJournal} from '../test/rc57-authority.mjs';
import {compareIncidents} from '../test/rc58-review.mjs';

const check=ok=>{if(!ok)throw Error('Unconfirmed admission evidence')};
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const hold=reason=>({status:'HOLD',reason,historicalRecoveryVerified:false,
 exclusiveWriterProven:false,reentryAuthorized:false,deploymentEnabled:false});

function identity(path){
 const st=lstatSync(path,{bigint:true});
 check(st.isFile()&&st.uid===BigInt(process.getuid())&&st.nlink===1n&&
  (st.mode&0o7777n)===0o600n&&realpathSync(path)===path);
 return [st.dev,st.ino,st.size,st.ctimeNs,st.mtimeNs];
}
function read(path,work){
 const db=new DatabaseSync(path,{readOnly:true});
 try{
  db.exec('PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN');
  return work(db);
 }finally{db.close()}
}
export function original(){
 const base=userInfo().homedir+'/.local/state/insight-studio/rc57-incidents/';
 const manifest=base+'expectations.json',backup=base+'rc50.sqlite',path=labJournal();
 const files=()=>[path,manifest,backup].map(identity);
 const ids=files(),bytes=readFileSync(manifest),{targets,archive}=JSON.parse(bytes);
 check(hash(readFileSync(backup))===archive);
 const result=read(path,db=>read(backup,prior=>{
  const summary=inspectJournal(db,{includeRecovery:true});
  check(prior.prepare('PRAGMA integrity_check').get().integrity_check==='ok');
  const journalDigest=compareIncidents(prior,db,targets);
  const pair=db.prepare("SELECT target,scope FROM rehearsals WHERE state='QUARANTINED' ORDER BY scope")
   .all().map(r=>[r.target,r.scope]);
  return {path,ids,summary,binding:{inventory:hash(bytes),journalDigest,pair}};
 }));
 check(isDeepStrictEqual(ids,files()));
 return result;
}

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
   const payload=read(path,db=>retirementPayload(db,request,trust,recordedAt));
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
 const {withStudioReservation}=await import('../lib/rc91-studio-policy.mjs');
 return withStudioReservation('local-check',()=>{
  const {quarantined,dispositions,recovery}=original().summary;
  return {...hold('COMMITTED_RECOVERY_UNVERIFIED'),quarantined,dispositions,missingPlans:recovery.missingPlans,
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
