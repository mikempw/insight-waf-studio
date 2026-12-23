import {createHash,verify} from 'node:crypto';
import {lstatSync,realpathSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import {inspectJournal} from './journal-integrity.mjs';
import {retirementPayload} from './incident-retirement.mjs';

// Server-internal historical comparison only. The archive must come from a
// separately protected record of RC.59 trust, the original signed request and
// insertion time. Never construct it from the journal or an MCP argument.
// recordedAt is outside the signed bytes, so require an independent copy.
// A verified disposition says nothing about current lease or device health.
export function auditDisposition(path,archive,now=Date.now()){
 const report=disposition=>({status:'HOLD',disposition,historicalRecoveryVerified:false,
  reentryAuthorized:false,deploymentEnabled:false});
 const check=ok=>{if(!ok)throw Error('Unconfirmed disposition')};
 try{
  const {trust,request,recordedAt}=archive;
  check(Number.isSafeInteger(recordedAt)&&Number.isSafeInteger(now)&&now>=recordedAt);
  const before=lstatSync(path);
  check(before.isFile()&&before.nlink===1&&realpathSync(path)===path);
  const db=new DatabaseSync(path,{readOnly:true});
  try{
   db.exec('PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN');
   const summary=inspectJournal(db);
   check(summary.dispositions===1&&summary.controllerHolds===0&&summary.quarantined===2);
   const row=db.prepare('SELECT * FROM main.incident_retirements').get();
   const pairDigest=createHash('sha256').update(JSON.stringify(trust.pair)).digest('hex');
   check(row.pairDigest===pairDigest&&row.journalDigest===trust.journalDigest&&
    row.challenge===trust.challenge&&row.epoch===trust.activeEpoch&&row.recordedAt===recordedAt);
   // Replay both earlier signatures, the historical lease window and the
   // original journal comparison at insertion. Never extend the old lease.
   const payload=retirementPayload(db,request,trust,recordedAt);
   check(row.payload===payload&&row.signature===request.signature&&
    /^[a-f0-9]{128}$/.test(row.signature)&&
    verify(null,Buffer.from(payload),trust.disposition,Buffer.from(row.signature,'hex')));
   const after=lstatSync(path);
   check(after.nlink===1&&before.dev===after.dev&&before.ino===after.ino);
  }finally{db.close()}
  return report('VERIFIED_ARCHIVE');
 }catch{return report('UNCONFIRMED')}
}
