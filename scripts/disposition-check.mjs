// Check the original controller's private inventory, history and broker.
// Read-only. Never request an incident decision, sign anything or reach a VE.
import {userInfo} from 'node:os';
import {lstatSync,realpathSync,readFileSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {labJournal} from '../test/rc57-authority.mjs';
import {compareIncidents} from '../test/rc58-review.mjs';
import {compareCandidate,authorityStatus,installedBroker} from '../lib/disposition-broker.mjs';
import {inspectJournal} from '../lib/journal-integrity.mjs';
import {pairedSummary} from '../lib/controller-summary.mjs';

const bytes=path=>{
 const s=lstatSync(path);
 assert.ok(realpathSync(path)===path&&s.isFile()&&s.nlink===1&&s.uid===process.getuid()&&(s.mode&0o7777)===0o600);
 return readFileSync(path);
};
const sha=value=>createHash('sha256').update(value).digest('hex');
const report={status:'HOLD',reentryAuthorized:false,deploymentEnabled:false};
const opened=[];
function read(path){
 const db=new DatabaseSync(path,{readOnly:true});
 opened.push(db);
 db.exec('PRAGMA trusted_schema=OFF; PRAGMA query_only=ON; BEGIN');
 return db;
}
try{
 assert.equal(process.platform,'linux');
 const candidate=process.argv.length===3&&process.argv[2]==='--compare-public-policy';
 const local=process.argv.length===3&&process.argv[2]==='--local-summary';
 assert.ok(candidate||local||process.argv.length===2);
 let input;
 if(candidate){
  const chunks=[];
  let size=0;
  for await(const chunk of process.stdin){
   size+=chunk.length;
   assert.ok(size<=4096);
   chunks.push(chunk);
  }
  input=Buffer.concat(chunks);
 }
 const dir=userInfo().homedir+'/.local/state/insight-studio/rc57-incidents/';
 const data=bytes(dir+'expectations.json');
 const {archive,targets}=JSON.parse(data);
 assert.equal(sha(bytes(dir+'rc50.sqlite')),archive);
 const db=read(labJournal());
 const {controllerHolds,dispositions,quarantined}=inspectJournal(db);
 const journalDigest=compareIncidents(read(dir+'rc50.sqlite'),db,targets);
 const pair=db.prepare("SELECT target,scope FROM rehearsals WHERE state='QUARANTINED' ORDER BY scope")
  .all().map(row=>[row.target,row.scope]);
 const availability=local?null:authorityStatus();
 Object.assign(report,{archiveMatches:true,quarantined,dispositions,controllerHolds,availability});
 if(local){
  // Only counts from the original matched archive. Never contact a broker or device.
  const pending=db.prepare("SELECT count(*) n FROM rehearsals WHERE state NOT IN ('APPROVED','CANCELLED','VERIFIED','RECOVERED_FAILURE')").get().n;
  let drafts;
  try{
   const {planSummary}=await import('../lib/rc91-recovery-plans.mjs');
   drafts=planSummary(userInfo().homedir+'/.local/state/insight-studio',
    {inventory:sha(data),journalDigest,pair},targets);
  }catch{/* Missing or invalid drafts must never hide the original holds. */}
  console.log(JSON.stringify(pairedSummary({at:Date.now(),pending,quarantined,dispositions,busy:controllerHolds>0,...drafts})));
 }else if(controllerHolds)report.reason='CONTROLLER_HELD';
 else if(candidate){
  report.comparison=compareCandidate(input,{inventory:sha(data),journalDigest,pair});
  report.reason='INDEPENDENT_AUTHORITY_REQUIRED';
 }
 else if(!availability.policyPresent)report.reason='TRUST_POLICY_MISSING';
 else if(!availability.endpointPresent)report.reason='BROKER_ENDPOINT_MISSING';
 else if(!availability.policyValidated)report.reason='INVALID_INSTALLATION';
 else{
  const {policy,exchange}=installedBroker();
  assert.equal(policy.inventory,sha(data));
  assert.equal(policy.journalDigest,journalDigest);
  assert.deepEqual(policy.pair,pair);
  assert.equal(exchange('preflight',{inventory:policy.inventory,journalDigest,pair}),'BOUND');
  report.reason=dispositions?'AUDIT_AND_FRESH_REVIEW_REQUIRED':'SIGNED_DISPOSITION_REQUIRED';
  report.endpointAuthenticated=true;
 }
 process.exitCode=local?0:1;
}catch{
 report.reason='UNCONFIRMED_PREREQUISITES';
 process.exitCode=2;
}finally{
 for(const db of opened)db.close();
 if(process.argv[2]!=='--local-summary')console.log(JSON.stringify(report));
}
