import {auditDisposition} from '../lib/incident-audit.mjs';
import {retirementSchema,controllerSchema} from '../lib/journal-extensions.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign,randomUUID} from 'node:crypto';
import {mkdtempSync,rmSync,readFileSync,realpathSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {openJournal} from '../lib/execution-journal.mjs';
import {compareIncidents} from './rc58-review.mjs';
import {recordRetirement,retirementPayload} from '../lib/incident-retirement.mjs';

const sha=x=>createHash('sha256').update(x).digest('hex');
const signature=(key,text)=>sign(null,Buffer.from(text),key.privateKey).toString('hex');
function setup(t){
 const dir=mkdtempSync(join(tmpdir(),'retire-')),path=join(realpathSync(dir),'lab.sqlite');
 const j=openJournal(path,{clock:()=>100});
 const observer=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519');
 const disposition=generateKeyPairSync('ed25519');
 const keys={observer:observer.publicKey,reviewer:reviewer.publicKey};
 const targets=[1,2].map(id=>({id,host:'192.0.2.'+id,mac:'02:00:00:00:00:0'+id,
  name:'lab'+id,modules:id===1?'asm,ltm':'apm,ltm',running:sha('base'+id)}));
 const db=new DatabaseSync(path);
 t.after(()=>{db.close();j.close();rmSync(dir,{recursive:true,force:true})});
 let at=10;
 for(const {host} of targets){
  const scope=sha('scope'+host);
  db.prepare('INSERT INTO rehearsals VALUES(?,?,?,?,?,?,?)')
   .run(scope,sha(host),'fixture-operator','fixture-reviewer',at,90,'QUARANTINED');
  for(const [i,event] of ['APPROVED','STARTED','APPLYING','QUARANTINED'].entries())
   db.prepare('INSERT INTO rehearsal_events(scope,event,at) VALUES(?,?,?)').run(scope,event,at+i);
  at+=4;
 }
 db.prepare('INSERT INTO recovery_authorities VALUES(?,?,?,?,?,NULL)')
  .run(sha('scope'+targets[1].host),'old-a','old-b',sha('old'),17);
 db.exec('UPDATE rehearsal_clock SET watermark=17');
 const pair=db.prepare('SELECT target,scope FROM rehearsals ORDER BY scope').all().map(r=>[r.target,r.scope]);
 const journalDigest=compareIncidents(db,db,targets);
 const challenge=randomUUID(),evidence=sha('sample'),epoch=sha('epoch');
 const trust={...keys,challenge,evidence,activeEpoch:epoch,pair,journalDigest,disposition:disposition.publicKey};
 const started=500,finished=600,reviewedAt=650,since=450,expires=1200;
 const observation={result:'OBSERVED',purpose:'empty-lab-baseline',matchedDevices:2,quarantines:2,
  configuredObjects:0,runtimeObjects:0,unchanged:true,historicalRecoveryVerified:false,deploymentEnabled:false,
  reentryAuthorized:false,exclusiveWriterProven:false,challenge,evidence,started,finished};
 const fence=['rc58/exclusive-pair',challenge,evidence,started,finished,epoch,since,expires];
 const fenceSignature=signature(observer,JSON.stringify(fence));
 const reviewSignature=signature(reviewer,JSON.stringify(['rc58/review-empty-pair',fence,fenceSignature,
  reviewedAt,'PRESERVE_BOTH_FAILURES']));
 const attestation={epoch,since,expires,reviewedAt,fenceSignature,reviewSignature};
 const request={observation,attestation,decidedAt:700};
 request.signature=signature(disposition,retirementPayload(db,request,trust,750));
 const archive={trust,request,recordedAt:750};
 const save=()=>recordRetirement(db,request,()=>trust,()=>750);
 return {db,path,archive,save};
}

const held={status:'HOLD',disposition:'UNCONFIRMED',historicalRecoveryVerified:false,
 reentryAuthorized:false,deploymentEnabled:false};
test('audit confirms only the historical disposition, leaves both holds and file untouched',t=>{
 const {db,path,archive,save}=setup(t);
 assert.deepEqual(auditDisposition(path,archive),held);
 save();
 const before=readFileSync(path);
 assert.deepEqual(auditDisposition(path,archive),{...held,disposition:'VERIFIED_ARCHIVE'});
 assert.deepEqual(readFileSync(path),before);
 assert.equal(db.prepare("SELECT count(*) n FROM rehearsals WHERE state='QUARANTINED'").get().n,2);
 assert.deepEqual(auditDisposition(path,archive,749),held);
 assert.deepEqual(auditDisposition(path,{...archive,recordedAt:751}),held);
 assert.deepEqual(auditDisposition(path,undefined),held);
});

test('external principals, exact pair and all three signed messages are mandatory',t=>{
 const {path,archive,save}=setup(t);
 save();
 const {trust,request}=archive;
 const other=generateKeyPairSync('ed25519').publicKey;
 for(const patch of [{observer:other},{reviewer:other},{disposition:other},{pair:trust.pair.slice().reverse()},
   {challenge:randomUUID()},{activeEpoch:sha('new')},{evidence:sha('new')},{journalDigest:sha('new')}])
  assert.deepEqual(auditDisposition(path,{...archive,trust:{...trust,...patch}}),held);
 for(const mutate of [r=>r.signature='0'.repeat(128),r=>r.attestation.fenceSignature='0'.repeat(128),
   r=>r.attestation.reviewSignature='0'.repeat(128),r=>r.observation.unchanged=false,r=>r.decidedAt++]) {
  const copy=structuredClone(request);
  mutate(copy);
  assert.deepEqual(auditDisposition(path,{...archive,request:copy}),held);
 }
});

test('differing journal, pending writer or altered protections prevent confirmation',t=>{
 const {db,path,archive,save}=setup(t);
 save();
 db.exec(controllerSchema);
 db.exec("INSERT INTO lab_controller VALUES(1,'owner','operation',755)");
 assert.deepEqual(auditDisposition(path,archive),held);
 db.exec("DELETE FROM lab_controller; UPDATE rehearsals SET expires=91");
 assert.deepEqual(auditDisposition(path,archive),held);
 db.exec("UPDATE rehearsals SET expires=90; DROP TRIGGER retirement_no_replace");
 assert.deepEqual(auditDisposition(path,archive),held);
});

test('a restored schema cannot conceal substituted disposition columns',t=>{
 const {db,path,archive,save}=setup(t);
 save();
 const original=db.prepare('SELECT * FROM incident_retirements').get();
 for(const field of Object.keys(original)){
  db.exec('DROP TRIGGER retirement_no_update');
  const restore=db.prepare('UPDATE incident_retirements SET '+field+'=?');
  const value=field==='recordedAt'?751:field==='signature'?'0'.repeat(128):'changed';
  restore.run(value);
  db.exec(retirementSchema);
  assert.deepEqual(auditDisposition(path,archive),held);
  if(field==='signature'){
   const request={...archive.request,signature:value};
   assert.deepEqual(auditDisposition(path,{...archive,request}),held);
  }
  db.exec('DROP TRIGGER retirement_no_update');
  restore.run(original[field]);
  db.exec(retirementSchema);
  assert.equal(auditDisposition(path,archive).disposition,'VERIFIED_ARCHIVE');
 }
});
