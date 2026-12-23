import {auditDisposition} from '../lib/incident-audit.mjs';
import {retirementSchema,controllerSchema} from '../lib/journal-extensions.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {setup} from './rc64-disposition-fixture.mjs';
const sha=x=>createHash('sha256').update(x).digest('hex');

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
