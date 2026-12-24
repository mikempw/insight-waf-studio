import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,sign,randomUUID} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {openJournal} from '../lib/execution-journal.mjs';
import {compareIncidents} from './rc58-review.mjs';
import {recordRetirement,retirementPayload} from '../lib/incident-retirement.mjs';

const sha=x=>createHash('sha256').update(x).digest('hex');
const oldPin=()=>generateKeyPairSync('ed25519').publicKey.export({type:'spki',format:'der'}).toString('base64');
const signature=(key,text)=>sign(null,Buffer.from(text),key.privateKey).toString('hex');
function setup(t){
 const dir=mkdtempSync(join(tmpdir(),'retire-')),path=join(dir,'lab.sqlite');
 const j=openJournal(path,{clock:()=>100});
 const observer=generateKeyPairSync('ed25519'),reviewer=generateKeyPairSync('ed25519');
 const disposition=generateKeyPairSync('ed25519');
 const keys={observer:observer.publicKey,reviewer:reviewer.publicKey};
 const targets=[1,2].map(id=>({id,host:'192.0.2.'+id,mac:'02:00:00:00:00:0'+id,
  name:'lab'+id,modules:id===1?'asm,ltm':'apm,ltm',running:sha('base'+id)}));
 const db=new DatabaseSync(path),second=new DatabaseSync(path);
 t.after(()=>{db.close();second.close();j.close();rmSync(dir,{recursive:true,force:true})});
 for(const {host} of targets){
  const scope=sha('scope'+host);
  db.prepare('INSERT INTO rehearsals VALUES(?,?,?,?,?,?,?)')
   .run(scope,sha(host),'fixture-operator','fixture-reviewer',10,90,'QUARANTINED');
  for(const [i,event] of ['APPROVED','STARTED','APPLYING','QUARANTINED'].entries())
   db.prepare('INSERT INTO rehearsal_events(scope,event,at) VALUES(?,?,?)').run(scope,event,10+i);
 }
 db.prepare('INSERT INTO recovery_authorities VALUES(?,?,?,?,?,NULL)')
  .run(sha('scope'+targets[1].host),oldPin(),oldPin(),sha('old'),13);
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
 const save=(source=()=>trust,clock=()=>750)=>recordRetirement(db,request,source,clock);
 return {db,second,request,trust,j,save,targets};
}

test('a disposition is durable, unique and preserves both failed scopes and their locks',t=>{
 const {db,second,j,trust,request,save,targets}=setup(t);
 const pending=j.pending();
 assert.equal(pending.length,2);
 assert.deepEqual(save(),{status:'RETIRED_UNVERIFIED',historicalRecoveryVerified:false,
  reentryAuthorized:false,deploymentEnabled:false});
 assert.equal(compareIncidents(db,db,targets),trust.journalDigest);
 assert.deepEqual(j.pending(),pending);
 assert.throws(()=>recordRetirement(second,request,()=>trust,()=>760));
 assert.throws(()=>db.exec('DELETE FROM incident_retirements'));
 assert.throws(()=>db.exec('INSERT OR REPLACE INTO incident_retirements SELECT * FROM incident_retirements'));
 assert.throws(()=>db.exec("UPDATE incident_retirements SET payload='changed'"));
 const signed=second.prepare('SELECT payload,signature FROM incident_retirements').all();
 assert.equal(signed.length,1);
 assert.equal(signed[0].payload,retirementPayload(db,request,trust,770));
 assert.equal(signed[0].signature,request.signature);
});

test('wrong pair, journal, signing principals, signature or decision time fail closed',t=>{
 const {db,request,trust}=setup(t);
 for(const patch of [{pair:trust.pair.slice().reverse()},{journalDigest:sha('other')},
  {activeEpoch:sha('wrong')},{disposition:trust.observer},{disposition:trust.reviewer},
  {disposition:generateKeyPairSync('ed25519').publicKey}]){
  assert.throws(()=>recordRetirement(db,request,()=>({...trust,...patch}),()=>750));
 }
 for(const mutate of [r=>r.signature=r.attestation.reviewSignature,r=>r.decidedAt++,
  r=>r.decidedAt=640,r=>r.decidedAt=751,r=>r.attestation.fenceSignature='0'.repeat(128),
  r=>r.attestation.reviewSignature='0'.repeat(128),r=>r.observation.reentryAuthorized=true]){
  const copy=structuredClone(request);mutate(copy);
  assert.throws(()=>recordRetirement(db,copy,()=>trust,()=>750));
 }
 db.exec('UPDATE rehearsal_events SET at=at+1 WHERE seq=2');
 assert.throws(()=>recordRetirement(db,request,()=>trust,()=>750));
});

test('lease rollover, clock reversal, expiration during commit and competing writers roll back',t=>{
 const {db,second,trust,save}=setup(t);
 let reads=0;
 assert.throws(()=>save(()=>++reads===1?trust:{...trust,activeEpoch:sha('new')}));
 for(const samples of [[750,749],[750,751,1200],[1200],[750,751,749]]){
  assert.throws(()=>save(()=>trust,()=>samples.shift()));
 }
 assert.equal(db.prepare("SELECT count(*) n FROM sqlite_schema WHERE name='incident_retirements'").get().n,0);
 second.exec('BEGIN IMMEDIATE');
 assert.throws(()=>save(),/locked/);
 second.exec('ROLLBACK');
 assert.equal(save().status,'RETIRED_UNVERIFIED');
});

test('an interrupted controller blocks a signed historical disposition',t=>{
 const {db,save}=setup(t);
 db.exec("CREATE TABLE lab_controller(owner TEXT); INSERT INTO lab_controller VALUES('unknown')");
 assert.throws(()=>save(),/unavailable/);
 assert.equal(db.prepare('SELECT count(*) n FROM lab_controller').get().n,1);
});
