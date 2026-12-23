import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {generateKeyPairSync,sign,createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {compareHistory,compareIncidents,compareBaseline} from './rc58-review.mjs';
import {incidentReview} from '../lib/incident-review.mjs';

const live=JSON.parse(readFileSync(new URL('rc58-live.json',import.meta.url)));
const sha=x=>createHash('sha256').update(x).digest('hex');
const targets=[1,2].map(id=>({name:'test'+id,host:'192.0.2.'+id,id,mac:'02:00:00:00:00:0'+id,
 running:sha('base'+id),modules:id===1?'asm,ltm':'apm,ltm'}));
function sample(){
 const db=new DatabaseSync(':memory:');
 db.exec(`CREATE TABLE rehearsals(scope,target,state,author,reviewer);
 CREATE TABLE rehearsal_events(seq INTEGER PRIMARY KEY,scope,event,at);
 CREATE TABLE recovery_plans(scope);
 CREATE TABLE recovery_authorities(scope,challenge,evidence);
 CREATE TABLE rehearsal_clock(singleton,watermark);
 INSERT INTO rehearsal_clock VALUES(1,4);`);
 for(const t of targets){
  const scope=sha(t.name);
  db.prepare('INSERT INTO rehearsals VALUES(?,?,?,?,?)').run(scope,sha(t.host),'QUARANTINED','fixture-operator','fixture-reviewer');
  for(const [i,e] of ['APPROVED','STARTED','APPLYING','QUARANTINED'].entries())
   db.prepare('INSERT INTO rehearsal_events(scope,event,at) VALUES(?,?,?)').run(scope,e,i+1);
 }
 db.prepare('INSERT INTO recovery_authorities VALUES(?,?,NULL)').run(sha(targets[1].name),sha('challenge'));
 return db;
}
test('both complete traces and original identities are mandatory',t=>{
 const a=sample(),b=sample();
 t.after(()=>{a.close();b.close()});
 assert.match(compareIncidents(a,b,targets),/^[a-f0-9]{64}$/);
 for(const change of [
  "UPDATE rehearsals SET state='VERIFIED'",
  "DELETE FROM rehearsal_events WHERE seq=3",
  "UPDATE recovery_authorities SET challenge='different'",
  "INSERT INTO recovery_plans VALUES('retrofitted')",
  "INSERT INTO rehearsals VALUES('new','pending','STARTED','operator','reviewer')",
  "UPDATE rehearsal_clock SET watermark=0"
 ]){
  b.exec('BEGIN;'+change);
  assert.throws(()=>compareIncidents(a,b,targets));
  b.exec('ROLLBACK');
 }
 for(const key of ['id','mac','name','running','host'])
  assert.throws(()=>compareIncidents(a,b,[targets[0],{...targets[1],[key]:targets[0][key]}]));
 assert.throws(()=>compareIncidents(a,b,[targets[1]]));
});
test('device drift, a different VM or missing runtime evidence fails the comparison',()=>{
 const t=targets[0],line=[t.mac,t.modules,'17.5.1.6 0.0.25 nominal Standalone',t.running,sha('ltm'),sha('net')].join(' ');
 const runtime='EMPTY '+t.mac;
 assert.equal(compareBaseline(t,line,runtime,line),sha(line));
 for(const field of [t.mac,t.modules,t.running,'0.0.25','Standalone']){
  const other=line.replace(field,'changed');
  assert.throws(()=>compareBaseline(t,other,runtime,other));
 }
 assert.throws(()=>compareBaseline(t,line,'',line));
 assert.throws(()=>compareBaseline(t,line,runtime,line.replace(sha('net'),sha('other'))));
});
test('live empty observations alone never release the incidents',()=>{
 assert.equal(live.decision.status,'HOLD');
 assert.deepEqual(incidentReview(live,null,null,live.finished),live.decision);
 assert.equal(incidentReview(live,null,null,live.started+60000).reason,'STALE_BASELINE');
});
test('synthetic independent signatures must cover the exact observations and a current fence',()=>{
 const a=generateKeyPairSync('ed25519'),b=generateKeyPairSync('ed25519');
 const {challenge,evidence,started,finished}=live;
 const epoch=sha('lease'),since=started-1,expires=started+90000,reviewedAt=finished+100;
 const trust={challenge,evidence,observer:a.publicKey,reviewer:b.publicKey,activeEpoch:epoch};
 const signature=(key,value)=>sign(null,Buffer.from(JSON.stringify(value)),key.privateKey).toString('hex');
 const fence=['rc58/exclusive-pair',challenge,evidence,started,finished,epoch,since,expires];
 const fenceSignature=signature(a,fence);
 const reviewSignature=signature(b,['rc58/review-empty-pair',fence,fenceSignature,reviewedAt,'PRESERVE_BOTH_FAILURES']);
 const proof={epoch,since,expires,reviewedAt,fenceSignature,reviewSignature};
 const verdict=incidentReview(live,trust,proof,reviewedAt);
 assert.equal(verdict.status,'REVIEWABLE');
 assert.equal(verdict.reentryAuthorized,false);
 assert.equal(verdict.deploymentEnabled,false);
 for(const patch of [{epoch:sha('other')},{since:started+1},{expires:reviewedAt},{reviewedAt:started},
  {fenceSignature:reviewSignature},{reviewSignature:fenceSignature}]){
  assert.equal(incidentReview(live,trust,{...proof,...patch},reviewedAt).status,'HOLD');
 }
 for(const patch of [{evidence:sha('other')},{runtimeObjects:1},{matchedDevices:1},{unchanged:false},
  {configuredObjects:1},{exclusiveWriterProven:true},{historicalRecoveryVerified:true}]){
  assert.equal(incidentReview({...live,...patch},trust,proof,reviewedAt).status,'HOLD');
 }
 assert.equal(incidentReview(live,{...trust,reviewer:a.publicKey},proof,reviewedAt).status,'HOLD');
});

test('historical comparison rejects a different inventory, journal, VE or sample order',()=>{
 const anchor=sha('inventory'),incident=sha('journal'),observations=[sha('one'),sha('two')];
 const {challenge,started,finished}=live;
 const previous={challenge,started,finished,evidence:sha(JSON.stringify([challenge,anchor,incident,observations,started,finished]))};
 assert.equal(compareHistory(previous,anchor,incident,observations),true);
 for(const args of [[sha('other'),incident,observations],[anchor,sha('other'),observations],
  [anchor,incident,observations.slice().reverse()],[anchor,incident,[sha('other'),observations[1]]]]){
  assert.throws(()=>compareHistory(previous,...args));
 }
});
