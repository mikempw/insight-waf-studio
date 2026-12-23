import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {incidentReview} from '../lib/incident-review.mjs';
import {recordRetirement,retirementPayload} from '../lib/incident-retirement.mjs';
import rc58 from './rc58-live.json' with {type:'json'};
import rc61 from './rc61-live.json' with {type:'json'};

// Local shape checks only. Neither private keys nor a device are needed.
const attestation={epoch:'a'.repeat(64),since:rc61.started,expires:rc61.finished+5000,
 reviewedAt:rc61.finished,fenceSignature:'0'.repeat(128),reviewSignature:'0'.repeat(128)};
const request={observation:rc61,attestation,decidedAt:rc61.finished,signature:'0'.repeat(128)};

test('only the original hold annotation can accompany a recorded empty baseline',()=>{
 for(const o of [rc58,rc61]){
  assert.deepEqual(incidentReview(o,null,null,o.finished),o.decision);
  for(const patch of [{rollbackVerified:true},{source:'other'},{historicalBaselineMatched:false},
   {decision:{...o.decision,status:'REVIEWABLE'}},{decision:{...o.decision,reentryAuthorized:true}},
   {decision:{...o.decision,approval:'GRANTED'}},{decision:null}]){
   const r=incidentReview({...o,...patch},null,null,o.finished);
   assert.equal(r.reason,'INVALID_BASELINE');
   assert.equal(r.reentryAuthorized,false);
   assert.equal(r.deploymentEnabled,false);
  }
 }
});

test('ambiguous or inherited grant fields fail before key lookup',()=>{
 const trust={get observer(){assert.fail('unexpected key lookup')}};
 for(const bad of [{...attestation,revoked:true},{...attestation,review:'REJECTED'},
  Object.create(attestation),Object.defineProperty({...attestation},'expired',{value:true})]){
  assert.equal(incidentReview(rc61,trust,bad,rc61.finished).reason,'INVALID_ATTESTATION');
 }
});

test('conflicting or accessor fields are rejected before disposition cloning or storage',t=>{
 const db=new DatabaseSync(':memory:');
 t.after(()=>db.close());
 let called=false;
 const unexpected=()=>{called=true;throw Error('unexpected read')};
 for(const bad of [{...request,deploymentEnabled:true},
  {...request,observation:{...rc61,executionEnabled:true}},
  {...request,attestation:{...attestation,expired:true}},
  {...request,observation:{...rc61,get decision(){return unexpected()}}},
  {...request,get signature(){return unexpected()}},
  Object.defineProperty({...request},'approved',{value:true})]){
  assert.throws(()=>recordRetirement(db,bad,unexpected),/Incident disposition unavailable/);
  assert.throws(()=>retirementPayload(db,bad,null,rc61.finished),/Incident disposition unavailable/);
  assert.equal(db.isTransaction,false);
  assert.equal(called,false);
 }
 assert.equal(db.prepare('SELECT count(*) AS n FROM sqlite_schema').get().n,0);
});
