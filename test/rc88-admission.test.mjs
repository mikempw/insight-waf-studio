// Synthetic historical records only. Never resolve a controller journal or
// connect to a broker. No test issues a new disposition on a real incident.
import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {setup} from './rc64-disposition-fixture.mjs';
import {diagnoseAdmission} from '../scripts/rc88-admission.mjs';

const pin=key=>key.export({format:'der',type:'spki'}).toString('base64');
const independent=()=>pin(generateKeyPairSync('ed25519').publicKey);

function fixture(t,committed=false){
 const {archive:{trust,request,recordedAt},path,save}=setup(t);
 if(committed)save();
 const binding={inventory:'f'.repeat(64),journalDigest:trust.journalDigest,pair:trust.pair};
 const policy={...binding,observer:pin(trust.observer),reviewer:pin(trust.reviewer),
  disposition:pin(trust.disposition),broker:independent(),coordinator:independent()};
 const receipt={request,recordedAt,policy};
 const snapshot={path,ids:[1,2,3],binding,
  summary:{controllerHolds:0,watermark:17,dispositions:Number(committed),quarantined:2}};
 const calls=[];
 function run({read=()=>structuredClone(snapshot),clock=()=>5000,installed=policy,
    retrieve=()=>structuredClone(receipt)}={}){
  const before=readFileSync(path);
  const result=diagnoseAdmission(read,()=>({policy:structuredClone(installed),exchange(action,data){
   calls.push({action,data});
   return retrieve();
  }}),clock);
  assert.deepEqual(readFileSync(path),before);
  assert.deepEqual(result,{status:'HOLD',reason:result.reason,historicalRecoveryVerified:false,
   exclusiveWriterProven:false,reentryAuthorized:false,deploymentEnabled:false});
  assert.doesNotMatch(JSON.stringify(result),/private|[a-f0-9]{64}|sqlite/);
  assert.ok(calls.every(call=>call.action==='retrieve'));
  return result.reason;
 }
 return {binding,snapshot,receipt,policy,calls,run};
}

test('independent receipt without a local commit is distinct from an audited historical hold',t=>{
 for(const committed of [false,true]){
  const {binding,calls,run}=fixture(t,committed);
  assert.equal(run(),committed?'ARCHIVE_MATCH_ONLY_FRESH_REVIEW_REQUIRED':'ARCHIVE_WITHOUT_LOCAL_DISPOSITION');
  assert.deepEqual(calls,[{action:'retrieve',data:{pair:binding.pair,journalDigest:binding.journalDigest}}]);
  assert.equal(run({retrieve(){throw Error('private unavailable')}}),
   committed?'LOCAL_DISPOSITION_ARCHIVE_UNCONFIRMED':'NO_LOCAL_DISPOSITION_ARCHIVE_UNCONFIRMED');
 }
});

test('mismatched original policy, ambiguous incident count or a held controller cannot query the archive',t=>{
 const {snapshot,policy,calls,run}=fixture(t);
 for(const patch of [{pair:[...policy.pair].reverse()},{inventory:'a'.repeat(64)},
  {journalDigest:'b'.repeat(64)},{coordinator:policy.observer},{extra:true}]){
  assert.equal(run({installed:{...policy,...patch}}),'INSTALLED_AUTHORITY_UNCONFIRMED');
 }
 for(const patch of [{quarantined:1},{dispositions:2},{watermark:5100},{controllerHolds:1}]){
  const read=()=>({...snapshot,summary:{...snapshot.summary,...patch}});
  assert.equal(run({read}),patch.controllerHolds?'CONTROLLER_HELD':'ORIGINAL_PAIR_UNCONFIRMED');
 }
 assert.equal(run({read(){throw Error('private journal')}}),'ORIGINAL_PAIR_UNCONFIRMED');
 assert.equal(calls.length,0);
});

test('malformed, substituted or unsigned receipts never establish a split or an archive match',t=>{
 for(const committed of [false,true]){
  const {receipt,run}=fixture(t,committed);
  for(const mutate of [r=>r.policy.inventory='0'.repeat(64),r=>r.recordedAt=6000,r=>r.recordedAt=610,
   r=>r.request.signature='0'.repeat(128),r=>r.request.attestation.fenceSignature='0'.repeat(128),
   r=>r.request.attestation.reviewSignature='0'.repeat(128),r=>r.request.observation.reentryAuthorized=true,
   r=>r.request.observation.evidence='1'.repeat(64),r=>r.extra='private',r=>r.request.extra='private']){
   const altered=structuredClone(receipt);
   mutate(altered);
   assert.match(run({retrieve:()=>altered}),/^(INDEPENDENT_RECEIPT|LOCAL_AND_INDEPENDENT_RECORDS)_UNCONFIRMED$/);
  }
  if(committed)assert.equal(run({retrieve:()=>({...receipt,recordedAt:751})}),'LOCAL_AND_INDEPENDENT_RECORDS_UNCONFIRMED');
 }
});

test('changed controller, slow exchanges and clock regression cannot produce an archive finding',t=>{
 const {run,snapshot}=fixture(t);
 for(const change of [s=>s.ids[1]++,s=>s.summary.controllerHolds++,s=>s.binding.inventory='a'.repeat(64),
  s=>s.summary.dispositions++]){
  let count=0;
  assert.equal(run({read(){
   const s=structuredClone(snapshot);
   if(count++)change(s);
   return s;
  }}),'CONTROLLER_CHANGED_OR_STALE');
 }
 for(const ticks of [[5000,4999],[5000,15000],[5000,5001,5000],[5000,5001,15000]]){
  assert.match(run({clock:()=>ticks.shift()}),/^(INDEPENDENT_RECEIPT_UNCONFIRMED|CONTROLLER_CHANGED_OR_STALE)$/);
 }
});
