// Recorded observations only. Neither test invokes a guest or reads a policy export.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {hash} from '../lib/live-verify.mjs';
import {asm34} from './rc34-asm.mjs';
import {wafScope} from './attended-waf.mjs';
import {explicitScope,explicitCreate,explicitDelete} from './attended-waf-explicit.mjs';

const pair=['first','second'].map(id=>JSON.parse(readFileSync(
 new URL('../evidence/waf-lifecycle-'+id+'.json',import.meta.url),'utf8')));
const expected={
 result:'OBSERVED',status:'OBSERVED',cleanup:true,productionApproved:false,deploymentEnabled:false,
 version:'17.5.1.6',build:'0.0.25',modules:'asm,ltm',scope:wafScope,fixtures:[32,44,'create',32],
 proposals:[0,12].map(i=>hash(asm34[i].text)),
 blockingModes:['enabled','enabled','disabled','enabled'],
 events:['VERIFIED 32','READBACK enabled','RESTORED 32',
  'VERIFIED 44','MISMATCH disabled enabled','RESTORED 44',
  'VERIFIED create','READBACK disabled','RESTORED create',
  'VERIFIED 32','READBACK enabled','RESTORED 32'],
 inPlaceEdit:false,policyContentVerified:false,trafficVerified:false,explicitScope,
 detachedCreate:hash(explicitCreate),detachedDelete:hash(explicitDelete),exportModeCompared:true,
 rejectedForDeployment:{fixture:44,requested:'disabled',observed:'enabled'}
};

function checkPair(rows){
 assert.equal(rows.length,2);
 const identities=rows.map(({slot,disposableCopy,started,finished,grantDigest,revision,...observation},i)=>{
  assert.ok(slot===i+1&&disposableCopy===(i===1));
  assert.ok(Number.isSafeInteger(started)&&Number.isSafeInteger(finished)&&started>0&&started<finished);
  assert.ok(typeof grantDigest==='string'&&/^[a-f0-9]{64}$/.test(grantDigest));
  assert.ok(typeof revision==='string'&&/^[a-f0-9]{40}$/.test(revision));
  // Compare the entire allowlist without printing unexpected fields or their values.
  assert.ok(same(observation,expected),'Unexpected WAF lifecycle metadata');
  return [slot,disposableCopy,started,finished,grantDigest,revision];
 });
 assert.ok(rows[0].finished<rows[1].started&&rows[0].grantDigest!==rows[1].grantDigest);
 // Pin the two historical runs together so exchanging otherwise valid grants also fails.
 assert.equal(hash(JSON.stringify(identities)),'32fb32bf345317ef8aba2a2ae038049835658c644a48c8f8a29a91d6f7b4a728');
}

test('recorded first VE and disposable second VE copy agree on exported modes, negative control and restoration',()=>{
 checkPair(pair);
});

test('synthetic replay, overlap, target substitution and grant exchange invalidate the recorded pair',()=>{
 for(const mutate of [
  (a,b)=>b.grantDigest=a.grantDigest,(a,b)=>b.started=a.finished,
  (a,b)=>b.finished=b.started,(a,b)=>b.slot=1,(a,b)=>b.disposableCopy=false,
  (a,b)=>{[a.grantDigest,b.grantDigest]=[b.grantDigest,a.grantDigest]}
 ]){
  const copy=structuredClone(pair);
  mutate(...copy);
  assert.throws(()=>checkPair(copy),assert.AssertionError);
 }
});

test('synthetic metadata cannot hide the merge mismatch, skip an inverse, or expand verification claims',()=>{
 for(const mutate of [
  r=>delete r.exportModeCompared,r=>r.blockingModes[1]='disabled',
  r=>r.events[4]='READBACK disabled',r=>delete r.rejectedForDeployment,
  r=>r.rejectedForDeployment.observed='disabled',r=>r.events.pop(),r=>r.cleanup=false,
  r=>r.proposals.reverse(),r=>r.detachedDelete=r.detachedCreate,r=>r.extra=true,
  ...['policyContentVerified','trafficVerified','inPlaceEdit','deploymentEnabled','productionApproved']
   .map(key=>r=>r[key]=true)
 ]){
  const copy=structuredClone(pair);
  copy.forEach(mutate);
  assert.throws(()=>checkPair(copy),assert.AssertionError);
 }
});
