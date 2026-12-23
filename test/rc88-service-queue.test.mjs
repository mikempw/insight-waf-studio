import test from 'node:test';
import assert from 'node:assert/strict';
import {serviceQueue} from './rc88-service-queue.mjs';
import {cases86} from './rc86-cases.mjs';
import {warningExamples} from '../public/verified-alternatives.mjs';

const queue=await serviceQueue();
const {tests}=queue;
const indices=rows=>rows.map(r=>r.alternativeIndex).sort((a,b)=>a-b);

test('47 distinct warnings map to 22 exact service trials without losing original-specific checks',()=>{
 const inputs=cases86();
 const requests=tests.flatMap(t=>t.requests);
 assert.equal(queue.originals,47);
 assert.equal(queue.correctedTests,22);
 assert.equal(requests.length,47);
 assert.equal(new Set(requests.map(r=>r.originalDigest)).size,47);
 assert.equal(new Set(tests.map(t=>t.alternativeDigest)).size,22);
 assert.deepEqual(indices(tests).concat(requests.map(r=>r.originalIndex)).sort((a,b)=>a-b),inputs.map(i=>i.index));
 for(const t of tests){
  assert.equal(t.alternativeDigest,inputs[t.alternativeIndex].sha256);
  const sources=warningExamples(t.task);
  for(const r of t.requests){
   assert.equal(r.originalDigest,inputs[r.originalIndex].sha256);
   assert.ok(sources.some(s=>s.index===r.originalIndex));
   assert.ok(r.checks.length>=3);
  }
 }
 assert.deepEqual(tests.filter(t=>t.requests.length>1).map(t=>[t.alternativeIndex,t.requests.length]),
  [[0,2],[5,8],[14,9],[24,9],[34,2]]);
});

test('Provisioning and application differences cannot disappear into an aggregate pass',()=>{
 assert.equal(queue.deploymentEnabled,false);
 assert.equal(queue.status,'HOLD');
 assert.equal(queue.mergeOnly.profile,'asm,ltm');
 assert.equal(queue.archives.length,14);
 assert.ok(queue.archives.includes('rc42-enforcement'));
 assert.ok(queue.archives.includes('rc41-sites'));
 assert.deepEqual(indices(tests.filter(t=>t.matchingMerge)),[0,3,5,14,24,34]);
 const mixed=tests.filter(t=>!t.matchingMerge);
 assert.equal(mixed.length,16);
 assert.ok(mixed.every(t=>t.modules==='asm,gtm,ltm'));
 assert.equal(new Set(mixed.map(t=>[t.listener.protocol,t.corrected.blocking,t.corrected.builder,t.corrected.logging].join('/'))).size,16);
 assert.deepEqual(indices(tests.filter(t=>!t.alternativeRemoval)),[0,3,5,14,24]);
 assert.deepEqual(indices(tests.filter(t=>t.flow==='PASS')),[0,3,5]);
 for(const row of tests){
  assert.equal(row.status,'HOLD');
  assert.equal(row.traffic,'NO_EXACT_RECEIPT');
  assert.equal(row.requiresLiveTraffic,true);
  assert.equal(row.requiresLiveRestoration,true);
 }
});

test('one additional multi-address rate control is scoped separately from the nine destination-mask reviews',()=>{
 assert.equal(queue.additionalControls,1);
 const [control]=queue.extra;
 assert.equal(control.forAlternative,24);
 assert.equal(control.qualifiesOriginal,false);
 assert.equal(control.status,'SEPARATE_FIXTURE_REQUIRED');
 const linked=tests.find(t=>t.alternativeIndex===control.forAlternative);
 assert.equal(linked.requests.length,9);
 assert.ok(linked.requests.every(r=>r.field==='rate-limit-dst-mask'));
});
