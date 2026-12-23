import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {serviceCriteria} from './rc88-service-criteria.mjs';
import {cases86} from './rc86-cases.mjs';

const plan=await serviceCriteria();
const {trials}=plan;
const groups=Object.groupBy(trials,r=>r.field);

test('every test plan links both exact declarations and keeps service verification separate from receipt scope',()=>{
 const inputs=cases86();
 assert.equal(plan.version,'17.5.1.6');
 assert.equal(plan.build,'0.0.25');
 assert.equal(plan.merge.profile,'asm,ltm');
 assert.equal(plan.deploymentEnabled,false);
 assert.equal(trials.length,47);
 assert.equal(new Set(trials.map(r=>r.originalIndex)).size,47);
 assert.equal(new Set(trials.map(r=>r.alternativeIndex)).size,22);
 assert.equal(trials.filter(r=>r.matchingMerge).length,31);
 assert.equal(trials.filter(r=>r.alternativeRemoval).length,18);
 assert.equal(trials.filter(r=>r.flow==='PASS').length,11);
 assert.match(plan.prerequisites.join(' '),/every partial prefix/);
 assert.match(plan.restoration.join(' '),/Repeat baseline traffic/);
 for(const r of trials){
  for(const field of ['original','alternative']){
   const text=inputs[r[field+'Index']].text;
   assert.equal(createHash('sha256').update(text).digest('hex'),r[field+'Digest']);
   assert.ok(text.includes('/Common/198.51.100.91:'+r.listener.port+' '));
   assert.equal(r.listener.protocol,text.includes('/Common/clientssl')?'HTTPS':'HTTP');
   assert.ok(text.includes('/Common/serverssl'));
  }
  assert.equal(r.matchingMerge,r.modules==='asm,ltm');
  assert.equal(r.originalRemoval.modules,r.modules);
  if(r.alternativeRemoval)assert.equal(r.alternativeRemoval.modules,r.modules);
  assert.equal(r.traffic,'NO_EXACT_RECEIPT');
  assert.equal(r.serviceVerified,false);
  assert.equal(r.rollbackVerified,false);
  assert.equal(r.status,'REVIEW');
 }
});

test('monitor and capacity checks distinguish zero timing, unattainable thresholds and priority settings',()=>{
 for(const field of ['interval','timeout']){
  const [row]=groups[field];
  assert.equal(row.original[field],0);
  assert.deepEqual(row.corrected,{interval:5,timeout:16});
  assert.match(row.checks.join(' '),/failed member is offline/);
 }
 const pools=groups['min-active-members'];
 assert.deepEqual(pools.map(r=>r.original.minimum),[3,3,255,256,65535,65536,2147483647,2147483648,4294967295]);
 assert.equal(pools.filter(r=>!r.corrected.priorities.length).length,1);
 for(const r of pools){
  assert.equal(r.corrected.minimum,2);
  if(r.corrected.priorities.length){
   assert.deepEqual(r.corrected.priorities,[10,5]);
   assert.match(r.checks.join(' '),/lower group/);
  }else assert.match(r.checks.join(' '),/do not claim priority fallback/);
 }
});

test('mask controls preserve the rate and direction and flag single-destination limits',()=>{
 for(const side of ['src','dst']){
  const rows=groups['rate-limit-'+side+'-mask'];
  assert.deepEqual(rows.map(r=>r.original.width),[33,64,128,129,255,256,65535,65536,4294967295]);
  for(const r of rows){
   assert.deepEqual(r.corrected,{width:32,rate:100,mode:'object-source-destination'});
   assert.equal(r.flow,'REVIEW');
   assert.equal(r.additionalControl,side==='dst'?'MULTIPLE_DESTINATIONS':null);
   assert.match(r.checks.join(' '),side==='dst'?/cannot prove separation/:/two client addresses/);
  }
 }
});

test('blocking, detection, implicit defaults, learning, TLS and logging retain the intended distinctions',()=>{
 const waf=trials.filter(r=>r.task==='asm/Policy attachment');
 assert.equal(waf.length,18);
 assert.equal(groups.action.length,1);
 assert.equal(groups.action[0].original.action,'disable');
 assert.ok(groups.state.every(x=>x.original.state==='inactive'));
 const explicit=waf.filter(r=>r.corrected.blocking!=='read back');
 assert.equal(explicit.length,16);
 assert.equal(new Set(explicit.map(r=>[r.corrected.blocking,r.corrected.builder,r.corrected.logging,r.listener.protocol].join('/'))).size,16);
 for(const r of waf){
  const details=r.checks.join(' ');
  assert.equal(r.corrected.state,'active');
  assert.equal(r.corrected.action,'enable');
  assert.equal(r.flow,'REVIEW');
  assert.match(details,/both origin logs/);
  assert.match(details,r.corrected.logging?/illegal-request log profile receives/:/No explicit illegal-request/);
  assert.match(details,{
   enabled:/block event and no request at either origin/,
   disabled:/detection only and cannot qualify prevention/,
   'read back':/Determine the effective mode first/
  }[r.corrected.blocking]);
 }
});
