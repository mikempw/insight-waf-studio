import {test} from 'node:test';
import assert from 'node:assert/strict';
import {transition,assessPairedRun} from './rc94-continuity.mjs';
import runs from './rc94-ve-handoffs.json' with {type:'json'};

test('continuity requires every new request and an uninterrupted established socket',()=>{
 const line='B'.repeat(120)+' '+'B'.repeat(122)+' 1';
 assert.equal(transition(line).uninterrupted,true);
 for(const text of [line.slice(1),line+'\n',line+' garbage','',line.slice(0,-1)+'2'])assert.throws(()=>transition(text));
 for(const text of ['A'+line.slice(1),'X'+line.slice(1),line.slice(0,-1)+'0',line.replace(' B',' X')])
  assert.equal(transition(text).uninterrupted,false);
});
test('recorded service recovery does not certify HA deployment',()=>{
 assert.deepEqual(runs.map(r=>r.name),['planned','mirrored','automatic','aligned','takeover']);
 assert.deepEqual(runs.map(r=>assessPairedRun(r).newFailures),[1,1,6,1,6]);
 assert.deepEqual(runs.map(r=>assessPairedRun(r).established),[false,false,false,true,false]);
 for(const i of [2,4])assert.ok(assessPairedRun(runs[i]).problems.includes('ELECTION_UNSETTLED'));
 for(const i of [3,4]){
  assert.throws(()=>assessPairedRun({...runs[i],connectedChannels:3}));
  assert.throws(()=>assessPairedRun({...runs[i],tmmCount:6}));
 }
 for(const r of runs){
  const result=assessPairedRun(r);
  assert.equal(result.serviceRecovered,true);
  assert.equal(result.deploymentEnabled,false);
  for(const item of ['before','changed','switched','restored']){
   const bad=structuredClone(r);
   bad.verified[item].responses='A'.repeat(15);
   assert.throws(()=>assessPairedRun(bad));
  }
  assert.throws(()=>assessPairedRun({...r,localConfigurationRestored:false}));
 }
});

test('unmirrored handoff warns, misconfigured or failed mirroring blocks',()=>{
 const [plain,bad,automatic,aligned,takeover]=runs.map(r=>assessPairedRun(r));
 assert.deepEqual([plain.status,plain.mirroring,plain.problems],['WARNING','OFF',[]]);
 assert.deepEqual(plain.warnings,['TRANSIENT_REQUEST_FAILURES','UNMIRRORED_CONNECTION_LOST']);
 for(const r of [bad,automatic])assert.ok(r.problems.includes('MIRROR_CHANNELS_UNAVAILABLE'));
 assert.deepEqual([aligned.status,aligned.mirroring,aligned.established],['WARNING','CONNECTED',true]);
 assert.deepEqual(aligned.warnings,['TRANSIENT_REQUEST_FAILURES']);
 assert.equal(aligned.uninterrupted,false);
 assert.deepEqual(takeover.problems,['CONNECTION_INTERRUPTED','ELECTION_UNSETTLED']);
 assert.ok(runs.every(r=>!assessPairedRun(r).deploymentEnabled));
});

test('explicit service requirements can tighten qualification and never excuse a wrong backend',()=>{
 const [plain,,,aligned]=runs;
 assert.ok(assessPairedRun(plain,{requireSessionContinuity:true}).problems.includes('MIRRORING_REQUIRED'));
 assert.deepEqual(assessPairedRun(aligned,{maxFailedRequests:0}).problems,['REQUEST_BUDGET_EXCEEDED']);
 assert.equal(assessPairedRun(aligned,{maxFailedRequests:1,requireSessionContinuity:true}).status,'WARNING');
 for(const k of ['fresh','existing']){
  const result=assessPairedRun({...plain,[k]:plain[k].replace('B','A')},{maxFailedRequests:10});
  assert.ok(result.problems.includes('WRONG_BACKEND'));
 }
 for(const fresh of ['X'.repeat(120),'B'.repeat(119)+'X'])
  assert.ok(assessPairedRun({...plain,fresh}).problems.includes('REQUESTS_NOT_RECOVERED'));
 for(const policy of [null,{unknown:true},{requireSessionContinuity:'no'},...[120,NaN,null,-1,0.5].map(maxFailedRequests=>({maxFailedRequests}))])
  assert.throws(()=>assessPairedRun(plain,policy));
});
