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
