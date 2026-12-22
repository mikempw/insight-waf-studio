import {test} from 'node:test';
import assert from 'node:assert/strict';
import live from './rc52-live.json' with {type:'json'};

test('retained fault and positive controls on the journal-bound session',()=>{
 assert.deepEqual(live.sessions.map(s=>s.scenario),['staged','submit','normal']);
 for(const s of live.sessions){
  const good=s.scenario==='normal';
  assert.equal(s.version,'17.5.1.6');
  assert.equal(s.build,'0.0.25');
  assert.equal(s.modules,'asm,ltm');
  assert.equal(s.approval,'fixture-only');
  assert.equal(s.deploymentEnabled,false);
  assert.equal(s.restored,true);
  assert.equal(s.result,good?'REHEARSED':'RECOVERED_FAILURE');
  assert.equal(s.samples.baseline,'A'.repeat(16));
  assert.equal(s.samples.changed,good?'B'.repeat(16):undefined);
  assert.equal(s.samples.restored,s.samples.baseline);
  assert.deepEqual(s.events,['APPROVED','STARTED','APPLYING',
    ...(s.scenario==='staged'?[]:['APPLIED']),...(good?['PROBED']:[]),
    'RESTORING','RESTORED',good?'VERIFIED':'RECOVERED_FAILURE']);
 }
});
