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

test('two-node outage converged before planned recovery on the other device',()=>{
 const phases=live.ha.phases;
 assert.deepEqual(phases.map(x=>x.phase),['empty','before','changed','failback','switched','restored','clean']);
 const [empty,before,changed,failback,switched,restored,clean]=phases;
 for(const [i,p] of phases.entries()){
  assert.equal(p.matched,true);
  assert.equal(p.deploymentEnabled,false);
  assert.deepEqual(p.roles,i<4?['standby','active']:['active','standby']);
  assert.equal(p.local.length,2);
 }
 assert.deepEqual(empty.local,clean.local);
 assert.notEqual(before.digest,changed.digest);
 assert.deepEqual(before.local,restored.local);
 for(const p of [before,restored])assert.equal(p.samples,'A'.repeat(16));
 for(const p of [changed,failback,switched]){
  assert.equal(p.samples,'B'.repeat(16));
  assert.deepEqual(p.local,changed.local);
 }
});

test('actual killed controller retains a hold after separate lab recovery',()=>{
 assert.equal(live.crash.result,'HOLD');
 const [r]=live.crash.rows;
 assert.equal(r.scenario,'crash');
 assert.equal(r.result,'QUARANTINED');
 assert.equal(r.deploymentEnabled,false);
 assert.equal(r.restored,true);
 assert.deepEqual(r.events,['APPROVED','STARTED','APPLYING','QUARANTINED']);
 assert.deepEqual(r.samples,{baseline:'A'.repeat(16),changed:'B'.repeat(16),restored:'A'.repeat(16)});
});
