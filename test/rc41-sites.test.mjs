import test from 'node:test';
import assert from 'node:assert/strict';
import {stages,undo} from './rc41-sites.mjs';
import capture from './rc41-sites.json' with {type:'json'};

test('DNS pool membership uses the VE syntax, local prober and two separately monitored endpoints',()=>{
 assert.equal(stages.length,10);
 for(const [i,cmd] of stages.entries()){
  const inverse=undo.at(-i-1);
  assert.ok((cmd+' ').startsWith(inverse.replace(/^delete /,'create ')+' '));
 }
 const pool=stages.find(s=>s.startsWith('create gtm pool a '));
 assert.match(pool,/global-availability alternate-mode none fallback-mode none/);
 assert.match(pool,/east_service \{ member-order 0 \} .*west_service \{ member-order 1 \}/);
 assert.equal(stages.filter(s=>s.includes('devices add {')).length,3);
 assert.equal(stages.filter(s=>s.includes('monitor /Common/qa_tcp')).length,2);
 assert.ok(stages.some(s=>s.includes('product bigip devices add')));
});
test('eight UDP/TCP answers follow the surviving monitored site and fail back',()=>{
 assert.equal(capture.stages,stages.length+4);
 assert.equal(capture.restored,true);
 assert.equal(capture.validated,true);
 assert.equal(capture.proposalVerified,false);
 assert.deepEqual(capture.monitor,[['available','available'],['offline','available'],['available','available']]);
 assert.deepEqual(capture.samples,['44444444','55555555','44444444']);
});
