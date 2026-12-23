// Verify the alternative context independently. A readable declaration in a
// different module set cannot clear an original readback or rollback hold.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {replayBase} from './rc30-coverage.mjs';
import hidden from './rc46-hidden.json' with {type:'json'};
import filter from './rc46-filter.json' with {type:'json'};
import observations from './rc46-recovery.json' with {type:'json'};

export async function visibilityControls(cases,inputs,worker){
 const results=[];
 for(const [id,kind] of hidden){
  const [version,build,modules,sha]=id.split('/');
  const original=cases.get(id);
  const change=inputs.get(id);
  assert.equal(createHash('sha256').update(change).digest('hex'),sha);
  assert.equal(original.hiddenNamespace,kind);
  assert.deepEqual([original.version,original.build,original.modules],[version,build,modules]);
  assert.deepEqual([original.status,original.verdict,original.rollback],['ACCEPTED','REVIEW',0]);
  assert.equal(original.nativeRecovery,undefined);
  const control=original.recoveryControl;
  assert.notEqual(control.modules,modules);
  const key=[version,build,control.modules,sha].join('/');
  if(kind==='apm url-filter'){
   assert.deepEqual(filter,[[key,1]]);
   assert.equal(control.reference,'RC.46 URL filter');
   assert.equal(control.externalObjects,1);
  }else{
   const target=cases.get(key);
   assert.equal(inputs.get(key),change);
   assert.deepEqual([target.version,target.build,target.modules],[version,build,control.modules]);
   assert.equal(target.sources[0][1],control.reference);
   assert.equal(target.status,'ACCEPTED');
   const {method,objects}=target.nativeRecovery;
   assert.equal(method,'live');
   assert.ok(observations.some(([k,m,n])=>k===key&&m===method&&n===objects));
   if(kind==='apm aaa ldap'){
    assert.ok(change.includes('@EPHEMERAL@'));
    assert.equal(target.verdict,'REVIEW');
    assert.equal(target.rollback,0);
    continue;
   }
   assert.equal(target.verdict,'PASS');
   assert.equal(target.rollback,1);
  }
  assert.doesNotMatch(change,/password|private-key|@EPHEMERAL@/i);
  async function check(context,undo){
   worker.result=null;
   await worker.onmessage({data:{mode:undo?9:1,strict:true,base:replayBase(context),network:'',change,
    target:undo?version+'\n'+undo:version}});
   const r=worker.result;
   assert.equal(r.native_verified,false);
   return r;
  }
  const generated=await check(key);
  assert.equal(generated.status,'PASS',key);
  assert.equal(generated.rollback_gate.verified,true);
  assert.equal(generated.generated_rollback.matches_baseline,true);
  const undo=generated.generated_rollback.script;
  // Never publish arbitrary tool output. Only the names in the lab fixtures
  // are needed for the separate control's inverse.
  const expected=change.trimEnd().split('\n').map(line=>{
   const header=line.split(' {')[0];
   assert.match(header,/^[a-z0-9 -]+ \/Common\/[a-zA-Z0-9_.-]+$/);
   return 'delete '+header;
  });
  assert.deepEqual(undo.trimEnd().split('\n').sort(),expected.sort());
  const replay=await check(key,undo);
  assert.equal(replay.status,'PASS',key);
  assert.equal(replay.rollback_gate.verified,true);
  assert.equal(replay.manual_rollback.matches_baseline,true);
  const held=await check(id,undo);
  assert.equal(held.status,'REVIEW',id);
  assert.equal(held.rollback_gate.verified,false);
  results.push([control,undo,{change,original:replayBase(id),provisioned:replayBase(key)}]);
 }
 assert.equal(results.length,16);
 for(const [control,undo,example] of results)Object.assign(control,{modeledRollback:true,undo,example});
}
