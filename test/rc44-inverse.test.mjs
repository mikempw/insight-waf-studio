import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {runInNewContext} from 'node:vm';
import {replayBase} from './rc30-coverage.mjs';
import {fixtures} from './rc46-lab.mjs';
import {teardown} from './qualification-recovery.mjs';

test('every omitted inverse step blocks recovery for native-accepted review fixtures',async t=>{
 const cases=new Map();
 for(const {id,text:change,undo:recorded} of await fixtures()){
   // The pinned live exercise also covers isolated application services,
   // empty sync-only groups and partitions outside the structural parser.
   const undo=teardown(change)??recorded?.join('\n');
   if(undo)cases.set(id,{change,steps:undo.split('\n')});
 }
 assert.equal(cases.size,435);
 const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
 runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),worker);
 let empty=0,partial=0;
 for(const [id,{change,steps}] of cases){
  for(const [index,command] of steps.entries()){
   const context=id+' omitted '+command;
   const inverse=steps.filter((_,i)=>i!==index).join('\n');
   worker.result=null;
   await worker.onmessage({data:{mode:9,strict:true,change,network:'',
    base:replayBase(id),
    target:id.split('/')[0]+'\n'+inverse}});
   const r=worker.result;
   assert.equal(r.native_verified,false,context);
   assert.equal(r.rollback_gate.source,'supplied',context);
   assert.equal(r.rollback_gate.required,true,context);
   assert.equal(r.rollback_gate.status,'BLOCKED',context);
   assert.equal(r.rollback_gate.verified,false,context);
   assert.equal(r.generated_rollback.status,'NOT_RUN',context);
   if(!inverse){
    empty++;
    assert.equal(r.status,'ERROR',context);
    assert.equal(r.manual_rollback.status,'ERROR',context);
   }else{
    partial++;
    assert.equal(r.status,'FAIL',context);
    assert.equal(r.manual_rollback.status,'FAIL',context);
    assert.equal(r.manual_rollback.matches_baseline,false,context);
    assert.ok(r.manual_rollback.residual_objects.includes(command.slice(7)),context);
    assert.ok(r.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'),context);
   }
  }
 }
 assert.equal(empty,72);
 assert.equal(partial,2258);
 t.diagnostic(empty+' empty inverses, '+partial+' incomplete inverses');
});
