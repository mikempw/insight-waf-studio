// Rehearse the newly modeled passes against the frozen paired captures.
// No credential templates or live device operations are allowed here.
import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {acceptedUndo,checkAccepted,start} from '../scripts/rc91-review-baseline.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';

test('every newly accepted profile has an exact replay and rejects every omitted removal',async t=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 await prepareFull();
 const unique=new Set();
 let restored=0,omissions=0;
 const risk={},unserved=new Set();
 for(const {part} of start.results){
  if(!Object.hasOwn(acceptedUndo,part))continue;
  const entries=selectCases('rc88-full-asm-'+part);
  for(const [key,[proposal,,mask]] of Object.entries(acceptedUndo[part])){
   const index=Number(key),{text:change,sha256}=entries[index];
   assert.equal(proposal,sha256);
   assert.ok(!change.includes('@EPHEMERAL@'));
   assert.ok(!unique.has(proposal));
   unique.add(proposal);
   for(const [p,modules] of start.profiles.entries()){
    if(!(mask&(1<<p)))continue;
    const base=modeledBaseline(modules),version='17.5.1.6';
    const run=async undo=>{
     ctx.result=null;
     await ctx.onmessage({data:{mode:undo===undefined?1:9,strict:true,network:'',base,change,
      target:undo===undefined?version:version+'\n'+undo}});
     return structuredClone(ctx.result);
    };
    const tx=await run();
    checkAccepted(part,index,p,tx);
    const label=part+' #'+index+' '+modules;
    assert.ok(await boundMergeRecovery(tx,base,change),label);
    const record=await recordedMerge(base,change,modules,version,tx);
    assert.ok(record.match&&!record.eligible&&!record.comparison.nativeVerified,label);
    const {decision,factors}=tx.change_report;
    risk[decision]=(risk[decision]??0)+1;
    if(decision==='BLOCK'){
     assert.deepEqual(factors.map(f=>f.code),['NO_BACKEND','UNTESTED']);
     unserved.add(proposal);
    }
    const script=tx.generated_rollback.script;
    const check=await run(script);
    assert.equal(check.status,'PASS',label);
    assert.equal(check.manual_rollback.matches_baseline,true,label);
    assert.equal(check.rollback_gate.verified,true,label);
    assert.equal(check.native_verified,false);
    restored++;
    const steps=script.trimEnd().split('\n');
    for(const [i,line] of steps.entries()){
     assert.match(line,/^delete /);
     const missing=await run(steps.filter((_,j)=>i!==j).join('\n')+'\n');
     assert.notEqual(missing.status,'PASS',label+' missing '+i);
     assert.notEqual(missing.rollback_gate?.verified,true,label);
     omissions++;
    }
    assert.ok(!await boundMergeRecovery(tx,base,change+' '));
    tx.generated_rollback.script+=' ';
    assert.throws(()=>checkAccepted(part,index,p,tx),assert.AssertionError);
    assert.ok(!await boundMergeRecovery(tx,base,change));
   }
  }
 }
 t.diagnostic(JSON.stringify({proposals:unique.size,restored,omissions}));
 assert.deepEqual(risk,{BLOCK:53,REVIEW:244,READY_FOR_REVIEW:162});
 assert.equal(unserved.size,35);
 assert.deepEqual([unique.size,restored,omissions],[273,459,2183]);
});
