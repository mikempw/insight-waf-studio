import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {profiles,readObservation} from '../scripts/rc91-matrix.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {prepareFull,selectCases} from './ve-corpus.mjs';

const span=(start,n)=>Array.from({length:n},(_,i)=>start+i);
const parts=[
 [3,[27]],[4,[...span(48,8),...span(119,9),...span(134,9)]],
 ['variants',[57,77]],['followup',[57,77]],['tiers',span(4,8)],['dual',[10,39]]
];

test('paired acceptance permits complete modeled teardown but never clears capacity or IPv4 mask risks',async()=>{
 await prepareFull();
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.tx=structuredClone(r)};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 const totals={POOL_PRIORITY_CAPACITY:0,RATE_MASK_SCOPE:0,incomplete:0};
 for(const [part,indices] of parts){
  const record=await readObservation(part);
  const fixtures=selectCases('rc88-full-asm-'+part);
  assert.deepEqual(fixtures,selectCases('rc88-full-apm-'+part));
  for(const [p,modules] of profiles.entries())for(const i of indices){
   const base=modeledBaseline(modules),change=fixtures[i].text;
   const label=[part,p,i].join('/');
   assert.deepEqual(record.reports[p][i],[0,'ACCEPTED'],label);
   const code=change.includes('rate-limit-')?'RATE_MASK_SCOPE':'POOL_PRIORITY_CAPACITY';
   const inspect=async undo=>{
    ctx.tx=null;
    await ctx.onmessage({data:{mode:undo?9:1,base,change,strict:true,network:'',
     target:undo?'17.5.1.6\n'+undo:'17.5.1.6'}});
    const tx=ctx.tx;
    assert.ok(tx&&!tx.applied&&!tx.native_verified&&!tx.error,label);
    return tx;
   };
   const r=await inspect();
   assert.equal(r.status,'PASS',label);
   assert.equal(r.rollback_gate.verified,true,label);
   assert.equal(r.generated_rollback.matches_baseline,true,label);
   assert.equal(r.change_report.decision,'BLOCK',label);
   assert.ok(r.change_report.factors.some(f=>f.code===code&&f.points===80),label);
   const undo=r.generated_rollback.script,steps=undo.trimEnd().split('\n');
   assert.deepEqual(steps.slice().sort(),change.trimEnd().split('\n').map(s=>'delete '+s.split(' {')[0]).sort(),label);
   const full=await inspect(undo);
   assert.equal(full.manual_rollback.matches_baseline,true,label);
   assert.equal(full.rollback_gate.verified,true,label);
   assert.equal(full.change_report.decision,'BLOCK',label);
   totals[code]++;
   for(const [index] of steps.entries()){
    const partial=await inspect(steps.filter((_,j)=>index!==j).join('\n'));
    assert.equal(partial.rollback_gate.verified,false,label);
    assert.equal(partial.manual_rollback.matches_baseline,false,label);
    totals.incomplete++;
   }
  }
 }
 assert.deepEqual(totals,{POOL_PRIORITY_CAPACITY:42,RATE_MASK_SCOPE:40,incomplete:344});
});
