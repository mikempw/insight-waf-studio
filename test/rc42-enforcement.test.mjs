import test from 'node:test';
import assert from 'node:assert/strict';
import {checkEnforcement} from './rc42-enforcement.mjs';

// Synthetic counter examples for the checker. No device output or live verdict.
function synthetic(){
 return [
   {phase:'before',dns:8,allowed:3,restricted:3,blocked:1,originGet:6,originBad:0},
   {phase:'staged',dns:8,allowed:3,restricted:3,blocked:1,originGet:6,originBad:0},
   {phase:'enforced',dns:8,allowed:3,restricted:0,blocked:1,originGet:3,originBad:0},
   {phase:'after',dns:8,allowed:3,restricted:3,blocked:1,originGet:6,originBad:0}
 ];
}

test('synthetic counters demonstrate the expected sequence without granting authority',()=>{
 const rows=synthetic();
 for(const row of rows)Object.freeze(row);
 assert.deepEqual(checkEnforcement(Object.freeze(rows)),{
   sample:'MATCHING_ENFORCEMENT',proposalVerified:false,deploymentEnabled:false
 });
});

test('synthetic sequence requires each phase exactly once in capture order',()=>{
 const rows=synthetic();
 const sparse=synthetic();
 delete sparse[1];
 for(const input of [null,{},[],{samples:rows},rows.slice(1),rows.slice(0,3),sparse,
   [...rows,rows[3]],rows.toReversed(),rows.with(1,rows[0]),rows.with(2,null),rows.with(3,[]),
   rows.with(1,rows[3]).with(3,rows[1]),Object.assign(synthetic(),{validated:true})]){
   assert.throws(()=>checkEnforcement(input));
 }
});

test('synthetic partial probes, unexpected origin traffic and missing fields fail at every phase',()=>{
 for(const [i,row] of synthetic().entries()){
   for(const [key,value] of Object.entries(row)){
     const missing={...row};
     delete missing[key];
     assert.throws(()=>checkEnforcement(synthetic().with(i,missing)));
     const changes=key==='phase'?['unknown',null]:[value+1,value-1,0.5,String(value),false,true,null,undefined,NaN,Infinity];
     for(const bad of changes){
       assert.throws(()=>checkEnforcement(synthetic().with(i,{...row,[key]:bad})),new RegExp(key+' for '+row.phase));
     }
   }
   assert.throws(()=>checkEnforcement(synthetic().with(i,{...row,proposalVerified:true})));
 }
});

test('synthetic correlated origin counts cannot conceal early, absent or lingering enforcement',()=>{
 for(const [i,row] of synthetic().entries()){
   const restricted=row.restricted===0?3:0;
   const changed={...row,restricted,originGet:3+restricted};
   assert.throws(()=>checkEnforcement(synthetic().with(i,changed)),/restricted/);
 }
});
