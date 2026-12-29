// Exercise the 41 original gaps locally. TMSH generation and review are
// separate from the receipts for exact commands on the two appliances.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {comparisonFor} from '../public/task-comparison.mjs';
import {extendedOperation,extendedQualified} from '../public/extended-operations.mjs';
import {exerciseOperation} from '../public/operation-exercise.mjs';
import {examples as a} from '../public/operation-examples-a.mjs';
import {examples as b} from '../public/operation-examples-b.mjs';

const rows=readFileSync(new URL('../VE-BACKLOG-106.md',import.meta.url),'utf8')
 .split('\n').map(line=>line.split('|').map(x=>x.trim()))
 .filter(([,n,,,type])=>/^\d+$/.test(n)&&['P','C'].includes(type))
 .map(([,id,module,task,type])=>({id:Number(id),module,task,type}));
test('1.07 exercises the entire fixed VE backlog without alias or hardware inflation',()=>{
 assert.equal(rows.length,41);
 assert.equal(new Set(rows.map(r=>r.id)).size,41);
 assert.equal(new Set(rows.map(r=>r.module+'/'+r.task)).size,41);
 assert.equal(rows.filter(r=>r.type==='P').length,18);
 assert.equal(rows.filter(r=>r.type==='C').length,23);
});
for(const {module,task,type,id} of rows){
 test('Local only, row '+id+' '+module+' / '+task,()=>{
  let result;
  if(type==='P'){
   const op=extendedOperation(module,task);
   const matches=[...a,...b].filter(row=>row.module===module&&row.task===task);
   assert.equal(matches.length,1);
   const [{before,after}]=matches;
   const {object,value,address}=op;
   const input={module,task,object,value,address};
   result=exerciseOperation(input,before,after);
   assert.equal(result.matched,true);
   assert.equal(result.controls.duplicateRefused,true);
   assert.equal(result.controls.unchangedRefused,true);
   assert.ok(['HOLD','MATCH'].includes(result.status));
   if(result.status==='HOLD')assert.deepEqual(result.inverse,[]);
   else assert.equal(result.inverse.length,result.commands.length);
  }else{
   const spec=comparisonFor(module,task);
   result=spec.review(structuredClone(spec.example));
   assert.equal(result.status,[49,50].includes(id)?'BLOCK':'REVIEW');
   assert.throws(()=>spec.review({}));
   assert.equal(result.blockers.length>0,result.status==='BLOCK');
  }
  for(const field of ['nativeVerified','rollbackVerified','productionApproved','deploymentEnabled'])
   assert.equal(result[field],false,field);
  assert.equal(extendedQualified(module,task),false);
 });
}
