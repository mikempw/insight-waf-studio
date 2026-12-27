import test from 'node:test';
import assert from 'node:assert/strict';
import {qualifyMatrix} from '../scripts/qualification-matrix.mjs';

test('paired VE validation keeps duplicated inputs and unresolved reviews out of pass counts', async()=>{
 const totals=await qualifyMatrix(false);
 assert.equal(totals.mode,'verify-merge');
 assert.equal(totals.rollbackVerified,false);
 assert.equal(totals.deploymentEnabled,false);
 assert.equal(Object.keys(totals.parts).length,10);
 assert.equal(totals.checksPerVE,1123);
 assert.equal(totals.distinctPerVE,1006);
 assert.equal(totals.repeatsPerVE,117);
 assert.deepEqual(totals.unique,[
  {modules:'asm,ltm',rejectedFail:396,acceptedPass:62,acceptedReview:548},
  {modules:'apm,ltm',rejectedFail:396,acceptedPass:14,acceptedReview:596}
 ]);
 assert.deepEqual(totals.outcomes,['asm,ltm','apm,ltm'].map(modules=>({
  modules,counts:{ACCEPTED:610,MCPD_REJECTED:297,SYNTAX_REJECTED:96,INPUT_REJECTED:3}
 })));
 for(const [index,row] of totals.unique.entries()){
  assert.equal(row.rejectedFail+row.acceptedPass+row.acceptedReview,totals.distinctPerVE);
  const parts=Object.values(totals.parts).map(pair=>pair[index]);
  assert.ok(parts.every(p=>p.modules===row.modules&&p.strictFail===p.rejected&&
   p.strictPass+p.strictReview===p.accepted&&p.acceptedWithoutStrictPass===p.strictReview));
  assert.equal(parts.reduce((n,p)=>n+p.observations,0),totals.checksPerVE);
 }
});
