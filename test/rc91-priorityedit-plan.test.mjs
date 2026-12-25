import test from 'node:test';
import assert from 'node:assert/strict';
import {hash,read} from './rc91-transaction-replay.mjs';
import {priorityeditIndex} from '../scripts/rc91-protocol-index.mjs';
import {priorityPredictions} from '../scripts/rc91-priorityedit-replay.mjs';

test('Priority service forecasts preserve the blind predictions and separate current holds from device refusal',async()=>{
 const raw=read('test/rc91-priorityedit-plan.json');
 assert.equal(hash(raw),'a1d877a54a55a17a792f6b6a797395f6dfe9c386360cd11c828c784745a7ef3b');
 const frozen=JSON.parse(raw);
 const receipt=read('test/rc91-ve-priorityedit.json');
 const {index,module}=priorityeditIndex(receipt);
 assert.equal(module,read('public/rc91-priorityedit-data.mjs'));
 assert.throws(()=>priorityeditIndex(receipt+' '));
 const current=await priorityPredictions();
 assert.equal(current.baseline,frozen.baseline);
 assert.equal(current.target,frozen.target);
 assert.equal(current.rows.length,56);
 let withheld=0;
 for(const [i,row] of current.rows.entries()){
  const {id,proposal,inventory,batch,edit,inverse}=row,old=frozen.rows[i];
  assert.deepEqual([id,proposal,inventory,inverse],[old.id,old.proposal,old.inventory,old.inverse]);
  const [label,,bucket]=index.rows[proposal];
  assert.equal(label,id);
  if(old.batch.forecast==='UNKNOWN')withheld++;
  else assert.equal(bucket,'A');
  const repaired=id.endsWith('-fixed-monitor');
  const expected=repaired?'RESTORED_ONLY':bucket==='A'?'ACCEPTANCE_POSSIBLE':'REJECTION_RISK';
  for(const report of [batch,edit].filter(Boolean)){
   assert.equal(report.forecast,expected,id);
   assert.equal(report.status==='PASS',bucket==='A'&&!repaired,id);
  }
  if(inverse)assert.equal(inverse.verified,id.endsWith('-inverse'));
 }
 assert.equal(withheld,20);
});
