import assert from 'node:assert/strict';
import test from 'node:test';
import {read,hash} from './rc91-transaction-replay.mjs';
import {availabilityAudit} from '../scripts/rc91-availability-audit.mjs';
import {availabilityIndex} from '../scripts/rc91-protocol-index.mjs';
import {priorityPredictions} from '../scripts/rc91-priorityedit-replay.mjs';

test('Availability forecasts compare known decisions with the original 52 abstentions',async()=>{
 const raw=read('test/rc91-availability-plan.json');
 assert.equal(hash(raw),'18a0fcaaa060a241b68f7f760453a8d14078706de99d2fd01036ab762185fcfb');
 const old=JSON.parse(raw);
 const current=await priorityPredictions(false,true);
 assert.equal(current.target,old.target);
 assert.equal(current.baseline,old.baseline);
 const receipt=read('test/rc91-ve-availability.json');
 const {index,module}=availabilityIndex(receipt);
 assert.equal(module,read('public/rc91-availability-data.mjs'));
 assert.throws(()=>availabilityIndex(receipt.replace('9:SYNTAX','9:ERROR')));
 assert.equal(current.rows.length,52);
 const counts={A:0,R:0,'?':0};
 for(const [i,{id,proposal,inventory,batch,edit,inverse}] of current.rows.entries()){
  const original=old.rows[i];
  assert.deepEqual([id,proposal,inventory],[original.id,original.proposal,original.inventory]);
  assert.equal(original.batch.forecast,'UNKNOWN');
  const [label,,bucket]=index.rows[proposal];
  counts[bucket]++;
  assert.equal(label,id);
  for(const check of [batch,edit].filter(Boolean)){
   assert.equal(check.status,bucket==='A'?'PASS':'FAIL',id);
   assert.equal(check.forecast,bucket==='A'?'ACCEPTANCE_POSSIBLE':'REJECTION_RISK',id);
  }
  if(inverse)assert.equal(inverse.verified,id.endsWith('-inverse'),id);
 }
 assert.deepEqual(counts,{A:32,R:4,'?':16});
});
test('Capacity and restoration are independent of paired batch acceptance',async()=>{
 assert.deepEqual(await availabilityAudit(),{edits:30,incorrectUndo:4,noCandidates:6,shifted:20,omissions:8});
});
