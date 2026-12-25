import test from 'node:test';
import assert from 'node:assert/strict';
import {orderIndex} from '../scripts/rc91-profile-order-index.mjs';
import {orderVectors} from '../public/rc91-profile-orders.mjs';
import {faststackDraft,faststackEvidence,faststackForText} from '../public/rc91-faststack-builder.mjs';
import {pairedFaststack} from '../public/rc91-faststack-evidence.mjs';
import {labBase} from '../public/rc91-tmsh.mjs';
import {hash} from './rc91-transaction-replay.mjs';
import data from '../public/rc91-profile-order-data.mjs';

test('every distinct setting choice reproduces its own paired outcome and explicit repair',async()=>{
 assert.deepEqual(await orderIndex(),data);
 assert.equal(orderVectors.length,208);
 assert.equal(new Set(orderVectors.map(r=>r.id)).size,208);
 assert.equal(new Set(orderVectors.map(r=>r.commands.join('\n'))).size,208);
 const seen=new Set();
 for(const row of orderVectors){
  const draft=faststackDraft(row.id);
  assert.equal(faststackForText(draft.text),draft);
  assert.ok(!seen.has([row.order,row.label].join(':')));
  seen.add([row.order,row.label].join(':'));
  const observed=await pairedFaststack(draft.text);
  assert.equal(observed.id,row.id);
  assert.equal(observed.validationOnly,true);
  assert.ok(!observed.nativeVerified&&!observed.eligible&&!observed.deploymentEnabled&&!observed.rollbackVerified);
  const rec=await faststackEvidence(labBase,draft.text);
  assert.equal(rec.code,observed.code);
  assert.equal(rec.status,observed.status);
  assert.equal(observed.proposalSha256,hash(draft.text));
  if(rec.bucket==='A'){
   assert.equal(rec.comparison,null);
   assert.equal(rec.trafficReview,false);
  }else{
   assert.equal(rec.bucket,'R');
   const explicit=faststackForText(rec.comparison.text);
   assert.equal(explicit.order,draft.order);
   assert.equal(explicit.form,'all');
   const fixed=await faststackEvidence(labBase,explicit.text);
   assert.equal(fixed.bucket,'A');
   assert.equal(fixed.comparison,null);
  }
  assert.equal(await faststackEvidence(labBase+'\n',draft.text),null);
  for(const text of [draft.text+' ',draft.text.replaceAll('qa_ctl','my_app'),draft.text.replace('186:443','186:8443')]){
   assert.equal(await pairedFaststack(text),null);
   assert.equal(faststackForText(text),null);
  }
 }
});

test('order data cannot supply unrelated evidence, even using a valid proposal hash',async()=>{
 const draft=faststackDraft(orderVectors[0].id),key=hash(draft.text);
 const prior=data.rows[key];
 try{
  data.rows[key]=data.rows[hash(orderVectors[1].commands.join('\n'))];
  assert.equal(await pairedFaststack(draft.text),null);
  assert.equal(await faststackEvidence(labBase,draft.text),null);
 }finally{data.rows[key]=prior}
 assert.equal((await pairedFaststack(draft.text)).id,draft.id);
});
