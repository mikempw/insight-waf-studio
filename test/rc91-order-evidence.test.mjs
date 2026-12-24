import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {orderVectors} from './rc91-order-vectors.mjs';
import {orderIndex} from '../scripts/rc91-protocol-index.mjs';
import {replayOrders} from '../scripts/rc91-order-replay.mjs';
import {pairedOrder} from '../public/rc91-tmsh.mjs';

test('linked service evidence is bound to both receipts and exact commands',async()=>{
 const source=readFileSync('test/rc91-ve-order.json','utf8');
 const {module,index}=orderIndex(source);
 assert.equal(module,readFileSync('public/rc91-order-data.mjs','utf8').replaceAll('\r\n','\n'));
 assert.throws(()=>orderIndex(source.replace('01070623','01020036')));
 const vectors=orderVectors();
 for(const {id,commands} of vectors){
  const change=commands.join('\n');
  const record=await pairedOrder(change);
  assert.equal(record.id,id);
  assert.equal(record.validationOnly,true);
  assert.equal(record.status,'HOLD');
  assert.deepEqual(record.observations.map(x=>x.profile),index.profiles);
  for(const key of ['nativeVerified','eligible','rollbackVerified','deploymentEnabled','reentryAuthorized'])assert.equal(record[key],false);
  assert.equal(await pairedOrder(change.replaceAll('qa_vip','qa_other')),null);
  if(record.code){
   assert.equal(record.code,id==='scoped-vlan-first'?'01070623:3':'01020036:3');
   const alternative=await pairedOrder(record.alternative);
   assert.equal(alternative.id,id.split('-')[0]+'-canonical');
   assert.equal(alternative.outcome,'ACCEPTED');
   assert.equal(alternative.rollbackVerified,false);
  }else assert.equal(record.alternative,null);
 }
});

test('paired predictions agree without mistaking legal residuals for standalone restoration',async()=>{
 const {results,pairedObservations}=await replayOrders();
 assert.equal(pairedObservations,40);
 assert.equal(results.filter(r=>r.bucket==='A').length,15);
 assert.equal(results.filter(r=>r.rollback==='MODELED_RESTORATION').length,2);
 assert.equal(results.filter(r=>r.rollback==='RESIDUAL'&&r.bucket==='A').length,5);
 assert.deepEqual(results.filter(r=>r.previous&&r.rollback==='UNSAFE_SEQUENCE').map(r=>r.id),
  ['https-node-first','https-profile-first','scoped-node-first','scoped-profile-first','scoped-vlan-first']);
});
