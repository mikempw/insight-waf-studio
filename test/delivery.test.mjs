import assert from 'node:assert/strict';
import {test} from 'node:test';
import {DatabaseSync} from 'node:sqlite';
import {deliveryLedger} from '../delivery/ledger.mjs';
const receipt='a'.repeat(64);
test('only a live local authorization can dispatch, once, even when Temporal redelivers',async t=>{
 const db=new DatabaseSync(':memory:');t.after(()=>db.close());
 const jobs=deliveryLedger(db,()=>null);
 let count=0,finish;
 const job=jobs.open('deploy',receipt,async()=>{
  count++;
  await new Promise(resolve=>finish=resolve);
  return {status:'RETAINED',receipt};
 });
 await jobs.dispatch('unknown');
 assert.equal(count,0);
 const first=jobs.dispatch(job.id);
 await jobs.dispatch(job.id);
 assert.equal(count,1);
 assert.throws(()=>jobs.reconcile(job.id),/WAIT/);
 finish();await first;
 jobs.release(job.id);
 assert.equal(jobs.reconcile(job.id),'RETAINED');
 assert.equal(jobs.latest().stage,'RETAINED');
 assert.ok(!JSON.stringify(jobs.latest()).includes(receipt));
 assert.equal(jobs.reconcile('other'),'UNKNOWN');
});
test('after a crash, reconcile local receipt phases without replaying an approval',async t=>{
 for(const [action,stage,expected] of [
  ['deploy','REVIEWED','NOT_SENT'],['deploy','DISPATCHING','UNCONFIRMED'],
  ['deploy','RETAINED','RETAINED'],['deploy','RESTORED','RECOVERED_FAILURE'],
  ['rollback','RETAINED','NOT_SENT'],['rollback','RESTORING','UNCONFIRMED'],
  ['rollback','RESTORED','RESTORED'],['rollback',null,'UNCONFIRMED'],['deploy','PREVIOUS','NOT_SENT']
 ]){
  const db=new DatabaseSync(':memory:');t.after(()=>db.close());
  let calls=0;
  const a=deliveryLedger(db,()=>stage);
  const {id}=a.open(action,receipt,()=>{calls++;throw Error('private result')});
  await a.dispatch(id);
  const b=deliveryLedger(db,()=>stage);
  assert.equal(b.queue,a.queue);
  b.recover();
  await b.dispatch(id);
  assert.equal(b.reconcile(id),expected);
  assert.equal(calls,1);
 }
});
test('abandoned queued writes and missing results cannot be reported as successful',async t=>{
 const db=new DatabaseSync(':memory:');t.after(()=>db.close());
 const a=deliveryLedger(db,()=>null);
 const abandoned=a.open('deploy',receipt,()=>assert.fail());
 const b=deliveryLedger(db,()=>null);
 b.recover();
 assert.equal(b.reconcile(abandoned.id),'NOT_SENT');
 await a.dispatch(abandoned.id);
 const invalid=b.open('deploy',receipt,()=>({status:'RETAINED',receipt:'b'.repeat(64)}));
 await b.dispatch(invalid.id);
 assert.equal(b.reconcile(invalid.id),'UNCONFIRMED');
 assert.match(invalid.error.message,/DELIVERY_RESULT/);
});
