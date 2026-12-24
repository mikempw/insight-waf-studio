import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {createHash} from 'node:crypto';
import {boundRecovery,generatedRecovery} from '../public/rollback-evidence.mjs';

const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),worker);
const base='sys global-settings { hostname transaction.invalid }\n'+
 'ltm node /Common/original { address 192.0.2.10 connection-limit 8 }\n';
const batch=[
 'create cli transaction',
 'create ltm node /Common/second address 192.0.2.20',
 'modify ltm node /Common/original connection-limit 9',
 'modify ltm node /Common/original connection-limit 12',
 'submit cli transaction validate-only'
].join('\n')+'\n';

async function verify(change){
 worker.result=null;
 await worker.onmessage({data:{base,change,mode:7,strict:true,network:'',target:'17.5.1.6'}});
 const tx=structuredClone(worker.result);
 assert.equal(tx.status,'PASS');
 assert.ok(generatedRecovery(tx));
 assert.ok(await boundRecovery(tx,base,change));
 return tx;
}

test('transaction recovery requires every staged operation in reverse journal order',async()=>{
 const original=await verify(batch);
 assert.equal(original.staged_count,3);
 assert.equal(original.generated_rollback.command_count,2);
 assert.deepEqual(original.rollback.steps.map(s=>s.undo_step),[4,3,2]);
 for(const mutation of [
  t=>t.rollback.steps.pop(),
  t=>t.rollback.steps.reverse(),
  t=>t.rollback.steps[0].status='FAILED',
  t=>t.rollback.steps[0].object=t.rollback.steps.at(-1).object,
  t=>t.rollback.steps[1].undo_step=1,
  t=>t.rollback.steps[0].action='delete',
  t=>t.steps[1].status='FAILED',
  t=>t.steps[2].step=5,
  t=>t.staged_count--,
  t=>t.generated_rollback.command_count--,
  t=>t.generated_rollback.residual_objects=['unexpected'],
  t=>t.change_report.rollback.journal='FAIL',
  t=>t.change_report.rollback.gate.verified=false,
  t=>t.change_report.rollback.residual_count=1,
  t=>t.change_report.status='FAIL',
  t=>t.coverage.gap_count++,
  t=>t.coverage.truncated=true,
  t=>t.change_report.coverage_gaps++,
  t=>t.network_objects++,
  t=>t.applied=true
 ]){
  const tx=structuredClone(original);
  mutation(tx);
  assert.equal(generatedRecovery(tx),false,String(mutation));
  assert.equal(await boundRecovery(tx,base,batch),false,String(mutation));
 }
});

test('a rehashed inverse still has to restore the exact net object and action',async()=>{
 const tx=await verify('delete ltm node /Common/original\n');
 assert.equal(tx.rollback.steps[0].action,'recreate');
 for(const [from,to] of [['/Common/original','/Common/other'],['create ','modify ']]){
  const copy=structuredClone(tx);
  copy.generated_rollback.script=copy.generated_rollback.script.replace(from,to);
  copy.change_report.sha256.rollback=createHash('sha256').update(copy.generated_rollback.script).digest('hex');
  assert.equal(await boundRecovery(copy,base,'delete ltm node /Common/original\n'),false);
 }
});

test('reversal accounts for the complete journal when some edits cancel out',async()=>{
 const tx=await verify([
  'modify ltm node /Common/original connection-limit 9',
  'modify ltm node /Common/original connection-limit 8',
  'create ltm node /Common/second address 192.0.2.20'
 ].join('\n'));
 assert.equal(tx.rollback.steps.length,3);
 assert.equal(tx.generated_rollback.command_count,1);
});

test('late replacement of the report cannot preserve a previous input digest',async()=>{
 const tx=await verify(batch);
 const pending=boundRecovery(tx,base,batch);
 tx.change_report=structuredClone(tx.change_report);
 tx.change_report.sha256.baseline='0'.repeat(64);
 assert.equal(await pending,false);
});
