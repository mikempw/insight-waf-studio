import test from 'node:test';
import assert from 'node:assert/strict';
import {auditCorrections,fixReceipt} from '../scripts/rc91-warning-recovery.mjs';
import {verifyMaintenance} from './rc91-maintenance.mjs';
import {recordedRun} from '../scripts/rc91-held-results.mjs';
import {heldPlan} from './rc91-held-repeat.mjs';

test('warning corrections retain both receipts, explicit undo and separate simulated service checks',async()=>{
 const result=await auditCorrections(process.env.RC91_NATIVE_REPLAY==='1');
 const {rows,...summary}=result;
 assert.deepEqual(summary,{source:'recorded',finished:fixReceipt().finished,status:'HOLD',
  proposals:26,distinct:19,accepted:52,modeledRollback:38,omissionsBlocked:238,
  committedRollbackVerified:false,liveTrafficVerified:false,deploymentEnabled:false});
 assert.equal(new Set(rows.map(r=>r.original)).size,26);
 assert.deepEqual(rows.map(r=>r.corrected),await heldPlan('postfixes'));
 for(const row of rows){
  assert.notEqual(row.original,row.corrected);
  assert.deepEqual(row.sides.map(s=>s.modules),['asm,ltm','apm,ltm']);
  for(const s of row.sides){
   assert.equal(s.mcpd,'ACCEPTED');
   if(row.warning==='MONITOR_WARNING'){
    assert.ok(s.modeledRollback&&s.omissionsBlocked>=5&&/^[a-f0-9]{64}$/.test(s.inverse));
    assert.deepEqual([s.status,s.decision,s.path,s.after],['PASS','READY_FOR_REVIEW','CHANGED','POOL']);
   }else{
    assert.equal(row.warning,'APM_LOG_WARNING');
    assert.ok(!s.modeledRollback&&!s.inverse&&s.omissionsBlocked===0);
    assert.deepEqual([s.status,s.decision,s.path],['REVIEW','BLOCK','INDETERMINATE']);
   }
  }
 }
 assert.doesNotMatch(JSON.stringify(result),/\/Common\/|password|private.?key/i);
});
test('correction receipts reject substituted scopes, truncated streams, unknown codes and rollback claims',async()=>{
 const receipt=fixReceipt();
 const original=recordedRun();
 for(const patch of [{repeat:original.repeat},{purpose:'postheld'},{rollbackVerified:true},
  {repeat:{...receipt.repeat,order:original.repeat.order}},
  {repeat:{...receipt.repeat,inputs:original.repeat.inputs}},
  {repeat:{...receipt.repeat,streams:['A'.repeat(25),'A'.repeat(26)]}},
  {repeat:{...receipt.repeat,streams:['A'.repeat(26),'A'.repeat(25)+'?']}}])
   assert.throws(()=>verifyMaintenance({...receipt,...patch},'postfixes'));
 assert.throws(()=>verifyMaintenance(receipt,'postheld'));
 await assert.rejects(heldPlan('other'));
});
