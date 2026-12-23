import test from 'node:test';
import assert from 'node:assert/strict';
import {transactionEvidence} from './rc72-evidence.mjs';
import {boundRecovery} from '../public/rollback-evidence.mjs';

test('bind exact baseline, proposal and inverse bytes before offering a rollback',async()=>{
 const base='# Original caf?\r\n',batch='create ltm node /Common/a address 192.0.2.10\n',undo='delete ltm node /Common/a\n';
 const tx={...transactionEvidence(base,batch,undo),strict:true,native_verified:false};
 assert.ok(await boundRecovery(tx,base,batch));
 assert.ok(!await boundRecovery(tx,base.trimEnd(),batch));
 assert.ok(!await boundRecovery(tx,base,batch.trimEnd()));
 for(const alter of [
  r=>r.strict=false,r=>r.native_verified=true,r=>r.cancelled=true,r=>r.rollback.residual_objects.push('a'),
  r=>r.generated_rollback.script+='delete ltm node /Common/b\n',
  r=>r.change_report.sha256.rollback=r.change_report.sha256.baseline,r=>delete r.change_report.sha256
 ]){
  const other=structuredClone(tx);
  alter(other);
  assert.equal(await boundRecovery(other,base,batch),false);
 }
});
