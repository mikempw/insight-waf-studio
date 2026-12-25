import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {checkAuditIndexes,inverseControls} from '../scripts/rc91-inverse-audit.mjs';

test('inverse audit refuses either stale index before writing a partial report',()=>{
 const current={activeStrictWorker:createHash('sha256').update('worker').digest('hex')};
 const stale={activeStrictWorker:'old'};
 checkAuditIndexes('worker',current,current);
 assert.throws(()=>checkAuditIndexes('worker',current,stale),/extended index/);
 assert.throws(()=>checkAuditIndexes('worker',stale,current),/matrix index/);
});

const script='delete ltm virtual /Common/front\ndelete ltm pool /Common/back\n';
const tx=(status,match)=>({
 status,native_verified:false,rollback_gate:{verified:status==='PASS',source:'supplied'},
 manual_rollback:{matches_baseline:match},findings:status==='ERROR'?[{code:'INPUT'}]:[]
});

test('inverse audit keeps structural and strict evidence separate and drops every step',async()=>{
 for(const status of ['PASS','REVIEW']){
  const observed=[];
  const counts=await inverseControls(tx(status,true),script,async attempt=>{
   observed.push(attempt);
   return attempt===script?tx(status,true):tx('FAIL',false);
  });
  assert.deepEqual(counts,{omissions:2,wrong:1});
  assert.deepEqual(observed,[script,'delete ltm pool /Common/back\n','delete ltm virtual /Common/front\n',
   script.replace('/Common/front','/Common/missing_control_front')]);
 }
});

test('a missing only step must return a blocked input error',async()=>{
 const single=script.split('\n')[0]+'\n';
 const run=async s=>s===single?tx('PASS',true):tx(s==='\n'?'ERROR':'FAIL',false);
 assert.deepEqual(await inverseControls(tx('PASS',true),single,run),{omissions:1,wrong:1});
 await assert.rejects(inverseControls(tx('PASS',true),single,async s=>s==='\n'?tx('FAIL',false):run(s)));
});

test('audit rejects a promoted structural replay, stale success and missing controls',async()=>{
 const pass=tx('PASS',true);
 await assert.rejects(inverseControls(tx('REVIEW',true),script,async()=>pass));
 for(const bad of [pass,tx('FAIL',true),tx('ERROR',false),{...tx('FAIL',false),native_verified:true},
   {...tx('FAIL',false),rollback_gate:{verified:false,source:'generated'}}]){
  await assert.rejects(inverseControls(pass,script,async s=>s===script?pass:bad));
 }
});
