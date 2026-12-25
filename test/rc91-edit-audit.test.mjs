import test from 'node:test';
import assert from 'node:assert/strict';
import {editAudit} from '../scripts/rc91-edit-audit.mjs';
import {editVectors} from '../public/rc91-edit-vectors.mjs';
import {restoreVectors} from '../public/rc91-restore-vectors.mjs';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {tmshForecast,labBase,pairedEdit} from '../public/rc91-tmsh.mjs';
test('a recorded staged batch cannot verify a customer edit or a supplied rollback',async()=>{
 const cases=[...editVectors(),...restoreVectors()];
 assert.equal(new Set(cases.map(x=>x.commands.join('\n'))).size,60);
 for(const {id,commands} of cases){
  const text=commands.join('\n');
  const r=await pairedEdit(text);
  assert.equal(r.id,id);
  assert.deepEqual(r.observations.map(o=>o.profile),['asm,ltm','apm,ltm']);
  assert.ok(r.observations.every(o=>o.bucket===r.bucket&&o.code===r.code));
  assert.equal(r.rollbackVerified,false);
  assert.equal(r.nativeVerified,false);
  assert.equal(r.reentryAuthorized,false);
  assert.equal(r.deploymentEnabled,false);
  for(const other of [commands.slice(4).join('\n'),text+' ',text.replaceAll('qa_origin','custom_origin')])
   assert.equal(await pairedEdit(other),null,id);
 }
});
test('score forward forecasts and supplied reverses separately',async()=>{
 const audit=await editAudit();
 assert.deepEqual(audit.perProfile.edit,{accepted:32,rejected:12,initialUnknown:13,initialMismatch:0,initialFalsePass:0,correct:44,held:2,restored:11,blocked:11,acceptedWrong:7});
 assert.deepEqual(audit.perProfile.restore,{accepted:15,rejected:1,initialUnknown:5,initialMismatch:0,initialFalsePass:1,correct:16,held:2,restored:6,blocked:1,acceptedWrong:1});
 assert.equal(audit.trafficVerified,false);
 assert.equal(audit.committedRecovery,false);
 assert.equal(audit.deploymentEnabled,false);
});

test('overwritten settings need an exact failing prefix and never cover a range error',async()=>{
 const ctx={atob,TextDecoder,TextEncoder,postMessage:tx=>ctx.tx=structuredClone(tx)};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 async function inspect(base,change){
  ctx.tx=null;
  await ctx.onmessage({data:{base,change,target:'17.5.1.6',mode:7,strict:true,network:''}});
  return ctx.tx;
 }
 for(const {id,commands} of restoreVectors().filter(r=>r.id.endsWith('-restored'))){
  const text=commands.join('\n').replaceAll('qa_','branch_');
  assert.equal(await pairedEdit(text),null);
  const tx=await inspect(labBase,text);
  if(id==='ratio-zero-restored'){
   assert.equal(tx.status,'FAIL');
   assert.equal(tx.steps[4].status,'FAILED');
   assert.equal(tx.steps[5].status,'SKIPPED');
   assert.equal(await tmshForecast(tx,labBase,text,inspect),'REJECTION_RISK');
   tx.steps[4].object='ltm pool /Common/different';
  }else{
   if(['monitor-missing-restored','snat-missing-restored'].includes(id)){
    assert.equal(tx.status,'REVIEW',id);
    assert.ok(tx.findings.some(f=>f.code==='INTERMEDIATE_REFERENCE'),id);
    assert.equal(tx.rollback_gate.verified,false,id);
   }
   assert.equal(await tmshForecast(tx,labBase,text,inspect),'RESTORED_ONLY');
   assert.equal(await tmshForecast(tx,labBase,text,async()=>tx),'UNKNOWN');
   assert.equal(await tmshForecast(tx,labBase,text,async(b,c)=>inspect(b,c+' ')),'UNKNOWN');
   tx.steps[4].object='ltm pool /Common/different';
  }
  assert.equal(await tmshForecast(tx,labBase,text,inspect),'UNKNOWN');
 }
});
