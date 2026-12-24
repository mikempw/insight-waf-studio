import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {transientIndex} from '../scripts/rc91-transient-index.mjs';
import {transientVectors,checkTransientReceipt} from './rc91-transient-trial.mjs';
import {labBase,tmshForecast,pairedTransient} from '../public/rc91-tmsh.mjs';

test('both VEs distinguish a rejected change from an accepted cleanup with missing dependencies',async()=>{
 const source=readFileSync('test/rc91-ve-transient.json','utf8');
 const {module}=transientIndex(source,'b0dfff3ba406067911fb8fe4c9a0c13b4df01d79f51e244388c70abb3b6160d0');
 assert.equal(module,readFileSync('public/rc91-transient-data.mjs','utf8').replaceAll('\r\n','\n'));
 const initial=checkTransientReceipt(JSON.parse(readFileSync('test/rc91-ve-transient-initial.json')));
 const live=checkTransientReceipt(JSON.parse(source));
 assert.ok(live.started>initial.finished&&live.evidence!==initial.evidence);
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.r=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 async function run(base,change){
  await ctx.onmessage({data:{base,change,mode:7,strict:true,target:'17.5.1.6',network:''}});
  return structuredClone(ctx.r);
 }
 const outcomes={};
 for(const [i,{id,commands}] of transientVectors().entries()){
  const text=commands.join('\n');
  const tx=await run(labBase,text);
  const result=await tmshForecast(tx,labBase,text,run);
  const record=await pairedTransient(text);
  assert.equal(record.id,id);
  assert.equal(record.eligible,false);
  assert.equal(record.rollbackVerified,false);
  assert.equal(await pairedTransient(text+' '),null);
  assert.equal(result,id.endsWith('cleanup-missing')?'CLEANUP_ONLY':id.endsWith('change-missing')?'REJECTION_RISK':'ACCEPTANCE_POSSIBLE');
  for(const [p,rows] of live.reports.entries()){
   const expected=result==='REJECTION_RISK'?'MCPD_REJECTED':'ACCEPTED';
   assert.deepEqual(rows[i],[id,expected,record.code]);
   assert.equal(initial.reports[p][i][1],expected==='ACCEPTED'?expected:'INCONCLUSIVE');
   outcomes[result]=(outcomes[result]??0)+1;
  }
  if(id.endsWith('cleanup-missing')){
   assert.equal(tx.change_report.decision,'NO_CHANGE');
   assert.equal(tx.rollback_gate.verified,false);
   const substituted=structuredClone(tx);
   substituted.change_report.sha256.proposal='f'.repeat(64);
   assert.equal(await tmshForecast(substituted,labBase,text,run),'UNKNOWN');
  }
 }
 assert.deepEqual(outcomes,{ACCEPTANCE_POSSIBLE:20,REJECTION_RISK:10,CLEANUP_ONLY:10});
});
