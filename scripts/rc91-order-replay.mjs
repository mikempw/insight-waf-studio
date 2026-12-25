// Compare a single staged TMSH batch with an independently supplied undo.
// These paths answer different questions. MCPD may accept a legal net change
// even if it leaves objects that should have been removed by the undo.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {orderVectors} from '../test/rc91-order-vectors.mjs';
import {orderIndex} from './rc91-protocol-index.mjs';
import {labBase,tmshForecast} from '../public/rc91-tmsh.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const source=file=>readFileSync(file,'utf8').replaceAll('\r\n','\n');
export async function replayOrders(native=false){
 const worker=source('public/offline-worker.js');
 assert.equal(hash(worker),'4f999c5ee848327cf40cc2ec73e5f955b3149b5a2ad92ef9ad0581e2acef0fcf');
 const binary='offline/bin/linux-x86_64/bigip-offline';
 if(native)assert.equal(hash(readFileSync(binary)),'12a9d4350fafa9a41c795601fc3e6fedffc32a35a877e6eaefe9586a89c397a5');
 const ctx={atob,TextEncoder,TextDecoder,postMessage:r=>ctx.tx=r};
 runInNewContext(worker,ctx);
 const base=labBase,target='17.5.1.6';
 const plan=source('test/rc91-order-plan.json');
 assert.equal(hash(plan),'7e6fbd58bff1969b063507dec3bde8b7fc55dbee92400c8df1d2817df5aa74e8');
 const {rows,baseline}=JSON.parse(plan);
 assert.equal(baseline,hash(base));
 let comparisons=0;
 async function inspect(original,change,rollback){
  assert.equal(original,base);
  ctx.tx=null;
  await ctx.onmessage({data:{mode:rollback?8:7,base,change,target:rollback?target+'\n'+rollback:target,network:'',strict:true}});
  const tx=structuredClone(ctx.tx);
  assert.ok(tx.strict&&!tx.error&&!tx.applied&&!tx.native_verified);
  assert.equal(tx.change_report.sha256.proposal,hash(change));
  assert.equal(tx.change_report.sha256.baseline,baseline);
  if(rollback)assert.equal(tx.change_report.sha256.rollback,hash(rollback));
  if(native){
   const job={operation:'verify',mode:'transaction',strict:true,target,base,change,rollback};
   const p=spawnSync(binary,['review','-'],{env:{},input:JSON.stringify(job),timeout:10000,maxBuffer:4*1024*1024});
   assert.equal(p.status,{PASS:0,FAIL:1,REVIEW:2}[tx.status]);
   assert.deepEqual(JSON.parse(p.stdout),tx);
   comparisons++;
  }
  return tx;
 }
 const {index}=orderIndex(source('test/rc91-ve-order.json'));
 const results=[];
 for(const [i,{id,commands}] of orderVectors().entries()){
  const change=commands.join('\n');
  const tx=await inspect(base,change);
  const forecast=await tmshForecast(tx,base,change,inspect);
  const [label,count,bucket,code]=index.rows[hash(change)];
  assert.deepEqual([id,commands.length],[label,count]);
  assert.equal(forecast,bucket==='A'?'ACCEPTANCE_POSSIBLE':'REJECTION_RISK',id);
  const result={id,forecast,status:tx.status,decision:tx.change_report.decision,bucket,code};
  assert.deepEqual([id,hash(change)],[rows[i].id,rows[i].proposal]);
  const cut=commands.findIndex(c=>c.startsWith('delete '));
  if(cut>0){
   const forward=commands.slice(0,cut).join('\n'),undo=commands.slice(cut).join('\n')+'\n';
   const inverse=await inspect(base,forward,undo);
   assert.equal(inverse.rollback_gate.source,'supplied');
   const canonical=id.endsWith('-canonical');
   assert.equal(inverse.rollback_gate.verified,canonical,id);
   assert.equal(inverse.status,canonical?'PASS':'FAIL',id);
   assert.equal(inverse.manual_rollback.matches_baseline,canonical,id);
   if(canonical)assert.equal(inverse.generated_rollback.script,undo);
   result.rollback=canonical?'MODELED_RESTORATION':inverse.findings.some(f=>f.source==='rollback'&&f.code==='TRANSACTION')?'UNSAFE_SEQUENCE':'RESIDUAL';
   result.previous=rows[i].inverse.verified;
  }
  results.push(result);
 }
 return {results,comparisons,pairedObservations:results.length*index.profiles.length};
}
if(import.meta.main)console.log(JSON.stringify(await replayOrders(process.argv.includes('--native')),null,2));
