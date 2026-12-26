// Capture forward decisions without reading any VE results. A supplied
// reverse must restore the populated service, independently of acceptance.
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {dnatwordsVectors} from '../test/rc91-dnatwords-vectors.mjs';
import {dnatVectors} from '../public/rc91-dnat-vectors.mjs';
import {editVectors} from '../public/rc91-edit-vectors.mjs';
import {restoreVectors} from '../public/rc91-restore-vectors.mjs';
import {editBaseline,serviceBaseline} from '../public/rc91-edit-baseline.mjs';
import {labBase,tmshForecast} from '../public/rc91-tmsh.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const source=file=>readFileSync(file,'utf8').replaceAll('\r\n','\n');
export async function predictEdits(native=false,supplement=false){
 return predictBatches(native,supplement?restoreVectors():editVectors(),!supplement);
}
export async function predictDnat(native=false,words=false){
 return predictBatches(native,words?dnatwordsVectors():dnatVectors(),false);
}
export function editInspector(native=false,mode='transaction'){
 assert.ok(['merge','transaction'].includes(mode));
 const merge=mode==='merge';
 const worker=source('public/offline-worker.js');
 const binary='offline/bin/linux-x86_64/bigip-offline';
 const ctx={atob,TextEncoder,TextDecoder,postMessage:r=>ctx.tx=r};
 runInNewContext(worker,ctx);
 const target='17.5.1.6';
 async function inspect(base,change,rollback,flow){
  ctx.tx=null;
  // Omitting every line of a supplied inverse must test an empty script.
  // Only a missing argument requests automatic generation.
  const manual=rollback!=null;
  if(manual)assert.equal(typeof rollback,'string');
  await ctx.onmessage({data:{mode:merge?(manual?9:1):(manual?8:7),base,change,target:manual?target+'\n'+rollback:target,network:'',strict:true,flow}});
  const tx=structuredClone(ctx.tx);
  assert.ok(tx.strict&&!tx.error&&!tx.applied&&!tx.native_verified);
  assert.equal(tx.change_report.sha256.proposal,hash(change));
  assert.equal(tx.change_report.sha256.baseline,hash(base));
  if(manual)assert.equal(tx.change_report.sha256.rollback,hash(rollback));
  if(native){
   const job={operation:'verify',mode,strict:true,target,base,change,rollback,flow};
   const p=spawnSync(binary,['review','-'],{env:{},input:JSON.stringify(job),timeout:10000,maxBuffer:4*1024*1024});
   if(p.error)throw p.error;
   // Omitting the only undo command leaves an explicitly empty rollback.
   // The CLI returns 3 for this error. Its full report must still match WASM.
   assert.equal(p.status,{PASS:0,FAIL:1,REVIEW:2,ERROR:3}[tx.status]);
   assert.deepEqual(JSON.parse(p.stdout),tx);
  }
  return tx;
 }
 return {inspect,worker:hash(worker),target};
}
async function predictBatches(native,vectors,shared){
 const {inspect,worker,target}=editInspector(native),rows=[];
 async function result(base,change){
  const tx=await inspect(base,change);
  const forecast=await tmshForecast(tx,base,change,inspect);
  return {status:tx.status,forecast,codes:[...new Set(tx.findings.map(f=>f.code))]};
 }
 for(const {id,commands} of vectors){
  const base=serviceBaseline(commands);
  const change=commands.join('\n');
  const batch=await result(labBase,change);
  const edit=commands.length>4?await result(base,commands.slice(4).join('\n')):null;
  let inverse=null;
  if(/-(wrong|reverse|generated)$/.test(id)){
   const split=id.startsWith('switch-')?6:5;
   const undo=commands.slice(split).join('\n')+'\n';
   const tx=await inspect(base,commands.slice(4,split).join('\n'),undo);
   if(id.endsWith('-generated')){
    const forward=await inspect(base,commands.slice(4,split).join('\n'));
    assert.equal(forward.generated_rollback.script,undo,id);
   }
   inverse={status:tx.status,verified:tx.rollback_gate.verified,codes:[...new Set(tx.findings.map(f=>f.code))]};
  }
  rows.push({id,proposal:hash(change),batch,edit,inverse});
 }
 return {version:target,worker,baseline:hash(labBase),...(!shared?{inventories:vectors.map(({commands})=>hash(serviceBaseline(commands)))}:{populated:hash(editBaseline)}),rows};
}
if(import.meta.main){
 const supplement=process.argv.includes('--supplement');
 const words=process.argv.includes('--dnatwords'),dnat=words||process.argv.includes('--dnat');
 const plan=dnat?await predictDnat(process.argv.includes('--native'),words):await predictEdits(process.argv.includes('--native'),supplement);
 if(process.argv.includes('--freeze'))writeFileSync(words?'test/rc91-dnatwords-plan.json':dnat?'test/rc91-dnat-plan.json':supplement?'test/rc91-restore-plan.json':'test/rc91-edit-plan.json',JSON.stringify(plan,null,2)+'\n',{flag:'wx'});
 for(const {id,batch,edit,inverse} of plan.rows)console.log(id,batch.status,batch.forecast,batch.codes.join(','),edit?.status,inverse?.verified);
}
