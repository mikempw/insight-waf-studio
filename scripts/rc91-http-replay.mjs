// Replay self-contained TMSH only. An accepted net effect can leave objects
// behind. Exercise the supplied inverse independently of the combined batch.
import assert from 'node:assert/strict';
import {readFileSync,writeFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {dualVectors} from '../public/rc91-dual-vectors.mjs';
import {affinityVectors} from '../public/rc91-affinity-vectors.mjs';
import {autoVectors} from '../public/rc91-auto-vectors.mjs';
import {dual,dualUndo,httpVectors} from '../public/rc91-http-vectors.mjs';
import {labBase as base,tmshForecast} from '../public/rc91-tmsh.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
const read=file=>readFileSync(file,'utf8').replaceAll('\r\n','\n');
const target='17.5.1.6';
export async function forecastHttp(native=false,automatic=false){
 const cases=new Map([[false,httpVectors],[true,autoVectors],['affinity',affinityVectors],['dual',dualVectors]]);
 const vectors=cases.get(automatic)();
 const source=read('public/offline-worker.js');
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.report=structuredClone(r)};
 runInNewContext(source,ctx);
 const binary='offline/bin/linux-x86_64/bigip-offline';
 let comparisons=0;
 async function inspect(input,change,rollback){
  assert.equal(input,base);
  ctx.report=null;
  await ctx.onmessage({data:{mode:rollback?8:7,base,change,target:rollback?target+'\n'+rollback:target,network:'',strict:true}});
  const r=ctx.report;
  assert.ok(r?.strict&&!r.error&&!r.applied&&!r.native_verified);
  assert.equal(r.change_report.sha256.baseline,sha(base));
  assert.equal(r.change_report.sha256.proposal,sha(change));
  if(rollback)assert.equal(r.change_report.sha256.rollback,sha(rollback));
  if(native){
   const job={operation:'verify',mode:'transaction',strict:true,target,base,change,rollback};
   const p=spawnSync(binary,['review','-'],{env:{},input:JSON.stringify(job),timeout:10000,maxBuffer:4*1024*1024});
   assert.equal(p.status,{PASS:0,FAIL:1,REVIEW:2}[r.status]);
   assert.deepEqual(JSON.parse(p.stdout),r);
   comparisons++;
  }
  return r;
 }
 const rows=[];
 for(const {id,commands} of vectors){
  const change=commands.join('\n');
  const tx=await inspect(base,change);
  const prediction=await tmshForecast(tx,base,change,inspect);
  const row={id,proposal:sha(change),status:tx.status,findings:tx.findings.map(f=>f.code),prediction};
  const split=commands.findIndex(line=>line.startsWith('delete '));
  if(split>0){
   const forward=commands.slice(0,split).join('\n'),undo=commands.slice(split).join('\n');
   const r=await inspect(base,forward,undo);
   const complete=!id.includes('omit-');
   assert.equal(r.rollback_gate.source,'supplied');
   assert.equal(r.rollback_gate.verified,complete,id);
   assert.equal(r.manual_rollback.matches_baseline,complete,id);
   row.inverse={verified:r.rollback_gate.verified,status:r.status};
  }
  rows.push(row);
 }
 return {worker:sha(source),baseline:sha(base),fixture:sha(JSON.stringify(typeof automatic==='string'?vectors:[dual,dualUndo])),rows,comparisons};
}
if(import.meta.main){
 const automatic=process.argv.includes('--dual')?'dual':process.argv.includes('--affinity')?'affinity':process.argv.includes('--auto');
 const model=await forecastHttp(process.argv.includes('--native'),automatic);
 if(process.argv.includes('--freeze'))writeFileSync(automatic==='dual'?'test/rc91-dual-plan.json':automatic==='affinity'?'test/rc91-affinity-plan.json':automatic?'test/rc91-auto-plan.json':'test/rc91-http-plan.json',JSON.stringify(model,null,2)+'\n',{flag:'wx'});
 console.log(model.comparisons);
 for(const r of model.rows)console.log(r.id,r.status,r.prediction,r.findings.join(','));
}
