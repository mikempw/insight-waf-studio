// Compare a single staged TMSH batch with an independently supplied undo.
// These paths answer different questions. MCPD may accept a legal net change
// even if it leaves objects that should have been removed by the undo.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {aclVectors,aclControlVectors} from '../public/rc91-acl-vectors.mjs';
import {aclIndex} from './rc91-acl-index.mjs';
import {labBase,tmshForecast} from '../public/rc91-tmsh.mjs';
const hash=x=>createHash('sha256').update(x).digest('hex');
const source=file=>readFileSync(file,'utf8').replaceAll('\r\n','\n');
export async function replayAcl(native=false){
 const worker=source('public/offline-worker.js');
 assert.equal(hash(worker),'b9510c4754da1e7abb14d5af53750da4dfc4f0637e85688d5e42ef5cc9a43bf1');
 const binary='offline/bin/linux-x86_64/bigip-offline';
 if(native)assert.equal(hash(readFileSync(binary)),'d1c39f4ac3470e37537b10df2f56942324f53a01887f04ed64648041fd34bc47');
 const ctx={atob,TextEncoder,TextDecoder,postMessage:r=>ctx.tx=r};
 runInNewContext(worker,ctx);
 const base=labBase,target='17.5.1.6';
 const plan=source('test/rc91-acl-plan.json');
 assert.equal(hash(plan),'caec9a1c20c4726442047e3250b893c388dfd32c1e310e02a9545127374c7a0a');
 const {rows,baseline,worker:initial}=JSON.parse(plan);
 const controls=source('test/rc91-acl-control-plan.json');
 assert.equal(hash(controls),'7efd0450f1ba9e5d4509cb6d9e47a64c2b5b36e6c81b68f513dbd2950edd8b50');
 const extra=JSON.parse(controls);
 assert.equal(extra.baseline,baseline);
 assert.equal(extra.worker,initial);
 rows.push(...extra.rows);
 assert.equal(rows.length,40);
 assert.equal(baseline,hash(base));
 const nominal=base+'sys provision afm { level nominal }\n';
 let comparisons=0,omissions=0;
 async function inspect(original,change,rollback){
  assert.ok([base,nominal].includes(original));
  ctx.tx=null;
  await ctx.onmessage({data:{mode:rollback?8:7,base:original,change,target:rollback?target+'\n'+rollback:target,network:'',strict:true}});
  const tx=structuredClone(ctx.tx);
  assert.ok(tx.strict&&!tx.error&&!tx.applied&&!tx.native_verified);
  assert.equal(tx.change_report.sha256.proposal,hash(change));
  assert.equal(tx.change_report.sha256.baseline,hash(original));
  if(rollback)assert.equal(tx.change_report.sha256.rollback,hash(rollback));
  if(native){
   const job={operation:'verify',mode:'transaction',strict:true,target,base:original,change,rollback};
   const p=spawnSync(binary,['review','-'],{env:{},input:JSON.stringify(job),timeout:10000,maxBuffer:4*1024*1024});
   assert.equal(p.status,{PASS:0,FAIL:1,REVIEW:2}[tx.status]);
   assert.deepEqual(JSON.parse(p.stdout),tx);
   comparisons++;
  }
  return tx;
 }
 const {index}=aclIndex(source('test/rc91-ve-acl.json'));
 const results=[];
 for(const [i,{id,commands}] of [...aclVectors(),...aclControlVectors()].entries()){
  const change=commands.join('\n');
  const tx=await inspect(base,change);
  const forecast=await tmshForecast(tx,base,change,inspect);
  const [label,count,bucket,code,pair,,phase,sequence,detail]=index.rows[hash(change)];
  assert.deepEqual([id,commands.length],[label,count]);
  assert.equal(pair.length,2);
  const outcomes=pair.map(([outcome,code,detail])=>({outcome,code,detail}));
  assert.ok(outcomes.every(o=>o.outcome==='?'?o.detail&&!o.code:o.outcome==='A'&&!o.code&&!o.detail));
  if(bucket==='?'){
   assert.ok(outcomes.some(o=>o.outcome==='?'));
   assert.notEqual(forecast,'ACCEPTANCE_POSSIBLE',id);
  }else assert.equal(forecast,bucket==='A'?'ACCEPTANCE_POSSIBLE':'REJECTION_RISK',id);
  assert.equal(rows[i].prediction,'UNKNOWN');
  assert.deepEqual([id,hash(change)],[rows[i].id,rows[i].proposal]);
  const result={id,forecast,status:tx.status,decision:tx.change_report.decision,bucket,code,phase,sequence,detail,outcomes};
  assert.equal(tx.rollback_gate.verified,false,id);
  assert.notEqual(tx.status,'PASS',id);
  const cut=commands.findIndex(c=>c.startsWith('delete '));
  const candidate=await inspect(nominal,change);
  result.synthetic=candidate.status;
  if(cut>0){
   const forward=commands.slice(0,cut).join('\n'),undo=commands.slice(cut).join('\n')+'\n';
   const held=await inspect(base,forward,undo);
   assert.equal(held.rollback_gate.verified,false,id);
   const inverse=await inspect(nominal,forward,undo);
   const canonical=sequence==='CANONICAL';
   assert.equal(inverse.rollback_gate.verified,canonical,id);
   assert.equal(inverse.manual_rollback.matches_baseline,canonical,id);
   assert.equal(inverse.status,canonical?'PASS':'FAIL',id);
   result.syntheticInverse=canonical?'MODELED_RESTORATION':sequence;
   if(canonical){
    for(let k=0;k<cut;k++){
     const omitted=commands.slice(cut).filter((_,j)=>j!==k).join('\n')+'\n';
     const partial=await inspect(nominal,forward,omitted);
     assert.equal(partial.rollback_gate.verified,false);
     assert.equal(partial.manual_rollback.matches_baseline,false);
     omissions++;
    }
   }
  }
  results.push(result);
 }
 return {results,comparisons,omissions,pairedObservations:results.length*index.profiles.length,
  committedRecovery:false,trafficVerified:false,deploymentEnabled:false};
}
if(import.meta.main)console.log(JSON.stringify(await replayAcl(process.argv.includes('--native')),null,2));
