// Paired verify-merge establishes only the forward disposition. All deletes
// below run inside the offline worker against a synthetic starting inventory.
import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {dualCases} from './rc91-dual-cases.mjs';
import {affinityCases} from './rc91-affinity-cases.mjs';
import {profiles,readObservation} from '../scripts/rc91-matrix.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';
import {structuralCandidate,rehearseStructure} from '../public/rc91-structural-inverse.mjs';
import {acceptedReview} from '../public/rc88-accepted-review.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const worker={atob,TextDecoder,TextEncoder,postMessage:tx=>worker.tx=structuredClone(tx)};
runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),worker);
const version='17.5.1.6',build='0.0.25';
// Run these independently. Each fixture has its own object names, observation
// and initial inventory. Only the dependency graph and negative checks coincide.
for(const [part,cases,count,acceptedCount,objects] of [
 ['affinity',affinityCases,38,10,['ltm virtual /Common/aff91_vip','ltm pool /Common/aff91_pool',
  'ltm node /Common/aff91_a','ltm node /Common/aff91_b']],
 ['dual',dualCases,58,32,['ltm virtual /Common/dual91_vip','ltm pool /Common/dual91_origin',
  'ltm node /Common/dual91_backend_a','ltm node /Common/dual91_backend_b']]
]){
async function inspect(base,change,order){
 const inverse=order?.map(i=>'delete '+objects[i]).join('\n');
 worker.tx=null;
 await worker.onmessage({data:{base,change,network:'',strict:true,mode:order?9:1,
  target:order?version+'\n'+inverse:version}});
 const tx=worker.tx;
 assert.ok(tx&&!tx.error,tx?.error);
 assert.equal(tx.mode,'merge');
 assert.equal(tx.strict,true);
 assert.equal(tx.native_verified,false);
 assert.notEqual(tx.applied,true);
 const report=tx.change_report;
 assert.equal(report.sha256.baseline,hash(base));
 assert.equal(report.sha256.proposal,hash(change));
 if(order)assert.equal(report.sha256.rollback,hash(inverse));
 for(const gate of [tx.rollback_gate,report.rollback.gate]){
  assert.equal(gate.required,true);
  assert.equal(gate.source,order?'supplied':'generated');
  assert.equal(gate.verified,tx.status==='PASS');
  if(!gate.verified)assert.equal(report.decision,'BLOCK');
 }
 return tx;
}

async function incomplete(base,change,order,left,reason){
 const tx=await inspect(base,change,order);
 assert.equal(tx.status,'FAIL',reason);
 assert.ok(tx.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'),reason);
 assert.equal(tx.manual_rollback.matches_baseline,false,reason);
 assert.equal(tx.manual_rollback.status,'FAIL',reason);
 assert.ok(tx.manual_rollback.residual_objects.includes(objects[left]),reason);
 if(order.includes(left)){
  const step=tx.manual_rollback.steps[order.indexOf(left)];
  assert.equal(step.status,'FAILED',reason);
  assert.equal(step.object,objects[left],reason);
 }
}

test('both '+part+' merge inventories reject each missing or prematurely removed dependency',async t=>{
 const rows=cases(),result=await readObservation(part);
 assert.equal(rows.length,count);
 assert.equal(result.inputs,hash(JSON.stringify(rows.map(row=>hash(row.text)))));
 assert.deepEqual(result.profiles.map(p=>p.modules),profiles);
 assert.equal(result.validationOnly,true);
 assert.equal(result.unchanged,true);
 assert.equal(result.rollbackVerified,false);
 assert.equal(result.deploymentEnabled,false);
 const falsePasses=[];
 for(const [p,modules] of profiles.entries()){
  const base=modeledBaseline(modules),report=result.reports[p];
  assert.equal(report.length,rows.length);
  let accepted=0,strict=0,omitted=0,early=0;
  for(const [i,{module:id,text:change}] of rows.entries()){
   const tx=await inspect(base,change);
   // No catalog evidence can transfer to a changed declaration, even
   // when the same four-object graph would have the same inverse.
   const context={modules,base,change:change+' ',version,build,tx};
   let called=false;
   const unexpected=()=>{called=true};
   assert.equal(await structuralCandidate(context),null,id);
   assert.equal(await rehearseStructure(context,unexpected),null,id);
   assert.equal(await acceptedReview(context,unexpected),null,id);
   assert.equal(called,false,id);
   if(report[i][1]!=='ACCEPTED'){
    if(tx.status==='PASS'||await boundMergeRecovery(tx,base,change))falsePasses.push({modules,id});
    continue;
   }
   accepted++;
   assert.ok(['PASS','REVIEW'].includes(tx.status),id);
   assert.deepEqual(tx.changes.map(c=>c.object).sort(),objects.toSorted(),id);
   assert.ok(tx.changes.every(c=>c.action==='create'),id);
   const verified=tx.status==='PASS';
   assert.equal(await boundMergeRecovery(tx,base,change),verified,id);
   if(verified){
    strict++;
    assert.deepEqual(tx.generated_rollback.script.trimEnd().split('\n'),objects.map(name=>'delete '+name),id);
    assert.equal(await boundMergeRecovery(tx,base+' ',change),false,id);
    assert.equal(await boundMergeRecovery(tx,base,change+' '),false,id);
   }
   // Either node order is valid after the listener and pool are gone.
   for(const order of [[0,1,2,3],[0,1,3,2]]){
    const back=await inspect(base,change,order);
    assert.equal(back.status,tx.status,id);
    assert.equal(back.manual_rollback.matches_baseline,true,id);
    assert.deepEqual(back.manual_rollback.residual_objects,[],id);
    assert.deepEqual(back.manual_rollback.steps.map(s=>s.object),order.map(j=>objects[j]),id);
    assert.ok(back.manual_rollback.steps.every(s=>s.status==='STAGED'),id);
   }
   for(const missing of [0,1,2,3]){
    await incomplete(base,change,[0,1,2,3].toSpliced(missing,1),missing,id+' omit '+objects[missing]);
    omitted++;
   }
   for(const [j,order] of [[1,[1,0,2,3]],[2,[0,2,1,3]],[3,[0,3,1,2]]]){
    await incomplete(base,change,order,j,id+' premature '+objects[j]);
    early++;
   }
  }
  assert.equal(accepted,acceptedCount,modules);
  assert.equal(omitted,accepted*4);
  assert.equal(early,accepted*3);
  t.diagnostic(modules+' · '+accepted+' accepted, '+strict+' strict offline, '+omitted+' omissions and '+early+' order violations blocked');
 }
 assert.deepEqual(falsePasses,[],'An appliance rejection must not pass the offline recovery gate');
});
}
