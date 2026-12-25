// Recorded validation concerns only the two original lab inventories.
// Additional provisioning and rollback are deliberately synthetic.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {profiles,readObservation} from '../scripts/rc91-matrix.mjs';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {acceptedReview} from '../public/rc88-accepted-review.mjs';

const version='17.5.1.6',build='0.0.25',supplement='apm,asm,ltm';
const synthetic=modeledBaseline(supplement);
const digest=value=>createHash('sha256').update(value).digest('hex');
const ctx={atob,TextEncoder,TextDecoder,postMessage:r=>ctx.tx=structuredClone(r)};
runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),ctx);
async function inspect(data){
 ctx.tx=null;
 await ctx.onmessage({data});
 const tx=ctx.tx;
 assert.ok(tx&&!tx.error,tx?.error);
 assert.equal(tx.native_verified,false);
 return tx;
}
function run(base,change){
 return inspect({mode:1,strict:true,base,change,network:'',target:version});
}
function held(report){
 assert.equal(report.blocked,true);
 for(const field of ['eligible','deploymentEnabled','nativeVerified','rollbackVerified'])
  assert.equal(report[field],false);
 assert.ok(!('undo' in report));
}
const controls={
 stacks:[4,6,36,38],constraints:[8],transport:[4,6,36,38],
 contexts:[14,21,26,126,133,138],explicit:[2,18],
 persistence:[72,73,74,75,85,86,88,89,90,91,92,93,103,104,106,107],
 snat:[72,73,74,75,76,77,90,91,92,93,94,95],
 novel:[48,49,50,51,52,60,61,62,63,64],holdout:[48,49,50,60,61,62],
 repairs:[20,21,22,23,24,25,26,27,28,29,46,47,48,49,50,51,52,53],
 access:[1,21,42],
 httpchains:[28,29,30,31,32,35,42,43,44,45,46,49,56,57,58,59,60,63,70,71,72,73,74,77]
};
test('paired HTTPS access examples rehearse on an isolated APM + ASM inventory and retain the operational hold',async()=>{
 await prepareFull();
 const seen=new Set();
 let heldReports=0,originalModels=0;
 for(const [part,indices] of Object.entries(controls)){
  const rows=selectCases('rc88-full-asm-'+part);
  const receipt=await readObservation(part);
  assert.equal(receipt.inputs,digest(JSON.stringify(rows.map(row=>digest(row.text)))));
  for(const index of indices){
   const change=rows[index].text,tag=part+'/'+index;
   assert.ok(receipt.reports.every(r=>r[index][1]==='ACCEPTED'),tag);
   assert.ok(!seen.has(change),tag);
   seen.add(change);
   const combined=change.includes('asm policy ');
   const tx=await run(synthetic,change);
   assert.equal(tx.status,'PASS',tag);
   assert.equal(tx.rollback_gate.verified,true,tag);
   assert.equal(tx.change_report.decision,'BLOCK');
   const factor=tx.change_report.factors[0];
   assert.equal(factor.code,'ACCESS_PROFILE_REVIEW');
   assert.equal(factor.points,80);
   assert.match(factor.reason,/no configured decision path/);
   assert.match(factor.reason,/authentication/);
   if(combined)assert.match(factor.reason,/WAF/);
   const undo=tx.generated_rollback.script.trimEnd().split('\n');
   assert.equal(undo.length,tx.changes.length);
   assert.ok(undo[0].startsWith('delete ltm virtual '));
   for(const [parent,child] of [['apm profile access','apm policy access-policy'],
    ...(combined?[['ltm policy','asm policy']]:[])]){
    const a=undo.findIndex(s=>s.startsWith('delete '+parent+' '));
    const b=undo.findIndex(s=>s.startsWith('delete '+child+' '));
    assert.ok(a>0&&a<b,tag);
   }
   for(const modules of profiles){
    const base=modeledBaseline(modules),original=await run(base,change);
    assert.equal(original.change_report.decision,'BLOCK');
    if(modules==='apm,ltm'&&!combined){
     assert.equal(original.status,'PASS',tag);
     assert.equal(original.change_report.factors[0].code,'ACCESS_PROFILE_REVIEW');
     originalModels++;
     continue;
    }
    assert.equal(original.status,'REVIEW',tag);
    assert.equal(original.rollback_gate.verified,false);
    const proof=await acceptedReview({version,build,base,modules,change},inspect);
    assert.equal(proof?.kind,'STRUCTURAL_ONLY',tag+'/'+modules);
    held(proof);
    assert.equal(proof.alternative,null);
    const inv=proof.inventory;
    assert.ok(inv,tag+'/'+modules);
    held(inv);
    assert.equal(inv.modules,supplement);
    assert.equal(inv.serviceCode,'ACCESS_PROFILE_REVIEW');
    assert.equal(inv.proposalSha256,digest(change));
    assert.equal(inv.baselineSha256,digest(synthetic));
    assert.notEqual(inv.baselineSha256,digest(base));
    assert.equal(inv.omissions,undo.length);
    assert.ok(inv.modeledRestoration&&inv.negativeControlRejected);
    heldReports++;
   }
  }
 }
 assert.equal(seen.size,106);
 assert.equal(originalModels,52);
 assert.equal(heldReports,160);
});

test('detached Web Security and ambiguous translation and persistence remain unresolved on the combined inventory',async()=>{
 await prepareFull();
 for(const [part,indices] of Object.entries({
  contexts:[19,131],explicit:[0,16],snat:[87,105],holdout:[58,70],persistence:[102,105]
 })){
  const rows=selectCases('rc88-full-asm-'+part);
  const receipt=await readObservation(part);
  for(const index of indices){
   const tag=part+'/'+index,change=rows[index].text;
   assert.ok(receipt.reports.every(r=>r[index][1]==='ACCEPTED'),tag);
   const tx=await run(synthetic,change);
   assert.equal(tx.status,'REVIEW',tag);
   assert.equal(tx.change_report.decision,'BLOCK');
   assert.equal(tx.rollback_gate.verified,false);
   assert.ok(tx.findings.some(f=>f.code==='ACCESS_PROFILE_REVIEW'),tag);
  }
 }
});

test('the additional inventory cannot confer rollback proof on a paired refusal',async()=>{
 await prepareFull();
 for(const [part,index] of [
  ['stacks',7],['contexts',22],['explicit',3],['persistence',94],['snat',96],['httpchains',61]
 ]){
  const receipt=await readObservation(part);
  const change=selectCases('rc88-full-asm-'+part)[index].text;
  assert.ok(receipt.reports.every(r=>r[index][1]==='MCPD_REJECTED'),part);
  for(const modules of profiles){
   const original=await run(modeledBaseline(modules),change);
   assert.equal(original.status,'FAIL',part+'/'+modules);
   assert.equal(original.rollback_gate.verified,false);
  }
  const syntheticReport=await run(synthetic,change);
  assert.notEqual(syntheticReport.status,'PASS',part);
  assert.equal(syntheticReport.rollback_gate.verified,false);
  assert.equal(syntheticReport.change_report.decision,'BLOCK');
 }
});
