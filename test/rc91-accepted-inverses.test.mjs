import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {rehearseStructure,structuralCandidate} from '../public/rc91-structural-inverse.mjs';
import {acceptedInverses,structuralInverse} from '../scripts/rc91-accepted-inverses.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const modules='asm,ltm',base=modeledBaseline(modules);
const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.r=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
async function inspect(data){
 ctx.r=null;
 await ctx.onmessage({data});
 return structuredClone(ctx.r);
}
async function fixture(change){
 const tx=await inspect({base,change,strict:true,mode:1,target:'17.5.1.6',network:''});
 return {base,change,modules,tx};
}
function held(result){
 assert.ok(result.blocked&&!result.eligible&&!result.nativeVerified&&!result.deploymentEnabled&&!result.rollbackVerified);
}

test('all accepted strict reviews retain their holds after byte restoration and a failing control', {timeout:180000},async()=>{
 const audit=await acceptedInverses();
 held(audit);
 assert.equal(audit.freshDeviceEvidence,false);
 assert.equal(audit.slices,14);
 assert.deepEqual(audit.all,{reviews:824,structural:780,missingPrior:42,templates:2,negativeControls:780});
 assert.deepEqual(audit.opaque,{reviews:542,structural:498,missingPrior:42,templates:2,negativeControls:498});
 assert.equal(hash(JSON.stringify(audit.cases)),'18e44425c990b726f176846538156ff75c3280789418a90b1312cb2d6dd7d0f6');
 for(const row of audit.cases){
  held(row);
  if(row.structuralMatch){
   assert.match(row.inverse,/^[0-9a-f]{64}$/);
   assert.equal(row.outcome,'STRUCTURAL_ONLY');
   assert.equal(row.negativeControls,1);
  }else{
   assert.equal(row.inverse,null);
   assert.equal(row.negativeControls,0);
   assert.ok(row.outcome==='MISSING_PRIOR'||row.outcome==='UNSUPPORTED');
  }
 }
 assert.doesNotMatch(JSON.stringify(audit),/\/Common\/|delete |password|@EPHEMERAL@/i);
});

test('browser rehearsal requires the complete declaration, baseline, create list and exact ordered deletes',async()=>{
 await prepareFull();
 const row=selectCases('rc88-full-asm-0')[0];
 const input=await fixture(row.text);
 const undo='delete apm profile access /Common/qa_ap\ndelete apm policy access-policy /Common/qa_missing';
 assert.equal(await structuralCandidate(input),undo);
 const calls=[];
 const proof=await rehearseStructure({base,change:row.text,modules},async data=>{
  calls.push([data.mode,data.target]);
  return inspect(data);
 });
 held(proof);
 assert.equal(proof.inverse,hash(undo));
 assert.equal(proof.structuralMatch,true);
 assert.deepEqual(calls,[[1,'17.5.1.6'],[9,'17.5.1.6\n'+undo],[9,'17.5.1.6\n'+undo.split('\n')[0]]]);
 for(const edit of [
  x=>x.change+=' ',x=>x.change=x.change.replace('qa_ap','qa_other'),x=>x.base+=x.change,
  x=>x.modules='apm,ltm',x=>x.build='0.0.26',x=>x.tx.strict=false,x=>x.tx.rollback_gate.verified=true,
  x=>x.tx.changes[1].action='modify',x=>x.tx.changes[1].object=x.tx.changes[0].object,
  x=>x.tx.change_report.changes.pop(),x=>x.tx.change_report.sha256.baseline='0'.repeat(64)
 ]){
  const bad=structuredClone(input);edit(bad);
  assert.equal(await structuralCandidate(bad),null);
  let contacted=false;
  assert.equal(await rehearseStructure(bad,async()=>{contacted=true}),null);
  assert.equal(contacted,false);
 }
});

test('partial or stale rollback reports cannot prove structural restoration',async()=>{
 await prepareFull();
 const input=await fixture(selectCases('rc88-full-asm-0')[0].text);
 for(const edit of [
  x=>x.manual_rollback.matches_baseline=false,x=>x.manual_rollback.residual_objects.push('other'),
  x=>x.manual_rollback.steps.reverse(),x=>x.manual_rollback.steps[0].status='FAILED',
  x=>x.change_report.sha256.rollback='f'.repeat(64),x=>x.change_report.rollback.gate.verified=true,
  x=>x.manual_rollback.coverage.truncated=true,x=>x.findings=[],
  x=>{if(x.status==='FAIL')x.manual_rollback.residual_objects[0]='different'},
  x=>{if(x.status==='FAIL')x.manual_rollback.matches_baseline=true}
 ]){
  const proof=await structuralInverse({...input,inspect:async data=>{
   const r=await inspect(data);edit(r);return r;
  }});
  held(proof);
  assert.equal(proof.outcome,'INCOMPLETE');
  assert.equal(proof.structuralMatch,false);
 }
});

test('original singleton values and LDAP credentials are never synthesized',async()=>{
 await prepareFull();
 const setting=selectCases('rc88-full-asm-5').find(r=>r.text.startsWith('sys ntp '));
 const ldap=selectCases('rc88-full-asm-0')[2];
 for(const [row,outcome] of [[setting,'MISSING_PRIOR'],[ldap,'UNSUPPORTED']]){
  const input=await fixture(row.text);
  let calls=0;
  assert.equal(await structuralCandidate(input),null);
  const result=await structuralInverse({...input,inspect:async()=>{calls++}});
  assert.equal(calls,0);
  held(result);
  assert.equal(result.outcome,outcome);
  assert.equal(result.inverse,null);
 }
});
