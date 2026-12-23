import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {compareProvisioning} from '../public/qualification.mjs';
import snapshot from '../public/qualification-data.mjs';
const accepted=snapshot.rows.filter(r=>r.status==='ACCEPTED'&&r.sources.some(s=>s[0]!=='VCMP'));
const review=accepted.filter(r=>r.verdict==='REVIEW');
const cases=review.filter(r=>r.recoveryControl?.example);
test('VE scope excludes hardware and keeps every original review',()=>{
 assert.equal(accepted.length,1066);
 assert.equal(accepted.filter(r=>r.verdict==='PASS'&&r.rollback===1).length,993);
 assert.equal(review.length,73);
 assert.equal(review.filter(r=>r.validation87.matching).length,52);
 assert.equal(cases.length,16);
 assert.ok(cases.every(r=>r.hiddenNamespace!=='apm aaa ldap'&&!r.validation87.template));
});
test('compare both provisioning contexts and replay each generated inverse without changing the original',async()=>{
 const w={TextEncoder,TextDecoder,atob,postMessage:r=>w.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),w);
 const inspect=async data=>{w.result=null;await w.onmessage({data});return structuredClone(w.result)};
 for(const r of cases){
  const original=structuredClone(r);
  const result=await compareProvisioning(r,inspect);
  assert.deepEqual(result,{original:'REVIEW',alternative:'PASS',deploymentEnabled:false});
  assert.deepEqual(r,original);
  for(const mutate of [c=>c.undo+='delete ltm node /Common/other\n',c=>c.example.original=c.example.provisioned,
   c=>c.example.change+='@EPHEMERAL@']){
   const bad=structuredClone(r);mutate(bad.recoveryControl);
   await assert.rejects(compareProvisioning(bad,inspect));
  }
  await assert.rejects(compareProvisioning(r,async data=>{
   const v=await inspect(data);
   if(data.mode===9)v.change_report.sha256.rollback='0'.repeat(64);
   return v;
  }));
 }
});

test('published VE parity totals match the accepted cases grouped by primary workflow',async()=>{
 const {default:report}=await import('./rc88-ve-parity.json',{with:{type:'json'}});
 assert.equal(report.scope,'VE');
 assert.equal(report.worker,snapshot.engine);
 assert.equal(report.freshDeviceEvidence,false);
 assert.equal(report.deploymentEnabled,false);
 assert.equal(report.invalidInverseBlocked,accepted.length);
 const workflows=Object.groupBy(accepted,r=>r.sources[0][0]);
 assert.deepEqual(Object.keys(report.workflows),Object.keys(workflows));
 for(const [name,rows] of Object.entries(workflows)){
  assert.deepEqual(report.workflows[name],{accepted:rows.length,
   replayed:rows.filter(r=>r.rollback===1).length,review:rows.filter(r=>r.verdict==='REVIEW').length,
   invalidInverseBlocked:rows.length});
 }
});
