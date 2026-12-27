// Replay the browser engines against the committed 1.0 receipts. An accepted
// merge can still need strict review on the APM + LTM provisioning profile.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {predict} from '../scripts/rc91-matrix.mjs';
import {checkPair} from '../scripts/paired-validation.mjs';

const read=file=>JSON.parse(readFileSync(new URL(file,import.meta.url),'utf8'));
const {results}=await predict(['waf','guards'],false);
const pairs=results.map(forecast=>({
 forecast,
 receipt:read('../evidence/paired-'+forecast.part+'.json'),
 reference:read('rc91-ve-matrix-'+forecast.part+'.json')
}));

test('paired WAF receipts bind 360 observations and preserve all 50 accepted strict reviews',()=>{
 assert.deepEqual(results.map(f=>f.part),['waf','guards']);
 const totals=pairs.flatMap(({forecast,receipt,reference})=>checkPair(forecast,receipt,reference));
 assert.deepEqual(totals.map(r=>[r.modules,r.observations,r.accepted,r.rejected,r.strictPass,
  r.strictFail,r.strictReview,r.acceptedWithoutStrictPass]),[
  ['asm,ltm',99,20,79,20,79,0,0],
  ['apm,ltm',99,20,79,5,79,15,15],
  ['asm,ltm',81,42,39,42,39,0,0],
  ['apm,ltm',81,42,39,7,39,35,35]
 ]);
});

test('fresh timestamps cannot turn the referenced observation into a new paired receipt',()=>{
 for(const {forecast,receipt,reference} of pairs){
  assert.throws(()=>checkPair(forecast,{...receipt,evidence:reference.evidence},reference));
  assert.throws(()=>checkPair(forecast,{...receipt,started:reference.finished},reference));
  assert.throws(()=>checkPair(forecast,{...receipt,finished:receipt.started},reference));
  assert.throws(()=>checkPair(forecast,{...receipt,finished:Number.MAX_SAFE_INTEGER},reference));
 }
});

test('paired inputs cannot cross suites or substitute malformed but mutually matching input hashes',()=>{
 for(const [i,{forecast,receipt,reference}] of pairs.entries()){
  const other=pairs[1-i];
  assert.throws(()=>checkPair(forecast,other.receipt,reference));
  assert.throws(()=>checkPair(forecast,{...receipt,inputs:other.receipt.inputs},reference));
  assert.throws(()=>checkPair(forecast,receipt,{...reference,inputs:other.reference.inputs}));
  for(const inputs of [null,'',forecast.inputs.slice(1),'g'.repeat(64)]){
   assert.throws(()=>checkPair({...forecast,inputs},{...receipt,inputs},{...reference,inputs}));
  }
 }
});

test('reject changed message IDs and shifted syntax versus MCPD counts even when totals and rejection forecasts match',()=>{
 for(const {forecast,receipt,reference} of pairs){
  for(const i of [0,1]){
   const changed=structuredClone(reference);
   const rejected=changed.reports[i].find(r=>r[1]==='MCPD_REJECTED');
   rejected[2]=rejected[2]==='01020036'?'0107172c':'01020036';
   assert.throws(()=>checkPair(forecast,receipt,changed));
   const shifted=structuredClone(receipt);
   const counts=shifted.summaries[i].counts;
   counts.MCPD_REJECTED--;
   counts.SYNTAX_REJECTED=(counts.SYNTAX_REJECTED??0)+1;
   assert.throws(()=>checkPair(forecast,shifted,reference));
   const truncated=structuredClone(receipt);
   truncated.summaries[i].observations--;
   assert.throws(()=>checkPair(forecast,truncated,reference));
  }
 }
});
