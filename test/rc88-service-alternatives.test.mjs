import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {warningExamples,verifiedAlternative} from '../public/verified-alternatives.mjs';

const context={TextEncoder,TextDecoder,atob,postMessage:r=>context.result=r};
runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),context);
const keys=['ltm/Pool monitor','ltm/Create pool','ltm/Create virtual server','asm/Policy attachment'];
async function verify(change,flow=''){
 context.result=null;
 await context.onmessage({data:{change,mode:1,strict:true,flow,network:'',target:'17.5.1.6',
  base:'sys global-settings { hostname lab.example.invalid }\n'}});
 return context.result;
}

test('a conflicting service or rollback report cannot expose a verified alternative',async()=>{
 for(const key of keys){
  const [{text}]=warningExamples(key);
  const original=await verify(text);
  const alt=await verifiedAlternative(text,original,verify);
  const fixed=await verify(alt.candidate);
  for(const alter of [
   r=>r.change_report.rollback.gate.verified=false,
   r=>r.change_report.rollback.generated='FAIL',
   r=>r.change_report.coverage_gaps=1,
   r=>r.change_report.finding_count=1,
   r=>r.change_report.factors.push({code:'ROLLBACK_BLOCKED'}),
   r=>r.change_report.traffic.rollback_matches=false,
   r=>r.change_report.pools[0].after.disabled=2,
   r=>r.change_report.impact.untested_virtuals=0,
   r=>r.virtual_impact.servers[0].after.destination='/Common/198.51.100.91:8443',
   r=>r.virtual_impact.servers[0].after.pool='/Common/other'
  ]){
   const changed=structuredClone(fixed);
   alter(changed);
   assert.equal(await verifiedAlternative(text,original,async()=>changed),null,String(alter));
  }
 }
});

test('every corrected service detects missing pool references and disabled members, then recovers without claiming runtime behavior',async()=>{
 const controls=new Set();
 let total=0;
 for(const {text} of keys.flatMap(warningExamples)){
  const original=await verify(text);
  const alt=await verifiedAlternative(text,original,verify);
  assert.match(alt.behavior,/No traffic was tested by this merge/);
  const {candidate}=alt;
  const port=Number(candidate.match(/ destination \/Common\/198\.51\.100\.91:(80|443) /)[1]);
  const flow=JSON.stringify({source:'192.0.2.99',destination:'198.51.100.91',port,protocol:'tcp'});
  const missing=candidate.replace(/(ltm virtual [^\n]+ pool )\/Common\/qa_pool/,'$1/Common/missing');
  const disabled=candidate.replaceAll(/(\/Common\/qa_[ab]:8443 \{)/g,'$1 state user-down ');
  assert.notEqual(missing,candidate);
  assert.notEqual(disabled,candidate);
  const waf=candidate.includes('asm policy ');
  for(const change of [missing,disabled]){
   const r=await verify(change,flow);
   assert.equal(r.native_verified,false);
   assert.equal(r.change_report.decision,'BLOCK');
   assert.equal(r.rollback_gate.verified,false);
   if(change===missing){
    assert.ok(r.findings.some(f=>f.code==='UNRESOLVED'));
    assert.equal(r.flow.after.outcome,waf?'UNRESOLVED_POLICY':'UNRESOLVED_POOL');
   }else{
    assert.equal(r.change_report.pools[0].after.disabled,2);
    assert.equal(r.flow.after.outcome,waf?'UNRESOLVED_POLICY':'NO_CANDIDATES');
   }
  }
  const restored=await verify(candidate,flow);
  assert.equal(restored.change_report.pools[0].after.disabled,0);
  assert.equal(restored.flow.after.outcome,waf?'UNRESOLVED_POLICY':'POOL');
  assert.equal(restored.flow.rollback.matches_modeled_path,true);
  assert.equal(restored.native_verified,false);
  assert.equal(restored.status,waf||candidate.includes('rate-limit ')?'REVIEW':'PASS');
  const merge=await verify(candidate);
  assert.equal(merge.generated_rollback.script,alt.undo);
  assert.equal(merge.rollback_gate.verified,true);
  assert.equal(merge.change_report.decision,'REVIEW');
  controls.add(alt.destination);
  total++;
 }
 assert.equal(total,47);
 assert.equal(controls.size,22);
});
