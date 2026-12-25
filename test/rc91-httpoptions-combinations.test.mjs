// Synthetic Cartesian checks only. These services are distinct from the VE receipts.
import assert from 'node:assert/strict';
import test from 'node:test';
import {httpOptionsDraft,checkedHttpOptions} from '../public/rc91-httpoptions-builder.mjs';
import {recordedMerge} from '../public/merge-generator.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';

test('a modeled WAF attachment inverse cannot transfer to a preexisting HTTP service node',async()=>{
 const {inspect,target}=editInspector(false,'merge');
 for(const mode of ['plain','cookie']){
  const modules='asm,ltm';
  const {base,text}=httpOptionsDraft('waf-'+mode+'-configured',modules);
  const prior=base+'ltm node /Common/stick91_a { address 192.0.2.73 }\n';
  const fresh=await inspect(base,text);
  assert.equal(fresh.status,'PASS');
  assert.equal(fresh.change_report.decision,'REVIEW');
  const edited=await inspect(prior,text);
  assert.equal(edited.status,'REVIEW');
  assert.ok(edited.findings.some(f=>f.code==='WAF_ATTACHMENT_SCOPE'));
  assert.equal(edited.rollback_gate.verified,false);
  const ref=await recordedMerge(prior,text,modules,target,edited);
  assert.ok(!ref.match&&!ref.eligible);
  const stale=await inspect(prior,text,fresh.generated_rollback.script);
  assert.equal(stale.status,'FAIL');
  assert.equal(stale.rollback_gate.verified,false);
 }
});

test('an explicit proxy cannot delete a resolver, profile or protection object from the existing baseline',async()=>{
 const {inspect,target}=editInspector(false,'merge');
 for(const [group,modules] of [['waf','asm,ltm'],['access','apm,ltm']])for(const mode of ['plain','cookie']){
  const {base,text}=httpOptionsDraft(group+'-'+mode+'-explicit-linked',modules);
  const fresh=await inspect(base,text);
  assert.ok(fresh.rollback_gate.verified&&fresh.change_report.decision==='BLOCK');
  const undo=fresh.generated_rollback.script;
  const objects=text.trimEnd().split('\n').filter(s=>
   /^(net dns-resolver|ltm profile http|ltm policy|asm policy|apm profile access|apm policy access-policy) /.test(s));
  assert.equal(objects.length,4);
  for(const declaration of objects){
   const prior=base+declaration+'\n';
   const edited=await inspect(prior,text);
   assert.notEqual(edited.status,'PASS',declaration);
   assert.equal(edited.rollback_gate.verified,false);
   const ref=await recordedMerge(prior,text,modules,target,edited);
   assert.ok(!ref.match&&!ref.eligible);
   const stale=await inspect(prior,text,undo);
   assert.equal(stale.status,'FAIL',declaration);
   assert.equal(stale.rollback_gate.verified,false);
   assert.equal(stale.manual_rollback.matches_baseline,false);
  }
 }
});

test('HTTP option combinations preserve explicit choices without inheriting an appliance observation',async()=>{
 const {inspect,target}=editInspector(false,'merge');
 const toggles=['disabled','enabled'];
 const inputs=new Set();
 for(const group of ['http','https']){
  const modules=group==='http'?'asm,ltm':'apm,ltm';
  const {base,text,request}=httpOptionsDraft(group+'-configured',modules);
  for(const insert of toggles)for(const accept of toggles)for(const transform of toggles)
  for(const rewrite of ['none','matching','all','nodes'])
  for(const req of ['sustain','rechunk'])for(const res of ['sustain','rechunk','unchunk']){
   const change=text.replaceAll('stick91_','labmatrix_')
    .replace('insert-xforwarded-for enabled','insert-xforwarded-for '+insert)
    .replace('accept-xff disabled','accept-xff '+accept)
    .replace('oneconnect-transformations enabled','oneconnect-transformations '+transform)
    .replace('redirect-rewrite matching','redirect-rewrite '+rewrite)
    .replace('request-chunking rechunk','request-chunking '+req)
    .replace('response-chunking rechunk','response-chunking '+res);
   assert.ok(!inputs.has(change));inputs.add(change);
   const tx=await inspect(base,change,undefined,JSON.stringify(request));
   assert.equal(tx.status,'PASS');
   assert.ok(tx.rollback_gate.verified&&!tx.native_verified);
   const ref=await recordedMerge(base,change,modules,target,tx);
   assert.ok(!ref.match&&!ref.eligible);
   const trace=checkedHttpOptions(tx.flow.after);
   assert.equal(trace.status,'CONFIGURED');
   assert.deepEqual([trace.insert_xforwarded_for,trace.accept_xff,trace.oneconnect_transformations],
    [insert,accept,transform].map(x=>x==='enabled'));
   assert.deepEqual([trace.client_ssl,trace.redirect_rewrite,trace.request_chunking,trace.response_chunking],
    [group==='https',rewrite,req,res]);
   assert.ok(!trace.headers_verified&&!trace.traffic_verified&&!trace.native_verified);
   const undo=tx.generated_rollback.script;
   const restored=await inspect(base,change,undo);
   assert.ok(restored.manual_rollback.matches_baseline&&restored.rollback_gate.verified);
  }
 }
 assert.equal(inputs.size,384);
});
