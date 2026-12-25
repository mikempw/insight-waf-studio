// Use full strict WASM reports so all fields other than the isolated mutation
// remain legitimate. No device calls, controller files or customer inputs.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {generateMerge,replayConfig} from '../public/merge-generator.mjs';
import {mergeRecovery,boundMergeRecovery} from '../public/rollback-evidence.mjs';
import {reviewOptions} from '../public/rc88-review-editor.mjs';
import {recoveryReview} from '../public/rc88-recovery-review.mjs';
import {acceptedReview} from '../public/rc88-accepted-review.mjs';
import {generateServiceFix} from '../public/rc88-service-fixes.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),worker);
async function inspect(data){
 worker.result=null;
 await worker.onmessage({data});
 const tx=structuredClone(worker.result);
 assert.equal(tx.mode,'merge');
 assert.equal(tx.strict,true);
 assert.equal(tx.native_verified,false);
 return tx;
}
const corruptions=[
 ['positive but incorrect command count',t=>t.generated_rollback.command_count++],
 ['unverified report gate',t=>t.change_report.rollback.gate.verified=false],
 ['contradictory coverage',t=>t.change_report.coverage_gaps++],
 ['missing journal status',t=>delete t.change_report.rollback.journal]
];

test('mode 1 rejects inconsistent generated evidence even with matching input and script digests',async()=>{
 const service=generateMerge({kind:'service',prefix:'checkout',first:'192.0.2.5',second:'192.0.2.6',vip:'198.51.100.88'});
 const node=limit=>'ltm node /Common/checkout_a { address 192.0.2.5 connection-limit '+limit+' }\n';
 for(const [base,change,action,count] of [[replayConfig,service,'delete',4],[replayConfig+node(1),node(2),'modify',1]]){
  const tx=await inspect({mode:1,base,change,target:'17.5.1.6',strict:true,network:''});
  assert.equal(tx.generated_rollback.command_count,count);
  assert.equal(tx.rollback_gate.source,'generated');
  assert.equal(mergeRecovery(tx),true);
  assert.equal(await boundMergeRecovery(tx,base,change),true);
  for(const [label,mutate] of [
   ...corruptions,
   ['mismatched action',t=>t.change_report.changes[0].action='delete'],
   ['wrong inverse target with fresh digest',t=>{
    const undo=t.generated_rollback;
    assert.ok(undo.script.startsWith(action+' '));
    undo.script=undo.script.replace('/Common/checkout_a','/Common/unrelated');
    assert.notEqual(undo.script,tx.generated_rollback.script);
    t.change_report.sha256.rollback=hash(undo.script);
   }]
  ]){
   const altered=structuredClone(tx);
   mutate(altered);
   assert.notDeepEqual(altered,tx);
   assert.equal(altered.change_report.sha256.rollback,hash(altered.generated_rollback.script));
   assert.equal(mergeRecovery(altered),false,action+' '+label);
   assert.equal(await boundMergeRecovery(altered,base,change),false,action+' '+label);
  }
 }
});

test('modeled service inverses retain the original traffic block under generated and supplied replay',async()=>{
 const entries=await reviewOptions();
 const probes=entries.filter(e=>e.service&&['MONITOR_ZERO','POOL_PRIORITY_CAPACITY','RATE_MASK_SCOPE'].includes(e.row.findings[0]));
 assert.equal(probes.length,29);
 const input=e=>({version:'17.5.1.6',build:'0.0.25',base:replayConfig,modules:e.profile,
  change:generateServiceFix(e.service.index).original});
 for(const entry of probes){
  const example=await acceptedReview(input(entry),inspect);
  assert.equal(example?.kind,'SERVICE_CORRECTION',entry.source);
  assert.ok(example.message.includes(entry.row.findings[0]));
  assert.ok(example.structuralMatch&&example.blocked&&!example.eligible&&!example.rollbackVerified&&!example.deploymentEnabled);
  assert.ok(example.alternative.strict&&example.alternative.negativeControlRejected);
 }
 const original=input(probes[0]);
 for(const mode of [1,9])for(const corrupt of [
  r=>r.decision='READY_FOR_REVIEW',
  r=>r.factors.find(f=>f.points===80).code='OTHER',
  r=>r.factors.find(f=>f.points===80).points=20,
  r=>r.score++
 ]){
  let changed=false;
  const result=await acceptedReview(original,async data=>{
   const tx=await inspect(data);
   if(data.mode===mode&&data.change===original.change&&tx.status==='PASS'){
    corrupt(tx.change_report);
    changed=true;
   }
   return tx;
  });
  assert.ok(changed);
  assert.equal(result,null);
 }
});

test('mode 9 requires complete supplied inverse evidence before crediting a separate service alternative',async()=>{
 const entry=(await reviewOptions()).find(e=>e.source==='ltm-web #3'&&e.profile==='asm,ltm');
 const valid=await recoveryReview(entry.source,inspect);
 assert.equal(valid.status,'ALTERNATIVE');
 assert.equal(valid.held.strict,'REVIEW');
 assert.equal(valid.alternate.strict,'PASS');
 assert.ok(valid.blocked&&!valid.rollbackVerified);
 const input={version:'17.5.1.6',build:'0.0.25',base:replayConfig,modules:entry.profile,
  change:generateServiceFix(entry.service.index).original};
 const example=await acceptedReview(input,inspect);
 assert.equal(example.kind,'SERVICE_CORRECTION');
 assert.ok(example.alternative.strict&&example.blocked&&!example.rollbackVerified);
 for(const [label,mutate] of [
  ...corruptions,
  ['inconsistent supplied scope',t=>t.manual_rollback.coverage.clear--],
  ['missing final undo step',t=>t.manual_rollback.steps.pop()]
 ]){
  let changed=0;
  const altered=async data=>{
   const tx=await inspect(data);
   if(data.mode===9&&tx.status==='PASS'){
    assert.equal(tx.rollback_gate.source,'supplied');
    assert.ok(tx.manual_rollback.steps.length>1);
    assert.equal(tx.manual_rollback.steps.length,tx.generated_rollback.command_count);
    assert.equal(tx.change_report.sha256.rollback,hash(tx.generated_rollback.script));
    mutate(tx);
    changed++;
   }
   return tx;
  };
  const result=await recoveryReview(entry.source,altered);
  assert.equal(changed,1,label);
  assert.equal(result.status,'UNCONFIRMED',label);
  assert.equal(result.alternate,undefined,label);
  assert.ok(result.blocked&&!result.rollbackVerified&&!result.deploymentEnabled&&!result.eligible,label);
  assert.equal(await acceptedReview(input,altered),null,label);
  assert.equal(changed,2,label);
 }
 // Even the expected rejection of a deliberately incomplete inverse needs
 // evidence for every submitted command, including skipped steps.
 let shortened=false;
 assert.equal(await acceptedReview(input,async data=>{
  const tx=await inspect(data);
  if(!shortened&&data.mode===9&&tx.status==='FAIL'){
   assert.equal(tx.manual_rollback.steps.at(-1).status,'SKIPPED');
   tx.manual_rollback.steps.pop();
   shortened=true;
  }
  return tx;
 }),null);
 assert.ok(shortened);
});
