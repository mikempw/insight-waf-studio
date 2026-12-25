// Use full strict WASM reports so all fields other than the isolated mutation
// remain legitimate. No device calls, controller files or customer inputs.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {generateMerge,replayConfig,modeledBaseline} from '../public/merge-generator.mjs';
import {mergeRecovery,boundMergeRecovery} from '../public/rollback-evidence.mjs';
import {reviewOptions} from '../public/rc88-review-editor.mjs';
import {recoveryReview} from '../public/rc88-recovery-review.mjs';
import {acceptedReview,correctionRisk} from '../public/rc88-accepted-review.mjs';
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
 const probes=entries.filter(e=>e.service&&e.profile==='asm,ltm');
 assert.equal(probes.length,31);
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

test('ASM-only inverse evidence stays scoped to each of the 18 declarations and four measured renames',async()=>{
 const entries=(await reviewOptions()).filter(e=>e.service&&e.row.findings.includes('LTM_POLICY_SCOPE'));
 assert.equal(entries.length,18);
 const seen=new Set();
 for(const {service,row} of entries){
  const original=generateServiceFix(service.index).original;
  const code=row.findings.includes('ASM_DISABLED')?'ASM_DISABLED':'ASM_ASSOCIATION';
  for(const prefix of [53,54].includes(service.index)?['qa','vx','shopwest']:['qa']){
   const change=original.replaceAll('/Common/qa_','/Common/'+prefix+'_');
   seen.add(hash(change));
   assert.equal(correctionRisk(change,'asm,gtm,ltm'),null);
   assert.equal(correctionRisk(change+' ','asm,ltm'),null);
   for(const modules of ['asm,ltm','apm,ltm']){
    const input={version:'17.5.1.6',build:'0.0.25',modules,base:modeledBaseline(modules),change};
    const active=modules==='asm,ltm';
    assert.equal(correctionRisk(change,modules),active?code:null);
    const reports=[];
    const result=await acceptedReview(input,async request=>{
     const tx=await inspect(request);
     if(request.change===change&&request.base===input.base)reports.push(tx);
     return tx;
    });
    assert.equal(result?.kind,'SERVICE_CORRECTION');
    assert.ok(result.structuralMatch&&result.blocked&&!result.rollbackVerified&&!result.eligible&&!result.deploymentEnabled);
    assert.equal(result.message.includes('traffic risk ('+code+')'),active);
    assert.ok(result.alternative?.strict&&result.alternative.negativeControlRejected);
    assert.equal(reports.length,3);
    for(const tx of reports){
     assert.equal(tx.forward_status,active?'PASS':'REVIEW');
     assert.equal(tx.change_report.decision,'BLOCK');
     assert.equal(tx.rollback_gate.verified,active&&tx.status!=='FAIL');
     if(active)assert.ok(tx.change_report.factors.some(f=>f.code===code&&f.points===80));
    }
    assert.equal(reports.filter(tx=>tx.status==='FAIL').length,1);
   }
  }
 }
 assert.equal(seen.size,22);
});

test('mode 9 requires complete supplied inverse evidence before crediting a separate service alternative',async()=>{
 const entry=(await reviewOptions()).find(e=>e.source==='ltm-web #3'&&e.profile==='asm,ltm');
 const valid=await recoveryReview(entry.source,inspect);
 assert.equal(valid.status,'ALTERNATIVE');
 assert.equal(valid.held.strict,'PASS');
 assert.equal(valid.held.risk,'ASM_ASSOCIATION');
 assert.equal(valid.held.decision,'BLOCK');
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
