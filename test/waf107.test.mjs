import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {asm34} from './rc34-asm.mjs';
import {splitWaf107} from './waf107-split.mjs';
import {explicitCreate,explicitDelete} from './attended-waf-explicit.mjs';
import {matchesWafFixturePair} from '../lib/waf-fixture106.mjs';
import {taskComparison} from '../public/task-comparison.mjs';
import {documentOf} from '../public/document.mjs';
import {verifyWafRelease,wafReleaseExample,replayWafLifecycle,reviews} from '../public/waf-task-review.mjs';

const [policy,attachment,signature]=reviews.map(r=>r.task);
const text=file=>readFileSync(new URL('../'+file,import.meta.url),'utf8');
const hash=s=>createHash('sha256').update(s).digest('hex');
const limits=report=>{
 for(const key of ['nativeVerified','rollbackVerified','deploymentEnabled','productionApproved',
  'trafficVerified','policyContentVerified','liveTargetChecked'])assert.equal(report[key],false,key);
};
function blocked(task,mutate){
 const example=wafReleaseExample(task);
 mutate(example);
 const report=verifyWafRelease(task,example);
 assert.equal(report.status,'BLOCK',String(mutate));
 assert.equal(report.localReleaseMatched,false);
 assert.deepEqual(report.restore,[]);
 assert.deepEqual(report.restoreDiff,[]);
 assert.ok(report.blockers.length);
 limits(report);
}

test('each WAF release checks a single intended change, post-image, drift and exact recovery locally',()=>{
 for(const {task} of reviews){
  const input=wafReleaseExample(task),snapshot=structuredClone(input);
  const result=verifyWafRelease(task,input);
  assert.deepEqual(input,snapshot);
  assert.equal(result.status,'REVIEW');
  assert.equal(result.localReleaseMatched,true);
  assert.equal(result.localRestoreCompared,true);
  limits(result);
  assert.equal(result.diff.length,1);
  assert.equal(result.restoreDiff.length,1);
  for(const mutate of [
   r=>r.modules='apm,ltm',r=>r.version='21.1',r=>r.build='other',
   r=>r.original.active=false,r=>r.applied.isModified=true,r=>r.applied.active=false,
   r=>r.applied.policy='other',r=>r.applied.blockingMode='disabled',
   r=>r.rollbackFrom.isModified=true,r=>r.restored.policy='other',r=>r.restored.isModified=true
  ])blocked(task,mutate);
  for(const patch of [{commands:['arbitrary']},{credentials:'marker'},{applied:{...input.applied,unexpected:'marker'}}])
   assert.throws(()=>verifyWafRelease(task,{...input,...patch}),e=>!e.message.includes('marker'));
 }
});

test('completion of a policy import alone cannot establish application or recovery',()=>{
 for(const task of [policy,signature])for(const field of ['imported','rollbackImported']){
  for(const mutate of [
   r=>r[field].status='PENDING',r=>r[field].status='FAILED',r=>r[field].warningCount=1,
   r=>r[field].policy='other',r=>r[field].enforcementMode='invalid'
  ])blocked(task,mutate);
  const missing=wafReleaseExample(task);
  delete missing[field];
  assert.throws(()=>verifyWafRelease(task,missing));
 }
 blocked(policy,r=>r.applied=structuredClone(r.original));
 blocked(policy,r=>r.rollbackFrom=structuredClone(r.original));
 blocked(policy,r=>r.restored=structuredClone(r.applied));
 blocked(policy,r=>r.change.before='blocking');
});

test('attachment requires an active explicit binding, published listener policy and unchanged dependencies',()=>{
 for(const mutate of [
  r=>r.applied.listener.virtualServer='/Common/other',r=>r.original.listener.wafPolicy='/Common/other',
  r=>r.applied.listener.wafPolicy=null,r=>r.applied.listener.attached=false,
  r=>r.applied.listener.published=false,r=>r.applied.listener.rule='other',
  r=>r.applied.listener.strategy='best-match',r=>r.applied.listener.profiles.pop(),
  r=>r.applied.listener.listenerPolicy='/Common/other',r=>r.restored.listener.wafPolicy=r.change.after,
  r=>r.rollbackFrom.listener.wafPolicy='/Common/other',r=>r.change.before='/Common/previous'
 ])blocked(attachment,mutate);
 const merge=wafReleaseExample(attachment);
 for(const state of [merge.original,merge.applied,merge.rollbackFrom,merge.restored]){
  state.enforcementMode='transparent';state.blockingMode='disabled';
 }
 const result=verifyWafRelease(attachment,merge);
 assert.equal(result.status,'BLOCK');
 assert.match(result.blockers.join(' '),/Fixture 44/);
 for(const state of [merge.applied,merge.rollbackFrom]){
  state.enforcementMode='blocking';state.blockingMode='enabled';
 }
 assert.match(verifyWafRelease(attachment,merge).blockers.join(' '),/Fixture 44.*detached policy/);
});

test('the recorded mode discrepancy cannot be hidden by supplying consistently blocking observations',()=>{
 const raw=['first','second'].map(slot=>text('evidence/waf-lifecycle-'+slot+'.json'));
 assert.equal(matchesWafFixturePair(raw),true);
 const input=wafReleaseExample(attachment);
 input.change.after='/Common/qa_guard';
 for(const phase of ['original','applied','rollbackFrom','restored']){
  input[phase].policy='qa_guard';
  if(input[phase].listener.wafPolicy)input[phase].listener.wafPolicy=input.change.after;
 }
 assert.equal(verifyWafRelease(attachment,input).localReleaseMatched,true);
 const run=patch=>verifyWafRelease(attachment,input,documentOf(JSON.stringify({
  policy:{name:'qa_guard',partition:'Common',fullPath:input.change.after,enforcementMode:'blocking',
   extension:'draft-private-field',...patch}
 })));
 for(const receipt of raw.map(s=>JSON.parse(s))){
  const {requested,observed}=receipt.rejectedForDeployment;
  assert.equal(requested,'disabled');
  assert.equal(input.applied.blockingMode,observed);
  const mismatch=run({enforcementMode:'transparent'});
  assert.equal(mismatch.status,'BLOCK');
  assert.equal(mismatch.draftCompared,true);
  assert.match(mismatch.blockers.join(' '),/draft requests transparent.*export shows blocking.*fixture 44/);
  assert.deepEqual(mismatch.restore,[]);
  assert.deepEqual(mismatch.restoreDiff,[]);
  assert.ok(!JSON.stringify(mismatch).includes('draft-private-field'));
  limits(mismatch);
 }
 for(const patch of [{name:'other'},{partition:'Other'},{fullPath:'/Other/qa_guard'},{enforcementMode:null}])
  assert.equal(run(patch).status,'BLOCK');
 for(const name of ['qa_guard',input.change.after]){
  const comparison=run({name});
  assert.equal(comparison.status,'REVIEW');
  assert.equal(comparison.draftCompared,true);
  limits(comparison);
 }
});

test('a supplied signature result cannot silently override the active inline draft',()=>{
 const input=wafReleaseExample(signature);
 const run=patch=>verifyWafRelease(signature,input,documentOf(JSON.stringify({policy:{
  name:input.change.policy,enforcementMode:'blocking',signatures:[
   {signatureId:input.change.signatureId,performStaging:false,enabled:true,...patch}]
 }})));
 assert.equal(run({}).status,'REVIEW');
 for(const patch of [{performStaging:true},{performStaging:undefined},{enabled:false},{block:false}]){
  const result=run(patch);
  assert.equal(result.status,'BLOCK');
  assert.match(result.blockers.join(' '),/inline override/);
  assert.deepEqual(result.restore,[]);
  limits(result);
 }
});

test('the supplied blocking observation cannot override a contradictory attack signature violation in the draft',()=>{
 const input=wafReleaseExample(signature);
 const named={name:'VIOL_ATTACK_SIGNATURE',block:true};
 const run=settings=>verifyWafRelease(signature,input,documentOf(JSON.stringify({policy:{
  name:input.change.policy,enforcementMode:'blocking',signatures:[{signatureId:input.change.signatureId,performStaging:false}],
  'blocking-settings':settings
 }})));
 const other={name:'VIOL_METHOD',block:false};
 assert.equal(run({violations:[other,named]}).localReleaseMatched,true);
 for(const settings of [null,{$ref:'unresolved'},{$action:'delete',violations:[named]},
  ...[[{...named,block:false}],[{...named,block:'true'}],[named,named],[{...named,$action:'delete'}],
   [{...named,$ref:'private-reference'}],null].map(violations=>({violations}))]){
  const result=run(settings);
  assert.equal(result.status,'BLOCK');
  assert.equal(result.localReleaseMatched,false);
  assert.match(result.blockers.join(' '),/VIOL_ATTACK_SIGNATURE/);
  assert.deepEqual(result.restore,[]);
  assert.deepEqual(result.restoreDiff,[]);
  assert.ok(!JSON.stringify(result).includes('private-reference'));
  limits(result);
 }
});

test('installed signature, revision, membership and effective flags remain distinct from inline overrides',()=>{
 for(const mutate of [
  r=>r.original.installed.signatureId++,r=>r.applied.installed.isUserDefined=true,
  r=>r.applied.rule.inPolicy=false,r=>r.applied.installed.revision='2',r=>r.applied.rule.signatureId++,
  r=>r.applied.rule.revision=null,r=>r.applied.rule.enabled=false,r=>r.applied.rule.performStaging=true,
  r=>r.applied.rule.block=false,r=>r.applied.rule.alarm=false,r=>r.applied.attackSignatureBlock=false,
  r=>r.imported.rule.revision='2',r=>r.rollbackImported.rule.enabled=false,
  r=>r.rollbackFrom.rule.alarm=false,r=>r.restored.rule.performStaging=false,
  r=>r.restored.installed.revision='2',r=>r.change.before=null
 ])blocked(signature,mutate);
 const out=wafReleaseExample(signature);
 out.applied.installed=null;
 assert.throws(()=>verifyWafRelease(signature,out));
});

// Execute the bundled worker itself. Mock only the browser transport and
// optionally corrupt a report after the WASM engine has returned.
async function replay(mutate=()=>{},run=replayWafLifecycle){
 const descriptor=Object.getOwnPropertyDescriptor(globalThis,'Worker');
 let closed=0;
 const program=text('public/offline-worker.js');
 globalThis.Worker=class{
  constructor(path){
   assert.equal(path,'/offline-worker.js');
   this.context={TextEncoder,TextDecoder,atob,postMessage:message=>{
    const tx=structuredClone(message);
    mutate(tx);
    this.onmessage({data:tx});
   }};
   runInNewContext(program,this.context);
  }
  postMessage(data){
   assert.equal(data.strict,true);
   assert.equal(data.network,'');
   this.context.onmessage({data});
  }
  terminate(){closed++}
 };
 try{return await run()}
 finally{
  if(descriptor)Object.defineProperty(globalThis,'Worker',descriptor);
  else delete globalThis.Worker;
  assert.equal(closed,1);
 }
}
test('real WASM replays both inverses but honors the observed fixture 44 mismatch on both recorded targets',async()=>{
 const pair=['first','second'].map(slot=>text('evidence/waf-lifecycle-'+slot+'.json'));
 assert.ok(matchesWafFixturePair(pair));
 const report=await replay();
 limits(report);
 limits(report.split);
 assert.equal(report.split.status,'BLOCK');
 assert.equal(report.split.change,splitWaf107().service.change);
 assert.equal(report.split.manualBaselineMatched,true);
 assert.deepEqual(report.split.gaps.map(g=>g[2]),[['PARTIAL_MODEL'],['LTM_POLICY_SCOPE']]);
 const {records}=report;
 assert.deepEqual(records.map(r=>r.status),['REVIEW','BLOCK','REVIEW','REVIEW']);
 assert.deepEqual(records.map(r=>r.change),[asm34[0].text,asm34[12].text,explicitCreate,asm34[0].text]);
 assert.equal(records[2].inverse,explicitDelete);
 assert.equal(records[0].inverse.split('\n').length,7);
 for(const row of records){limits(row);assert.equal(row.modeledRollback,true)}
 for(const raw of pair){
  const receipt=JSON.parse(raw);
  assert.deepEqual(records.map(r=>r.fixture),receipt.fixtures);
  assert.deepEqual(records.map(r=>r.observed==='blocking'?'enabled':'disabled'),receipt.blockingModes);
  assert.deepEqual(records.slice(0,2).map(r=>hash(r.change)),receipt.proposals);
  assert.equal(hash(records[2].change),receipt.detachedCreate);
  assert.equal(hash(records[2].inverse),receipt.detachedDelete);
  assert.equal(records[1].requested,'transparent');
  assert.equal(records[1].observed,'blocking');
 }
});
test('wizard keeps the recorded direct create, blocked merge and split recovery separate',async()=>{
 const el=(tag,textContent='')=>({tag,textContent,children:[],append(...nodes){this.children.push(...nodes)},
  replaceChildren(...nodes){this.children=nodes},setAttribute(){}});
 const all=n=>[n,...n.children.flatMap(all)];
 const content=el('div'),drafts=new Map();
 taskComparison({module:'asm',task:attachment,el,content,drafts,work:{state:()=>({})}});
 const button=all(content).find(n=>n.textContent==='Replay recorded WAF examples offline');
 await replay(undefined,button.onclick);
 const lines=all(content).map(n=>n.textContent).join(' ');
 assert.match(lines,/Fixture 44 is blocked/);
 assert.match(lines,/Direct creation kept the policy transparent on both VEs/);
 const section=all(content).find(n=>n.children[0]?.textContent==='Transparent mode · separate policy and service · blocked');
 const details=all(section).map(n=>n.textContent).join(' ');
 assert.match(details,/Recorded on disposable copies of both VEs\./);
 assert.match(details,/No traffic was tested/);
 assert.match(details,/Deployment stays blocked/);
 assert.match(details,/Never remove a pre-existing policy/);
 assert.deepEqual(all(section).filter(n=>n.tag==='pre').map(n=>n.textContent),[splitWaf107().service.change]);
 assert.equal(drafts.size,0);
 assert.ok(!button.disabled);
 await replay(tx=>{if(tx.status==='REVIEW')tx.rollback_gate.verified=true},button.onclick);
 const failed=all(content).map(n=>n.textContent).join(' ');
 assert.match(failed,/Local replay failed/);
 assert.doesNotMatch(failed,/The policy stayed transparent|Direct creation kept the policy transparent/);
});

test('unbound commands, modified inverses, residual objects or worker errors cannot pass',async()=>{
 await assert.rejects(replayWafLifecycle('custom'));
 await assert.rejects(replay(tx=>tx.change_report.sha256.proposal='0'.repeat(64)));
 await assert.rejects(replay(tx=>tx.generated_rollback.script+='extra'));
 await assert.rejects(replay(tx=>{if(tx.manual_rollback.status==='PASS')tx.manual_rollback.residual_objects.push('other')}));
 await assert.rejects(replay(tx=>{if(tx.manual_rollback.status==='PASS')tx.manual_rollback.steps.reverse()}));
 for(const edit of [r=>r.rollback_gate.verified=true,r=>r.manual_rollback.steps.reverse(),
  r=>r.change_report.sha256.baseline='0'.repeat(64),r=>r.coverage.gaps.pop()]){
  await assert.rejects(replay(tx=>{if(tx.status==='REVIEW')edit(tx)}),/split policy replay/);
 }
});

test('wizard compares synthetic observations without opening an editor, persisting input or keeping stale results',()=>{
 const el=(tag,textContent='')=>({tag,textContent,children:[],append(...nodes){this.children.push(...nodes)},
  replaceChildren(...nodes){this.children=nodes},setAttribute(){}});
 const all=n=>[n,...n.children.flatMap(all)];
 for(const {task} of reviews){
  const content=el('div'),drafts=new Map();
  taskComparison({module:'asm',task,el,content,drafts,work:{state:()=>({})}});
  const form=content.children.find(n=>n.children[0]?.textContent==='Check WAF release and recovery locally');
  const input=all(form).find(n=>n.tag==='textarea');
  const button=all(form).find(n=>n.textContent==='Check release and recovery');
  const report=()=>all(form).map(n=>n.textContent).join(' ');
  button.onclick();
  assert.match(report(),/Supplied fields match/);
  input.value='{"change":1,"change":2}';
  input.oninput();
  assert.doesNotMatch(report(),/Supplied fields match/);
  button.onclick();
  assert.match(report(),/Duplicate JSON key/);
  assert.equal(drafts.size,0);
 }
});
