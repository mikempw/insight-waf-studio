import assert from 'node:assert/strict';
import test from 'node:test';
import {runInNewContext} from 'node:vm';
import {createHash} from 'node:crypto';
import {report} from '../scripts/rc88-full-report.mjs';
import {selectCases} from './ve-corpus.mjs';
import {workerBytes} from './rc88-cross-trial.mjs';
import {acceptedReview} from '../public/rc88-accepted-review.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const {report:{version,build,receipts},rows}=await report();
const cases=receipts.flatMap(({part})=>selectCases('rc88-full-asm-'+part));
const inputs=({modules,index})=>({version,build,modules,base:modeledBaseline(modules),change:cases[index].text});

function worker(){
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(workerBytes(),ctx);
 return async data=>{
  ctx.result=null;
  await ctx.onmessage({data});
  return ctx.result;
 };
}

function held(result){
 assert.ok(Object.isFrozen(result));
 assert.equal(result.blocked,true);
 for(const field of ['nativeVerified','eligible','deploymentEnabled','rollbackVerified'])assert.equal(result[field],false);
}

test('review only the 511 accepted strict holds on both VE profiles and replay their negative controls',async()=>{
 const inspect=worker(),counts={};
 let structural=0,proofs=0,controls=0;
 for(const row of rows){
  const input=inputs(row);
  assert.equal(hash(input.change),row.sha256);
  const runs=[];
  const result=await acceptedReview(input,async data=>{
   const tx=await inspect(data);
   runs.push({data,tx});
   return tx;
  });
  if(row.strict!=='REVIEW'||row.native!=='ACCEPTED'){
   assert.equal(result,null);
   assert.equal(runs.length,0);
   continue;
  }
  assert.ok(result,row.modules+' '+row.index);
  held(result);
  counts[result.kind]=(counts[result.kind]||0)+1;
  assert.equal(JSON.stringify(result).includes('@EPHEMERAL@'),false);
  if(row.template){
   assert.equal(result.kind,'CREDENTIAL_REQUIRED');
   assert.equal(result.alternative,null);
   assert.equal(runs.length,0);
   continue;
  }
  assert.equal(runs[0].tx.status,'REVIEW');
  assert.equal(runs[0].tx.rollback_gate.verified,false);
  if(result.kind==='FIRST_USE_BLOCKED'){
   assert.equal(result.alternative,null);
   assert.equal(runs.length,1);
   assert.match(input.change,/^sys provision sslo /);
   continue;
  }
  const alt=result.alternative;
  held(alt);
  assert.equal(alt.strict,true);
  assert.equal(alt.negativeControlRejected,true);
  assert.equal(hash(alt.base),alt.baselineSha256);
  assert.equal(hash(alt.change),alt.proposalSha256);
  assert.ok(input.base!==alt.base||input.change!==alt.change);
  if(result.kind==='SERVICE_CORRECTION')assert.notEqual(input.change,alt.change);
  if(result.kind==='OTHER_PROFILE')assert.notEqual(input.modules,alt.modules);
  if(result.kind==='CURRENT_SETTING')assert.ok(alt.base.startsWith(modeledBaseline(alt.modules))&&alt.base!==modeledBaseline(alt.modules));
  const [,generated,supplied,negative,original,broken]=runs;
  proofs++;
  assert.equal(generated.tx.generated_rollback.script,alt.undo);
  assert.equal(supplied.tx.change_report.sha256.rollback,hash(alt.undo));
  assert.equal(supplied.tx.manual_rollback.status,'PASS');
  assert.equal(supplied.tx.rollback_gate.verified,true);
  if(result.structuralMatch){
   structural++;
   assert.equal(original.data.base,input.base);
   assert.equal(original.data.change,input.change);
   assert.equal(original.tx.manual_rollback.matches_baseline,true);
   assert.equal(original.tx.manual_rollback.status,'REVIEW');
   assert.equal(original.tx.rollback_gate.verified,false);
  }else{
   assert.equal(result.kind,'CURRENT_SETTING');
   assert.equal(runs.length,4);
  }
  for(const control of [negative,broken].filter(Boolean)){
   controls++;
   assert.equal(control.tx.status,'FAIL');
   assert.equal(control.tx.manual_rollback.matches_baseline,false);
   assert.ok(control.tx.manual_rollback.residual_objects.length>0);
   assert.equal(control.tx.rollback_gate.verified,false);
  }
 }
 assert.deepEqual(counts,{OTHER_PROFILE:407,SERVICE_CORRECTION:94,CURRENT_SETTING:6,
  FIRST_USE_BLOCKED:2,CREDENTIAL_REQUIRED:2});
 assert.deepEqual([proofs,structural,controls],[507,501,1008]);
});

test('reject changed input, incomplete controls, contradictory coverage and borrowed inverse results',async()=>{
 const input=inputs(rows.find(r=>r.index===319&&r.modules==='asm,ltm'));
 const inspect=worker();
 for(const patch of [{change:input.change+' '},{version:'17.5.1.5'},{build:'0.0.23'},{modules:'apm,ltm'},{base:input.base+' '}]){
  let called=false;
  assert.equal(await acceptedReview({...input,...patch},()=>{called=true}),null);
  assert.equal(called,false);
 }
 const trials=[
  [0,t=>t.network_objects=50],
  [0,t=>t.change_report.sha256.proposal='0'.repeat(64)],
  [1,t=>t.change_report.rollback.generated='FAIL'],
  [1,t=>t.change_report.net_changes=0],
  [1,t=>t.change_report.changes=[]],
  [2,t=>t.generated_rollback.matches_baseline=false],
  [1,t=>t.generated_rollback.script+='delete ltm node /Common/qa_missing\n'],
  [2,t=>t.manual_rollback.steps[0].object='ltm'],
  [2,t=>t.manual_rollback.coverage.gap_count=1],
  [3,t=>t.manual_rollback.residual_objects.fill('unrelated')],
  [3,t=>t.manual_rollback.matches_baseline=true],
  [4,t=>t.manual_rollback.status='PASS'],
  [4,t=>t.rollback_gate.verified=true],
  [5,t=>t.change_report.sha256.rollback='0'.repeat(64)],
  [5,(_t,request)=>request.change+=' ']
 ];
 for(const [step,mutate] of trials){
  const request={...input};
  let call=0,reached=false;
  const result=await acceptedReview(request,async data=>{
   const tx=await inspect(data);
   if(call++===step){reached=true;mutate(tx,request)}
   return tx;
  });
  assert.equal(reached,true);
  assert.equal(result,null,String(mutate));
 }
 assert.equal(await acceptedReview(input,async()=>{throw Error('Worker interrupted')}),null);
});
