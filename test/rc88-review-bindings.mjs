// Node 24. Reproducible sidecar to rc88-review-report.mjs. The same cleanup
// script can fit many changes. A matching digest alone cannot close a case.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import snapshot from '../public/qualification-data.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';
import {cases86} from './rc86-cases.mjs';
import {serviceCriteria} from './rc88-service-criteria.mjs';
import {moduleCriteria} from './rc88-module-criteria.mjs';
import {replayBase} from './rc30-coverage.mjs';
import {expectedReviews} from './rc88-review-trial.mjs';
import receipts from './rc46-recovery.json' with {type:'json'};
import filter from './rc46-filter.json' with {type:'json'};

const hash=x=>createHash('sha256').update(x).digest('hex');
const version='17.5.1.6',build='0.0.25';
const key=(modules,digest)=>[version,build,modules,digest].join('/');

function verifier(){
 const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
 const bytes=readFileSync(new URL('./recorded-rc88/offline-worker.js',import.meta.url));
 assert.equal(hash(bytes),snapshot.engine);
 runInNewContext(bytes.toString(),worker);
 return async (base,change,undo)=>{
  worker.result=null;
  await worker.onmessage({data:{mode:undo?9:1,strict:true,base,change,network:'',
   target:version+(undo?'\n'+undo:'')}});
  const r=worker.result;
  assert.deepEqual([r.mode,r.target_version,r.strict,r.native_verified,r.status,r.rollback_gate.verified],
   ['merge',version,true,false,'PASS',true]);
  assert.equal(r.rollback_gate.source,undo?'supplied':'generated');
  const digest=r.change_report.sha256;
  assert.deepEqual([digest.baseline,digest.proposal],[hash(base),hash(change)]);
  if(undo){
   assert.equal(digest.rollback,hash(undo));
   assert.equal(r.manual_rollback.matches_baseline,true);
   assert.equal(r.manual_rollback.residual_objects.length,0);
   assert.equal(r.generated_rollback.script,undo);
  }else assert.ok(await boundMergeRecovery(r,base,change));
  return r;
 };
}

export async function reviewBindings(){
 const services=await serviceCriteria(),modules=await moduleCriteria();
 const inspect=verifier(),reports=expectedReviews(),inputs=cases86();
 const rows=[],proofs=new Map();
 for(const group of [services,modules])assert.deepEqual([group.version,group.build],[version,build]);
 async function candidate(profile,base,text,expectedUndo){
  const provisioned=Array.from(base.matchAll(/^sys provision (\w+) \{ level nominal \}$/gm),m=>m[1]).sort();
  assert.equal(provisioned.join(','),profile);
  const result=await inspect(base,text);
  const {script,command_count:commands}=result.generated_rollback;
  if(expectedUndo!==undefined)assert.equal(script,expectedUndo);
  await inspect(base,text,script);
  const baseline=hash(base),proposal=hash(text),inverse=hash(script);
  const fingerprint=hash(JSON.stringify([version,build,snapshot.engine,profile,baseline,proposal,inverse]));
  for(const [id,prior] of proofs){
   if(id===fingerprint||prior.inverse!==inverse)continue;
   // Even when both manual replays succeed, a prior report from another
   // proposal or baseline cannot be presented as evidence for this one.
   assert.equal(await boundMergeRecovery(prior.result,base,text),false);
   assert.equal(await boundMergeRecovery(result,prior.base,prior.text),false);
  }
  proofs.set(fingerprint,{inverse,base,text,result});
  const mergeProfiles=reports.filter(r=>r.rows.some(x=>x.sha256===proposal&&x.exit===0&&x.status==='ACCEPTED'))
   .map(r=>r.provisioned.join(','));
  const id=key(profile,proposal);
  const hits=receipts.filter(([k])=>k===id);
  assert.ok(hits.length<=1);
  if(hits.length)assert.equal(hits[0][2],commands);
  const method=hits[0]?.[1]??(filter.some(([k,n])=>k===id&&n===commands)?'filter-control':'none');
  const missing=[];
  if(!mergeProfiles.includes(profile))missing.push('MATCHING_PROFILE_VALIDATION');
  if(method!=='live')missing.push('VERIFY_COMMITTED_RESTORATION_ON_EXACT_BASELINE');
  missing.push('PRE_AND_POST_STATE','SERVICE_BEHAVIOR','INTERRUPTION_RECOVERY');
  return {profile,baseline,proposal,inverse,commands,fingerprint,mergeProfiles,rc46Method:method,missing};
 }
 function add(original,profile,matching,scope,required,control,originalRecovery){
  const checks=required.map(step=>step.replaceAll(/\/Common\/qa_[a-z_]+/g,'from the reviewed fixture'));
  rows.push({case:rows.length+1,original,profile,matchingOriginalMerge:matching,originalRecovery,scope,checks,
   syntheticControl:control,status:'HOLD'});
 }
 for(const t of services.trials){
  const input=inputs[t.alternativeIndex];
  assert.equal(hash(input.text),t.alternativeDigest);
  const control=await candidate(t.modules,replayBase(key(t.modules,t.alternativeDigest)),input.text);
  assert.equal(control.rc46Method==='live',!!t.alternativeRemoval);
  assert.notEqual(control.proposal,t.originalDigest);
  add(t.originalDigest,t.modules,t.matchingMerge,'CHANGED_SERVICE',t.checks,control,t.originalRemoval?'RC46_REMOVAL':'NO_EXACT_REMOVAL');
 }
 for(const c of modules.cases){
  const found=snapshot.rows.filter(r=>r.modules===c.modules&&r.validation87?.original===c.source);
  assert.equal(found.length,1);
  const [row]=found;
  let control=null;
  if(c.offline==='OTHER_PROFILE_ONLY'){
   const {example,modules:other,undo}=row.recoveryControl;
   assert.notEqual(other,c.modules);
   control=await candidate(other,example.provisioned,example.change,undo);
  }else if(c.offline==='EXPLICIT_PRIOR_ONLY'){
   const prior=row.baselineControl??row.effectiveControl;
   const {base,change}=row.platformExample;
   control=await candidate(c.modules,base+prior.original+'\n',change,prior.undo+'\n');
  }else assert.ok(['OMIT_IF_NOMINAL','FIRST_USE_BLOCKED','SYNTHETIC_BINDS_ONLY'].includes(c.offline));
  if(control)assert.equal(control.proposal,c.sha256);
  add(c.sha256,c.modules,c.recorded.matching,c.offline,c.required,control,c.recorded.recovery);
 }
 assert.equal(new Set(rows.map(r=>key(r.profile,r.original))).size,73);
 const byInverse=Map.groupBy([...proofs.keys()],id=>proofs.get(id).inverse);
 const shared=[...byInverse.values()].filter(g=>g.length>1).map(ids=>rows.filter(r=>
  ids.includes(r.syntheticControl?.fingerprint)).map(r=>r.case));
 return {version,build,worker:snapshot.engine,recordedAt:modules.repeatedAt,status:'HOLD',
  freshDeviceEvidence:false,rollbackVerified:false,deploymentEnabled:false,reentryAuthorized:false,
  controls:rows.filter(r=>r.syntheticControl).length,distinctControls:proofs.size,
  distinctInverses:byInverse.size,sharedInverseCases:shared,rows};
}
if(import.meta.main)console.log(JSON.stringify(await reviewBindings(),null,2));
