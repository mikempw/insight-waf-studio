// Node 24, repository root. Verify recorded VE acceptance and strict recovery
// independently. The CLI never accepts a target, a replacement report or a key.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {validate} from './rc88-native-live.mjs';
import {selectCases} from '../test/ve-corpus.mjs';
import {workerBytes} from '../test/rc88-cross-trial.mjs';
import {replayBase} from '../test/rc30-coverage.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {reviewOptions} from '../public/rc88-review-editor.mjs';
import {recoveryReview} from '../public/rc88-recovery-review.mjs';
import {bindPrediction} from '../public/rc88-native.mjs';
import archive from '../public/rc88-mcpd-index.mjs';

const version='17.5.1.6',build='0.0.25',profiles=['asm,ltm','apm,ltm'];
const read=name=>readFileSync(name,'utf8').replaceAll('\r\n','\n');
const hash=value=>createHash('sha256').update(value).digest('hex');
const digest=value=>hash(JSON.stringify(value));
const check=ok=>{if(!ok)throw Error('Inconsistent recovery evidence')};
const flags={status:'HOLD',validationOnly:true,rollbackVerified:false,
 liveRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false};
function runner(src){
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(src,ctx);
 return async data=>{
  ctx.result=null;
  await ctx.onmessage({data});
  return structuredClone(ctx.result);
 };
}

export function assertOriginalHold(tx,baseline,proposal){
 const r=tx.change_report,h=r.sha256;
 check(tx.native_verified===false&&tx.target_version===version&&tx.network_objects===0&&
  r.target===version&&r.schema==='bigip-offline/change-review-v1'&&r.decision==='BLOCK'&&
  [tx,r].every(t=>t.strict===true&&t.mode==='merge'&&t.status==='REVIEW'&&t.forward_status==='REVIEW'&&
    t.finding_count===tx.findings.length)&&tx.findings.some(f=>f.code==='ROLLBACK_REQUIRED')&&
  h.baseline===baseline&&h.proposal===proposal&&h.network===null&&h.rollback===null&&
  r.rollback.manual==='NOT_REQUESTED'&&tx.manual_rollback.status==='NOT_REQUESTED'&&
  r.rollback.generated==='NOT_RUN'&&tx.generated_rollback.status==='NOT_RUN'&&!tx.generated_rollback.script&&
  [r.rollback.gate,tx.rollback_gate].every(g=>g.required===true&&g.status==='BLOCKED'&&
    g.source==='generated'&&g.verified===false));
}

export function bindObservation(record,plan,cases,ordinal,proposal){
 check(record.version===version&&record.build===build&&record.validationOnly===true&&record.status==='HOLD'&&
  record.unchanged===true&&record.rollbackVerified===false&&record.deploymentEnabled===false&&
  record.reentryAuthorized===false&&record.quarantines===2&&record.profiles.length===2&&
  record.part===plan.part&&record.inputs===plan.inputs&&plan.inputs===digest(cases.map(c=>c.sha256))&&
  proposal===cases[ordinal].sha256&&hash(cases[ordinal].text)===proposal);
 return profiles.map((modules,i)=>{
  const [exit,native,...codes]=record.reports[i][ordinal];
  const [strict,prediction]=plan.rows[i][ordinal];
  check(record.profiles[i].modules===modules&&exit===0&&native==='ACCEPTED'&&!codes.length&&
   strict===record.predictions[i][ordinal]&&
   ((strict==='PASS'&&prediction==='MODELED_PASS')||(strict==='REVIEW'&&prediction==='ACCEPTANCE_POSSIBLE')));
  return {modules,native,strict,prediction};
 });
}

async function rehearse(entry,inspect){
 const {setting,source,hash:proposal,template}=entry;
 const disposition=await recoveryReview(source,inspect);
 function blocked(r){
  check(r.blocked===true&&r.eligible===false&&r.nativeVerified===false&&
   r.rollbackVerified===false&&r.deploymentEnabled===false);
 }
 blocked(disposition);
 if(template){
  check(disposition.status==='CREDENTIAL_REQUIRED');
  return {reason:'TEMPORARY_CREDENTIAL',control:'SYNTHETIC_BINDS_ONLY'};
 }
 if(setting){
  const base=entry.row.platformExample.base;
  check(hash(setting.change)===proposal);
  if(!setting.prior){
   check(disposition.status==='RESIDUAL_STATE'&&setting.kind==='sslo');
   return {reason:'FIRST_USE_RESIDUE',control:'NONE'};
  }
  check(disposition.status==='BASELINE_REQUIRED');
  const prior=base+setting.prior;
  const control=await recoveryReview(source,inspect,{base:prior});
  blocked(control);
  const omit=setting.kind==='sslo';
  check(omit?control.status==='OMIT':control.status==='EXCERPT_RESTORED'&&control.baseline===hash(prior));
  return {reason:omit?'CONFIRM_NOMINAL':'MISSING_PRIOR',control:omit?'OMIT_IF_NOMINAL':'EXPLICIT_PRIOR_ONLY'};
 }
 const {held,alternate,alternativeModules}=disposition;
 check(disposition.status==='ALTERNATIVE'&&held.strict==='REVIEW'&&held.gaps.length>0&&
  alternate.strict==='PASS'&&alternate.gaps.length===0&&held.objects===alternate.objects&&
  held.interrupted===alternate.interrupted&&held.interrupted>0);
 const service=!!entry.service;
 check(service===(alternativeModules===entry.profile));
 return {reason:service?'SERVICE_BEHAVIOR':'UNREADABLE_DEPENDENCY',
  control:service?'CHANGED_SERVICE':'OTHER_PROFILE_ONLY',interrupted:held.interrupted+alternate.interrupted};
}

export async function recoveryDispositions(){
 // validate() reconstructs the catalog ordering and Rust/WASM forecasts and
 // checks the attended receipts against the preceding paired run.
 const audit=await validate(7);
 check(audit.checks===2706);
 const src=workerBytes(),native=read('test/recorded-rc88/rc88-native-worker.js');
 const plan=JSON.parse(read('test/rc88-native-forecast.json'));
 check(hash(src)===archive.engine&&hash(native)===plan.worker);
 const inspect=runner(src),predict=runner(native);
 const lookup=new Map(),receipts=[];
 for(let part=0;part<7;part++){
  const text=read('test/rc88-native-live-'+part+'.json'),record=JSON.parse(text);
  check(record.part===part&&record.worker===archive.engine);
  receipts.push(hash(text));
  const cases=selectCases('rc88-full-asm-'+part);
  for(const [ordinal,c] of cases.entries()){
   check(!lookup.has(c.sha256));
   lookup.set(c.sha256,{record,cases,ordinal,part,fixture:c});
  }
 }
 const run=digest(receipts);
 check(lookup.size===1353&&run==='ef0488068d59e5435b08457b4d108047288112301da300646dd190f62d9db2fe');
 const entries=await reviewOptions(),rows=[],unique=new Set(),proposals=new Set();
 const counts={};
 for(const entry of entries){
  const {source,profile,hash:proposal,template}=entry;
  const {record,cases,ordinal,part,fixture}=lookup.get(proposal);
  const observed=bindObservation(record,plan.results[part],cases,ordinal,proposal);
  const key=[version,build,profile,proposal].join('/');
  check(!unique.has(key)&&template===fixture.text.includes('@EPHEMERAL@'));
  unique.add(key);
  proposals.add(proposal);
  const base=replayBase(key),baseline=hash(base),change=fixture.text;
  const refs=archive.rows.filter(([v,b,m,h])=>v===version&&b===build&&m===profile&&h===proposal);
  check(refs.length===1&&refs[0][4]===baseline&&refs[0][5]===template&&refs[0][6]==='ACCEPTED'&&
   refs[0][7]==='REVIEW'&&refs[0][8]===false);
  const tx=await inspect({mode:1,strict:true,base,change,network:'',target:version});
  assertOriginalHold(tx,baseline,proposal);
  const forecast=bindPrediction(tx,await predict({target:version,base,change}));
  check(forecast?.prediction==='ACCEPTANCE_POSSIBLE'&&forecast.blocked&&forecast.rollbackVerified===false);
  const same=observed.find(r=>r.modules===profile);
  if(same)check(same.strict===tx.status&&same.prediction===forecast.prediction&&modeledBaseline(profile)===base);
  const notes=await rehearse(entry,inspect);
  counts[notes.reason]=(counts[notes.reason]??0)+1;
  rows.push({source,profile,proposal,baseline,part,ordinal,profileObserved:!!same,
   exactLiteralObserved:!!same&&!template,template,observed,strict:tx.status,prediction:forecast.prediction,
   recovery:'BLOCKED',...notes});
 }
 check(rows.length===73&&proposals.size===67&&rows.filter(r=>r.profileObserved).length===52);
 const summary={reviews:rows.length,distinctInputs:proposals.size,blocked:rows.length,
  profileUnavailable:rows.filter(r=>!r.profileObserved).length,exactLiteralObserved:rows.filter(r=>r.exactLiteralObserved).length,
  templates:rows.filter(r=>r.template).length,interruptedControls:rows.reduce((n,r)=>n+(r.interrupted??0),0),counts};
 return {schema:'rc88/recovery-dispositions-v1',version,build,...flags,freshDeviceEvidence:false,
  run,worker:archive.engine,validator:plan.worker,recordedThrough:audit.finished,summary,rows};
}

if(import.meta.main)try{
 check(process.argv.length===2||(process.argv.length===3&&process.argv[2]==='--json'));
 const {rows,...summary}=await recoveryDispositions();
 console.log(JSON.stringify(process.argv[2]?{...summary,rows}:summary));
 // A complete inventory still contains holds. Never return a release success.
 process.exitCode=1;
}catch{
 console.error('Recovery audit incomplete. Preserve all holds.');
 process.exitCode=2;
}
