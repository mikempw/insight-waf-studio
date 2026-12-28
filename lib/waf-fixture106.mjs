// Offline comparison only. The paired observations cover a fixed TMSH
// lifecycle. Neither its create nor its inverse accepts a draft parameter.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {runInNewContext} from 'node:vm';
import {documentOf} from '../public/document.mjs';
import {compile,fromJSON} from '../public/policy.mjs';
import {boundRecovery} from '../public/rollback-evidence.mjs';

const hash=value=>createHash('sha256').update(value).digest('hex');
const read=path=>readFileSync(new URL('../'+path,import.meta.url),'utf8');
const name='qa_guard',object='asm policy /Common/'+name;
const base='sys global-settings { hostname lab.example.invalid }\n';
const change='create '+object+' active policy-type security blocking-mode disabled policy-builder disabled encoding utf-8';
const undo='delete '+object;
const version='17.5.1.6',build='0.0.25',modules='asm,ltm';
const receiptPins=[
 '7742d55147c9166e2b50c319a24fb578998d77fb201fd9b6e0136e09f256cc07',
 '4a98695473144965f05a802e2adc4038633a9cd8894fbdbe498b37ac7f243391'
];
const events=['VERIFIED 32','READBACK enabled','RESTORED 32',
 'VERIFIED 44','MISMATCH disabled enabled','RESTORED 44',
 'VERIFIED create','READBACK disabled','RESTORED create',
 'VERIFIED 32','READBACK enabled','RESTORED 32'];
const limits={productionApproved:false,deploymentEnabled:false,policyContentVerified:false,
 trafficVerified:false,rollbackVerified:false,liveTargetChecked:false};

// Pin complete receipts, including original grants, chronology, negative
// control and explicit reference to a disposable copy in the second slot.
export function matchesWafFixturePair(raw){
 try{
  if(!Array.isArray(raw)||raw.length!==2)return false;
  return receiptPins.every((pin,index)=>{
   const text=raw[index];
   if(typeof text!=='string'||hash(text.replaceAll('\r\n','\n'))!==pin)return false;
   const r=JSON.parse(text);
   return r.slot===index+1&&r.disposableCopy===(index===1)&&r.version===version&&
    r.build===build&&r.modules===modules&&r.status==='OBSERVED'&&r.result==='OBSERVED'&&
    r.cleanup===true&&r.exportModeCompared===true&&r.policyContentVerified===false&&
    r.trafficVerified===false&&r.inPlaceEdit===false&&r.productionApproved===false&&r.deploymentEnabled===false&&
    same(r.events,events)&&same(r.rejectedForDeployment,{fixture:44,requested:'disabled',observed:'enabled'})&&
    r.detachedCreate===hash(change)&&r.detachedDelete===hash(undo)&&
    r.explicitScope===hash(JSON.stringify([r.scope,change,undo,r.scope]));
  });
 }catch{return false}
}
function recorded(){
 try{
  if(matchesWafFixturePair(['first','second'].map(side=>read('evidence/waf-lifecycle-'+side+'.json'))))
   return {source:'RECORDED_VE',version,build,modules,targets:['first VE','disposable copy of second VE'],
    detached:{name,blockingMode:'disabled',enforcementMode:'transparent',restorationObserved:true},
    merge:{fixture:44,requested:'disabled',observed:'enabled',enforcementMode:'blocking',blocked:true}};
 }catch{/* A missing pair cannot be replaced with validation-only results. */}
 throw Error('WAF_FIXTURE_EVIDENCE');
}

// Use the original Studio builder schema. Reject unknown sections and
// duplicate JSON fields before projecting any values.
export function compareWafDraft(raw){
 let policy;
 try{
  const {root}=documentOf(raw);
  const compiled=compile(fromJSON(root));
  if(!same(compiled,JSON.parse(JSON.stringify(root))))throw Error();
  policy=compiled.policy;
 }catch{throw Error('WAF_BUILDER_DRAFT')}
 const reference=recorded();
 const nameMatches=policy.name===reference.detached.name;
 const modeMatches=policy.enforcementMode===reference.detached.enforcementMode;
 const unverifiedFields=['template','methods','blocking-settings.violations'];
 if(policy.urls)unverifiedFields.push('urls');
 return {status:nameMatches&&modeMatches?'REVIEW':'BLOCK',reference,nameMatches,modeMatches,
  requestedMode:policy.enforcementMode,unverifiedFields,rollbackEligible:false,...limits,
  warnings:['Only the detached policy name and enforcement mode can be compared.',
   'The service merge requested transparent mode but both exports showed blocking.',
   'Verify the complete draft, attachment, allowed and violating requests, and restoration on a matching sandbox.']};
}

// The generated and supplied-inverse checks must agree on every result
// except for the additional manual undo and its bound digest. This helper
// compares offline reports only and cannot authorize a rollback.
export async function matchesWafFixtureRollback(generated,supplied){
 try{
  const tx=structuredClone(generated),explicit=structuredClone(supplied);
  if(!await boundRecovery(tx,base,change)||tx.target_version!==version||
     tx.change_report.decision!=='READY_FOR_REVIEW'||tx.baseline_objects!==1||tx.result_objects!==2||
     tx.generated_rollback.script!==undo+'\n'||tx.staged_count!==1||
     !same(tx.change_report.factors,[])||
     !same(tx.changes,[{action:'create',fields:['active','blocking-mode','encoding','policy-builder','policy-type'],
       line:1,object,routing:{}}])||
     !same(tx.steps,[{action:'create',line:1,object,status:'STAGED',step:1}])||
     !same(tx.coverage,{by_kind:{},clear:1,gap_count:0,gaps:[],in_scope:1,indexed_only:0,
       percent:100,scope:'change_and_dependencies',truncated:false}))return false;
  tx.rollback_gate.source='supplied';
  tx.change_report.rollback.gate.source='supplied';
  tx.change_report.rollback.manual='PASS';
  tx.change_report.rollback.residual_count=0;
  tx.change_report.sha256.rollback=hash(undo);
  tx.manual_rollback={coverage:tx.coverage,matches_baseline:true,residual_objects:[],status:'PASS',
   steps:[{action:'delete',line:1,object,status:'STAGED',step:1}]};
  return same(tx,explicit);
 }catch{return false}
}

export async function wafFixtureRollback(){
 if(arguments.length)throw Error('WAF_FIXED_SCOPE');
 const reference=recorded();
 const ctx={TextEncoder,TextDecoder,atob,postMessage:value=>ctx.tx=structuredClone(value)};
 runInNewContext(read('public/offline-worker.js'),ctx);
 async function verify(mode){
  ctx.tx=null;
  await ctx.onmessage({data:{mode,base,change,strict:true,network:'',target:mode===7?version:version+'\n'+undo}});
  return ctx.tx;
 }
 if(!await matchesWafFixtureRollback(await verify(7),await verify(8)))throw Error('WAF_FIXTURE_ROLLBACK');
 return {status:'OFFLINE_ONLY',reference,fixtureOnly:true,modeledRollback:true,
  proposal:hash(change),inverse:hash(undo),nativeVerified:false,rollbackEligible:false,...limits};
}
