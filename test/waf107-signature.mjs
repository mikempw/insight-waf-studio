// Offline synthetic staging exercise for row 12 only. No device imports,
// signature definitions, credential access, external references or receipts.
import {isDeepStrictEqual as same} from 'node:util';
import {compile,defaults} from '../public/policy.mjs';
import {documentOf} from '../public/document.mjs';
import {inventory,signatureID} from '../public/coverage.mjs';
import {reviewWafDraft,verifyWafRelease} from '../public/waf-task-review.mjs';

const task='Signature settings';
const version='17.5.1.6',build='0.0.25',modules='asm,ltm';
const policy='qa_guard',signatureId=200000001;
const change=Object.freeze({policy,signatureId,setting:'performStaging',before:true,after:false});
const limits={source:'SYNTHETIC_ONLY',version,build,modules,liveTargetChecked:false,nativeVerified:false,
 policyContentVerified:false,trafficVerified:false,rollbackVerified:false,productionApproved:false,deploymentEnabled:false};
const requireField=(value,code)=>{if(!value)throw Error(code)};
const names=(value,expected)=>value&&Object.getPrototypeOf(value)===Object.prototype&&same(Reflect.ownKeys(value).sort(),expected.split(' ').sort());
const extract=text=>JSON.stringify(documentOf(text).root);
const flags=['enabled','performStaging','alarm','block'];
function fixture(staging){
 const doc=compile(defaults());
 Object.assign(doc.policy,{name:policy,partition:'Common',fullPath:'/Common/'+policy,enforcementMode:'blocking',
  'signature-settings':{signatureStaging:true,placeSignaturesInStaging:true},
  'signature-sets':[{name:'Synthetic set',alarm:true,block:true,learn:true}],
  signatures:[
   {signatureId,inPolicy:'true',enabled:true,performStaging:staging,alarm:true,block:true,learn:true},
   {signatureId:200000002,inPolicy:'true',enabled:false,performStaging:true,alarm:false,block:false,learn:false}
  ]});
 return JSON.stringify(doc);
}
function frame(staging){
 return {
  exported:fixture(staging),
  active:true,isModified:false,blockingMode:'enabled',
  installed:{id:'test_vendor',signatureId,revision:'3',isUserDefined:false},
  selected:{signatureId,signatureReference:{link:'/mgmt/tm/asm/signatures/test_vendor'},revision:'3',inPolicy:true,
   enabled:true,performStaging:staging,alarm:true,block:true}
 };
}
export function syntheticSignature107(){
 requireField(!arguments.length,'FIXED_ONLY');
 return {source:'SYNTHETIC_ONLY',version,build,modules,change:{...change},original:frame(true),
  imported:{status:'COMPLETED',warningCount:0,exported:fixture(false)},applied:frame(false),rollbackFrom:frame(false),
  rollbackImported:{status:'COMPLETED',warningCount:0,exported:fixture(true)},restored:frame(true)};
}
function policyProjection(raw,expected){
 const {root,policy:p}=documentOf(raw);
 requireField(root.policy===p&&p.name===policy&&p.partition==='Common'&&p.fullPath==='/Common/'+policy&&
  p.enforcementMode==='blocking','POLICY_IDENTITY');
 const staging=p['signature-settings'];
 requireField(staging?.signatureStaging===true&&!('$ref' in staging)&&!('$action' in staging),'STAGING_DISABLED');
 const matches=p['blocking-settings']?.violations?.filter(v=>v.name==='VIOL_ATTACK_SIGNATURE');
 requireField(matches?.length===1&&matches[0].block===true&&matches[0].alarm===true&&
  !('$action' in matches[0])&&!('$ref' in matches[0]),'VIOLATION');
 const ids=new Set();
 let entry;
 requireField(Array.isArray(p.signatures),'INLINE_REQUIRED');
 for(const row of p.signatures){
  const id=signatureID(row?.signatureId);
  requireField(id&&!ids.has(id)&&!('$ref' in row)&&!('$action' in row),'AMBIGUOUS_ID');
  ids.add(id);
  if(id===String(signatureId))entry=row;
 }
 requireField(entry?.inPolicy==='true'&&flags.every(k=>typeof entry[k]==='boolean')&&
  entry.performStaging===expected&&entry.enabled&&entry.alarm&&entry.block,'OVERRIDE');
 return entry;
}
function project(row,staging){
 requireField(names(row,'exported active isModified blockingMode installed selected'),'STATE');
 const {installed,selected}=row;
 requireField(names(installed,'id signatureId revision isUserDefined')&&
  names(selected,'signatureId signatureReference revision inPolicy enabled performStaging alarm block')&&
  names(selected.signatureReference,'link'),'INVENTORY');
 // Reuse the connector join, without following links or fabricating CVE matches.
 const reducer=inventory([]);
 reducer.catalog(installed);
 reducer.policy(selected);
 requireField(reducer.finish().policyCount===1&&installed.id==='test_vendor'&&
  installed.signatureId===signatureId&&installed.isUserDefined===false&&selected.signatureId===signatureId&&
  installed.revision==='3'&&selected.revision===installed.revision&&selected.inPolicy===true,'VENDOR_REVISION');
 const entry=policyProjection(row.exported,staging);
 requireField(flags.every(k=>entry[k]===selected[k]),'INVENTORY_MISMATCH');
 const {id,...catalog}=installed;
 const {signatureReference,...rule}=selected;
 return {policy,enforcementMode:'blocking',blockingMode:row.blockingMode,active:row.active,
  isModified:row.isModified,attackSignatureBlock:true,installed:catalog,rule};
}
function imported(record,state,expected){
 requireField(names(record,'status warningCount exported')&&record.status==='COMPLETED'&&record.warningCount===0&&
  extract(record.exported)===expected,'IMPORT');
 return {status:record.status,warningCount:record.warningCount,policy,enforcementMode:'blocking',rule:{...state.rule}};
}
export function rehearseSignature107(input){
 let phase='SCOPE';
 try{
  requireField(arguments.length===1&&names(input,'source version build modules change original imported applied rollbackFrom rollbackImported restored')&&
   input.source===limits.source&&input.version===version&&input.build===build&&input.modules===modules&&same(input.change,change),'FIXED_ONLY');
  phase='BASELINE';
  const original=project(input.original,true),base=documentOf(input.original.exported);
  requireField(extract(base.raw)===fixture(true),'BASELINE');
  phase='FORWARD';
  const forward=reviewWafDraft(task,change,base);
  const intended=extract(forward.candidate.raw);
  requireField(forward.report.localRestoreCompared&&intended===fixture(false),'FORWARD');
  const applied=project(input.applied,false);
  const verifiedImport=imported(input.imported,applied,intended);
  requireField(extract(input.applied.exported)===intended,'FORWARD');
  phase='DRIFT';
  const rollbackFrom=project(input.rollbackFrom,false);
  requireField(same(input.rollbackFrom,input.applied),'DRIFT');
  phase='RESTORE';
  const inverse={...change,before:change.after,after:change.before};
  const restored=project(input.restored,true);
  const reversal=reviewWafDraft(task,inverse,documentOf(input.rollbackFrom.exported));
  const expected=extract(reversal.candidate.raw);
  requireField(reversal.report.localRestoreCompared&&expected===extract(base.raw)&&same(input.restored,input.original),'RESTORE');
  const verifiedRecovery=imported(input.rollbackImported,restored,expected);
  phase='RELEASE';
  const report=verifyWafRelease(task,{version,build,modules,change,original,imported:verifiedImport,applied,
   rollbackFrom,rollbackImported:verifiedRecovery,restored},forward.candidate);
  requireField(report.localReleaseMatched&&report.localRestoreCompared&&report.draftCompared&&
   report.status==='REVIEW'&&!report.rollbackVerified&&!report.deploymentEnabled,'RELEASE');
  return {...limits,status:'REVIEW',localForwardCompared:true,localRecoveryCompared:true,
   setting:change.setting,before:change.before,after:change.after};
 }catch{
  // Do not leak the source document, fragments, inventory, rule or parser errors.
  return {...limits,status:'BLOCK',phase,localForwardCompared:false,localRecoveryCompared:false};
 }
}
