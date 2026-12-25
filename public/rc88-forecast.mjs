// Offline evidence only. The caller hashes the exact editor inputs and
// supplies the explicit profile. Nothing here permits native execution.
import index,{lookupMcpd} from './rc88-mcpd-index.mjs';
import {matrixLookup as fullLookup} from './rc88-full-lookup.mjs';
import {pairedLookup} from './rc88-paired.mjs';
import {mergeRecovery} from './rollback-evidence.mjs';

const fields=['version','build','modules','proposalSha256','baselineSha256'];
const digest=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const check=value=>{if(!value)throw Error('Unconfirmed replay')};
function result(reason,values={}){
 return Object.freeze({decision:'UNKNOWN',source:'INVALID',match:false,strict:null,rollbackVerified:false,
  risk:null,blocked:true,reviewRequired:true,codes:Object.freeze([]),findings:Object.freeze([]),
  ...values,reason,eligible:false,nativeVerified:false,deploymentEnabled:false});
}
function inspect(query,tx){
 check(Reflect.ownKeys(query).length===fields.length&&fields.every(k=>
  typeof Object.getOwnPropertyDescriptor(query,k)?.value==='string'));
 const {version,build,modules,proposalSha256,baselineSha256}=query;
 check(version==='17.5.1.6'&&build==='0.0.25'&&modules.length<=200&&/^[a-z0-9]+(,[a-z0-9]+)*$/.test(modules)&&
  digest(proposalSha256)&&digest(baselineSha256));
 const {status,change_report:r,generated_rollback:inverse}=tx;
 const pass=status==='PASS';
 check(['PASS','FAIL','REVIEW'].includes(status)&&tx.mode==='merge'&&tx.target_version===version&&
  tx.native_verified===false&&tx.strict===true&&tx.forward_status===status&&tx.network_objects===0&&
  tx.manual_rollback.status==='NOT_REQUESTED'&&tx.finding_count===tx.findings.length&&Array.isArray(tx.findings));
 check(r.schema==='bigip-offline/change-review-v1'&&r.target===version&&r.mode==='merge'&&r.strict===true&&
  r.status===status&&r.forward_status===status&&r.finding_count===tx.finding_count&&
  r.sha256.baseline===baselineSha256&&r.sha256.proposal===proposalSha256&&r.sha256.network===null&&
  r.rollback.generated===inverse.status&&r.rollback.manual==='NOT_REQUESTED'&&
  ['REVIEW','READY_FOR_REVIEW','BLOCK'].includes(r.decision));
 for(const gate of [tx.rollback_gate,r.rollback.gate]){
  check(gate.required===true&&gate.source==='generated'&&gate.verified===pass&&
   gate.status===(pass?'VERIFIED':'BLOCKED'));
 }
 const counts=new Map();
 for(const f of tx.findings){
  check(['FAIL','REVIEW'].includes(f.level)&&typeof f.code==='string'&&/^[A-Z0-9_]+$/.test(f.code));
  counts.set(f.code,(counts.get(f.code)??0)+1);
 }
 check(tx.findings.some(f=>f.level==='FAIL')===(status==='FAIL')&&counts.size===Object.keys(r.finding_codes).length&&
  [...counts].every(([code,n])=>r.finding_codes[code]===n));
 // Reject a contradictory display decision. Only the Rust report supplies
 // the risk factors, and no UI label can downgrade a blocking factor.
 check(Array.isArray(r.factors)&&r.factors.every(f=>Number.isSafeInteger(f.points)&&f.points>=0));
 check(r.score===Math.min(100,r.factors.reduce((n,f)=>n+f.points,0)));
 if(pass){
  const blocked=r.factors.some(f=>f.points>=80);
  const review=r.score>=20||tx.coverage.gap_count>0||r.impact.untested_virtuals>0;
  check(r.decision===(blocked?'BLOCK':review?'REVIEW':'READY_FOR_REVIEW'));
  check(mergeRecovery(tx)&&!counts.size&&digest(r.sha256.rollback)&&
   inverse.script.trimEnd().split('\n').length===inverse.command_count);
 }else{
  check(r.decision==='BLOCK'&&counts.has('ROLLBACK_REQUIRED')&&r.sha256.rollback===null&&
   inverse.status==='NOT_RUN'&&inverse.matches_baseline!==true&&!inverse.script);
 }
 return {version,build,modules,proposalSha256,baselineSha256,status,risk:r.decision,
  findings:[...counts.keys()],script:inverse.script,rollback:r.sha256.rollback};
}

// Historical context for a previously unseen failing declaration. Always
// exclude its digest, even in audit runs where the answer is already known.
export function otherFindings(input){
 const {version,build,modules,baselineSha256,proposalSha256,status,findings}=input;
 if(!digest(proposalSha256)||!digest(baselineSha256)||!['FAIL','REVIEW'].includes(status)||
    !Array.isArray(findings)||!findings.some(c=>c!=='ROLLBACK_REQUIRED'))return null;
 const key=JSON.stringify(findings.toSorted());
 const peers=index.rows.filter(([v,b,m,p,base,template,,strict,,codes])=>
  v===version&&b===build&&m===modules&&p!==proposalSha256&&base===baselineSha256&&
  !template&&strict===status&&JSON.stringify(codes.toSorted())===key);
 if(!peers.length)return null;
 const count=f=>peers.filter(row=>f(row[6])).length;
 // An opaque rejection shares codes with several accepted objects.
 // Never offer positive assurance or suggest an outcome from peer counts.
 if(!peers.some(row=>row[6].endsWith('_REJECTED')))return null;
 const codes=[...new Set(peers.filter(row=>row[6].endsWith('_REJECTED')).flatMap(row=>row[10]))].sort();
 return Object.freeze({accepted:count(s=>s==='ACCEPTED'),rejected:count(s=>s.endsWith('_REJECTED')),
  warnings:count(s=>s.endsWith('_WARNING')),observedCodes:Object.freeze(codes),total:peers.length});
}

// RC.30 recorded forward acceptance only. Keep that record immutable.
// Only the independent six-delete local replay can refine its prior review.
function inactiveService(record,input,tx){
 const index=record.rowIndex-650;
 const warnings=['ASM_ASSOCIATION','LTM_POLICY_SCOPE','ROLLBACK_REQUIRED'];
 if(index%5===1||index%5===3)warnings.unshift('ASM_LOG_REVIEW');
 return input.modules==='asm,gtm,ltm'&&input.status==='PASS'&&input.risk==='BLOCK'&&
  input.baselineSha256==='9dbb089b44713b9c1d3b06d2127ee5d7a1ccb8b405d4448aaee69bd452ef3179'&&
  input.rollback==='b99cc509bc5a5feb210fb16c5cd1202d71a1fa67206882912693ecad4ba413f9'&&
  Number.isInteger(index)&&index>=0&&index<20&&index%5!==4&&
  record.exact&&!record.template&&!record.eligible&&record.native==='ACCEPTED'&&!record.codes.length&&
  record.strict==='REVIEW'&&!record.rollback&&JSON.stringify(record.warnings)===JSON.stringify(warnings)&&
  tx.change_report.factors.filter(f=>f.points>=80).length===1&&
  tx.change_report.factors.some(f=>f.code==='ASM_ASSOCIATION'&&f.points===80&&typeof f.reason==='string'&&f.reason.trim());
}

export async function forecast(query,tx){
 try{
  const input=inspect(query,tx);
  const {status:strict,risk,script,rollback}=input;
  const rollbackVerified=strict==='PASS';
  if(rollbackVerified){
   const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(script));
   check(Array.from(new Uint8Array(bytes),n=>n.toString(16).padStart(2,'0')).join('')===rollback);
   check(JSON.stringify(input)===JSON.stringify(inspect(query,tx)));
  }
  const model={strict,risk,rollbackVerified,findings:Object.freeze(input.findings)};
  const archived=lookupMcpd(input),paired=pairedLookup(input);
  if(archived&&paired&&(archived.native!==paired.native||archived.codes.join()!==paired.codes.join()||
    archived.template!==paired.template))return result('CONFLICTING_OBSERVATIONS');
  const latest=fullLookup(input);
  if(latest?.conflict)return result('CONFLICTING_OBSERVATIONS');
  const record=latest||paired||archived;
  if(!record)return result('NO_MATCH',{...model,source:'MODEL_ONLY',otherFindings:otherFindings(input)});
  if(record.strict!==strict||record.rollback!==rollbackVerified||
     JSON.stringify(record.warnings)!==JSON.stringify(model.findings)){
   if(record!==archived||!inactiveService(record,input,tx))return result('DISAGREEMENT');
  }
  if(latest&&['FAIL','REVIEW'].includes(strict)&&record.native!=='ACCEPTED'){
   const {rejectionReview}=await import('./rc88-rejection-review.mjs');
   const review=rejectionReview(input);
   if(review)model.review=review;
  }
  if(record.template)return result('TEMPLATE_ONLY',{...model,source:'TEMPLATE'});
  const evidence={...model,source:'RECORDED_VE',decision:record.decision,codes:record.codes,earlierCodes:record.earlierCodes||[],match:record.exact};
  if(record.decision==='WARNING')return result('RECORDED_WARNING',evidence);
  if(record.decision==='INCONCLUSIVE')return result('INCONCLUSIVE',model);
  check(record.exact);
  if(record.decision==='REJECTED')return result('RECORDED_REJECTION',evidence);
  check(record.decision==='ACCEPTED');
  if(!rollbackVerified)return result('STRICT_REVIEW',evidence);
  if(risk==='BLOCK')return result('RISK_BLOCK',evidence);
  return result('RECORDED_ACCEPTANCE',{...evidence,blocked:false,reviewRequired:risk==='REVIEW'});
 }catch{return result('INVALID_INPUT')}
}
