// Lab receipts describe commands against the two lab inventories. A receipt
// never upgrades the strict result, rollback, or a device-specific decision.
import {boundRecovery} from './rollback-evidence.mjs';
import {lines,rows} from './rc91-tmsh-data.mjs';

export const labBase='#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname lab.example.invalid }\n';
const textById=new Map(rows.map(([id,indices])=>[id,indices.map(i=>lines[i]).join('\n')]));
const records=new Map(rows.map(([id,indices,code,alternative])=>[textById.get(id),Object.freeze({
 id,count:indices.length,code,alternative:textById.get(alternative)??null,
 outcome:code?'REJECTED':'ACCEPTED',validationOnly:true
})]));
export const ltmExample=textById.get('original-4-forward');
export function pairedLtm(text){
 if(typeof text!=='string'||text.length>32768)return null;
 // Transport framing only. Retain whitespace, order, names and all arguments.
 return records.get(text.replaceAll('\r\n','\n').replace(/\n$/,''))??null;
}

// Allow a complete LTM service draft to reach the parser without fabricating
// customer objects. Reject scripts, transaction boundaries and mixed edits.
export function serviceDraft(text){
 if(typeof text!=='string'||text.length>32768)return false;
 const batch=text.replaceAll('\r\n','\n').replace(/\n$/,'').split('\n');
 return batch.length>=2&&batch.length<=64&&batch.every(line=>
  /^create ltm (?:monitor https|pool|node|virtual) \/Common\/[\w.-]+ [a-zA-Z0-9._:/{} -]{1,1024}$/.test(line))&&
  batch.some(line=>line.startsWith('create ltm pool '))&&batch.some(line=>line.startsWith('create ltm virtual '));
}
const risks=new Set(['POOL_PRIORITY_CAPACITY','MONITOR_ZERO','MONITOR_TIMING','RATE_MASK_SCOPE']);
async function sha(text){
 const bytes=await crypto.subtle.digest('SHA-256',new TextEncoder().encode(text));
 return Array.from(new Uint8Array(bytes),n=>n.toString(16).padStart(2,'0')).join('');
}

// Predict from the strict Rust/WASM report alone. No result lookup or input
// substitution. Only the separately displayed record can claim VE acceptance.
export async function ltmForecast(tx,base,text){
 try{
  const r=tx.change_report,c=tx.coverage;
  if(typeof base!=='string'||typeof text!=='string'||!base||!text||text.length>32768||
    !text.replaceAll('\r\n','\n').replace(/\n$/,'').split('\n').every(line=>
     /^(?:create|modify|delete) ltm (?:monitor https|pool|node|virtual) \/Common\/[\w.-]+(?: [a-zA-Z0-9._:/{} -]{1,1024})?$/.test(line))||
    tx.mode!=='transaction'||tx.strict!==true||tx.native_verified!==false||tx.error||
    tx.target_version!=='17.5.1.6'||tx.cancelled!==false||tx.applied!==false||
    tx.staged_count!==text.replace(/\n$/,'').split('\n').length||tx.steps.length!==tx.staged_count||
    r.schema!=='bigip-offline/change-review-v1'||r.target!==tx.target_version||
    r.mode!==tx.mode||r.strict!==true||r.forward_status!==tx.forward_status||r.status!==tx.status||
    tx.finding_count!==tx.findings.length||r.finding_count!==tx.finding_count||
    c.scope!=='change_and_dependencies'||c.truncated!==false||c.indexed_only!==0||
    c.gap_count!==c.gaps.length||c.gap_count!==r.coverage_gaps||
    r.sha256.network!==null||(r.sha256.rollback!==null&&!await boundRecovery(tx,base,text))||
    r.sha256.proposal!==await sha(text)||r.sha256.baseline!==await sha(base))return 'UNKNOWN';
  if(tx.forward_status==='FAIL'&&tx.findings.some(f=>f.code==='HTTPS_MONITOR_BATCH_RECOVERY'&&
    f.source==='candidate'&&f.level==='FAIL'&&f.f5_reference?.message_id==='01020036'))return 'REJECTION_RISK';
  if(!['PASS','REVIEW'].includes(tx.forward_status)||tx.status!==tx.forward_status)return 'UNKNOWN';
  const warning=f=>f.level==='REVIEW'&&f.source==='candidate'&&risks.has(f.code);
  if(!tx.findings.every(f=>warning(f)||(f.source==='rollback'&&f.level==='REVIEW'&&f.code==='ROLLBACK_REQUIRED'))||
    !c.gaps.every(g=>g.indexed_only===false&&g.codes.length&&g.codes.every(code=>
     tx.findings.some(f=>warning(f)&&f.code===code&&f.object===g.object))))return 'UNKNOWN';
  if(tx.forward_status==='REVIEW'&&!tx.findings.some(warning))return 'UNKNOWN';
  if(tx.forward_status==='PASS'&&(tx.finding_count||c.gap_count))return 'UNKNOWN';
  return 'ACCEPTANCE_POSSIBLE';
 }catch{return 'UNKNOWN'}
}
