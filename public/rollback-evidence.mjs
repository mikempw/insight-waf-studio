// Shared by the offline UI and trusted comparison. Never infer restoration
// from a success flag when other parts of the transaction contradict it.
export function generatedRecovery(tx){
 const gate=tx?.rollback_gate,plan=tx?.generated_rollback,undo=tx?.rollback;
 return tx?.status==='PASS'&&tx.forward_status==='PASS'&&tx.cancelled===false&&
  gate?.required===true&&gate.source==='generated'&&gate.status==='VERIFIED'&&gate.verified===true&&
  plan?.status==='PASS'&&plan.matches_baseline===true&&Number.isSafeInteger(plan.command_count)&&
  plan.command_count>0&&typeof plan.script==='string'&&plan.script.trim().length>0&&
  undo?.status==='PASS'&&undo.matches_baseline===true&&
  Array.isArray(undo.residual_objects)&&undo.residual_objects.length===0;
}

// Bind the exact bytes shown in the editor and the downloadable inverse to
// the same strict Rust transaction. A digest match grants no device rights.
export function mergeRecovery(tx){
 const gate=tx?.rollback_gate,undo=tx?.generated_rollback;
 return tx?.mode==='merge'&&tx.strict===true&&tx.native_verified===false&&
  tx.status==='PASS'&&tx.forward_status==='PASS'&&gate?.required===true&&gate.verified===true&&
  gate.source==='generated'&&gate.status==='VERIFIED'&&undo?.status==='PASS'&&undo.matches_baseline===true&&
  undo.native_verified===false&&Number.isSafeInteger(undo.command_count)&&undo.command_count>0&&
  typeof undo.script==='string'&&!!undo.script.trim();
}
export function boundMergeRecovery(tx,baseline,proposal){
 return bindInputs(tx,baseline,proposal,mergeRecovery);
}
export function boundRecovery(tx,baseline,proposal){
 return bindInputs(tx,baseline,proposal,generatedRecovery);
}
async function bindInputs(tx,baseline,proposal,check){
 if(!check(tx)||tx.strict!==true||tx.native_verified!==false||
    typeof baseline!=='string'||!baseline.trim()||typeof proposal!=='string'||!proposal.trim())return false;
 const hashes=tx.change_report?.sha256,script=tx.generated_rollback.script;
 const inputs={baseline,proposal,rollback:script};
 try{
  for(const [field,value] of Object.entries(inputs)){
   if(typeof hashes?.[field]!=='string'||!/^[a-f0-9]{64}$/.test(hashes[field]))return false;
   const bytes=new TextEncoder().encode(value);
   const result=await globalThis.crypto.subtle.digest('SHA-256',bytes);
   if(Array.from(new Uint8Array(result),b=>b.toString(16).padStart(2,'0')).join('')!==hashes[field])return false;
  }
  return check(tx)&&tx.generated_rollback.script===script;
 }catch{return false}
}

// The Rust engine evaluates the forward and inverse as separate transactions.
// The trusted comparison also combines them. RC.29 and RC.77 observed a
// rejection specifically for that combined form on 17.5.1.6 build 0.0.25.
// Advice only. The raw APM transaction grammar remains unsupported by the simulator.
export const accessRecoveryAdvice='Keep access profile creation and deletion in separate transactions. On TMOS 17.5.1.6 the lab accepted creation but rejected a combined create and delete (MCPD 01070295). Verify the inverse against the resulting state before deployment.';
export function combinedAccessWarning(batch){
 if(typeof batch!=='string'||batch.length>1048576)return false;
 const created=new Set();
 for(const line of batch.split(/[;\n]/)){
  const words=line.trim().split(/\s+/,5);
  const [action,module,kind,type,name]=words;
  if(['/cli','cli'].includes(module)&&kind==='transaction'){created.clear();continue}
  if(!['apm','/apm'].includes(module)||kind!=='profile'||type!=='access'||!name)continue;
  const key=name.startsWith('/')?name:'/Common/'+name;
  if(action==='create')created.add(key);
  if(action==='delete'&&created.has(key))return true;
 }
 return false;
}
export function combinedConstraint(tx){
 if(!generatedRecovery(tx)||!Array.isArray(tx.changes))return null;
 const profiles=tx.changes.filter(c=>c.action==='create'&&c.object?.startsWith('ltm profile client-ssl ')&&
   Array.isArray(c.fields)&&c.fields.includes('cert')&&c.fields.includes('key')&&!c.fields.includes('defaults-from'));
 if(profiles.length)return {code:'CLIENT_SSL_BATCH_RECOVERY',nativeCode:'01070295',objects:profiles.map(c=>c.object),
   combinedAllowed:false,message:'MCPD rejected combined deletion of a parentless certificate profile (01070295). Add defaults-from /Common/clientssl and verify again.'};
 const objects=tx.changes.filter(c=>c.action==='create'&&c.object?.startsWith('net vlan ')&&
   Array.isArray(c.fields)&&c.fields.includes('tag')).map(c=>c.object);
 if(!objects.length)return null;
 return {code:'VLAN_BATCH_RECOVERY',nativeCode:'01070061',objects,
  combinedAllowed:false,
  message:'Use separate transactions for setup and rollback. On TMOS 17.5.1.6 the lab rejected creating and deleting a VLAN with a fixed tag in one transaction (MCPD 01070061). Keep the tag if required. Choose automatic allocation only if the tag can change.'};
}
