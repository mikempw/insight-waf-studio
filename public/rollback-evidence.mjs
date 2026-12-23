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
export async function boundRecovery(tx,baseline,proposal){
 if(!generatedRecovery(tx)||tx.strict!==true||tx.native_verified!==false||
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
  return generatedRecovery(tx)&&tx.generated_rollback.script===script;
 }catch{return false}
}

// The Rust engine evaluates the forward and inverse as separate transactions.
// The trusted comparison also combines them. RC.29 and RC.77 observed a
// rejection specifically for that combined form on 17.5.1.6 build 0.0.25.
export function combinedConstraint(tx){
 if(!generatedRecovery(tx)||!Array.isArray(tx.changes))return null;
 const objects=tx.changes.filter(c=>c.action==='create'&&c.object?.startsWith('net vlan ')&&
   Array.isArray(c.fields)&&c.fields.includes('tag')).map(c=>c.object);
 if(!objects.length)return null;
 return {code:'VLAN_BATCH_RECOVERY',nativeCode:'01070061',objects,
  combinedAllowed:false,
  message:'Use separate transactions for setup and rollback. On TMOS 17.5.1.6 the lab rejected creating and deleting a VLAN with a fixed tag in one transaction (MCPD 01070061). Keep the tag if required. Choose automatic allocation only if the tag can change.'};
}
