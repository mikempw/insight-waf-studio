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
