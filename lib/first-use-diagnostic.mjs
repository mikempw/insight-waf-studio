// Offline diagnostic for the two RC.52 absent-object scenarios. No commands,
// transport, authorization or interpretation of caller data as native proof.
const stages=['baseline','apply','changed','inverse','restored','service','final'];
const digest=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const profiles=new Map([['analytics','apm,ltm'],['sslo','asm,ltm']]);

export function diagnoseFirstUse(plan,trace,now){
 const reasons=new Set(['FIRST_USE_REQUIRES_LIVE_RECOVERY']);
 const report=()=>({decision:'BLOCK',reasons:[...reasons],nativeVerified:false,
  rollbackVerified:false,deploymentEnabled:false});
 const add=reason=>{reasons.add(reason);return report()};
 if(!plan||!profiles.has(plan.kind)||!Array.isArray(trace)||
    ![plan.target,plan.baseline,plan.changed,plan.servicePlan].every(digest)||
    plan.baseline===plan.changed||!Number.isSafeInteger(now)||!Number.isSafeInteger(plan.started)||
    plan.started<=0||now<plan.started)return add('INVALID_INPUT');
 let prior=plan.started;
 const original=profiles.get(plan.kind);
 for(const [i,stage] of stages.entries()){
  const r=trace[i];
  if(!r)return add('MISSING_'+stage.toUpperCase());
  if(r.stage!==stage||r.target!==plan.target||r.kind!==plan.kind||
    !Number.isSafeInteger(r.at)||r.at<=prior||r.at>now)return add('TRACE_MISMATCH');
  if((stage!=='changed'&&stage!=='restored'&&r.at-prior>=30000)||
     (stage==='final'&&r.at-trace[4].at>=30000))
   reasons.add('STALE_READBACK');
  prior=r.at;
  if(stage==='apply'||stage==='inverse'){
   if(r.reply!=='CONFIRMED')reasons.add('UNCERTAIN_'+stage.toUpperCase());
   continue;
  }
  if(stage==='service'){
   if(r.servicePlan!==plan.servicePlan||r.samples!=='A'.repeat(16)||r.failedAttempts!==0)
    reasons.add('SERVICE_UNCONFIRMED');
   continue;
  }
  const edited=stage==='changed';
  const expected=edited&&plan.kind==='sslo'?'asm,ltm,sslo':original;
  if(r.version!=='17.5.1.6'||r.build!=='0.0.25'||r.modules!==expected||
     r.ha!=='Standalone')reasons.add('PROFILE_DRIFT');
  if(r.ready!==true||r.active!==true||r.load!=='full-config-load-succeed'||
     r.settled!==true)reasons.add('NOT_READY');
  if(r.running!==(edited?plan.changed:plan.baseline))reasons.add('FULL_STATE_MISMATCH');
  if(r.entry!==(edited?'configured':'absent')){
   reasons.add(!edited&&r.entry==='empty'?'RESIDUAL_OBJECT':'ENTRY_MISMATCH');
  }
  if(plan.kind==='sslo'){
   if(r.level!==(edited?'nominal':'none')||r.allocated!==edited)reasons.add('PROVISION_MISMATCH');
  }else if(r.protocol!==(edited?'tcp':'none')||r.addresses!==(edited?'192.0.2.18':'none')||
           r.port!==(edited?514:0))reasons.add('FIELD_MISMATCH');
 }
 if(trace.length!==stages.length)reasons.add('TRACE_MISMATCH');
 if(now-prior>=30000)reasons.add('STALE_FINAL');
 return report();
}
