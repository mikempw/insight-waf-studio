// Shared by the offline UI and trusted comparison. Never infer restoration
// from a success flag when other parts of the transaction contradict it.
const generatedGate=gate=>gate?.required===true&&gate.source==='generated'&&
 gate.status==='VERIFIED'&&gate.verified===true;
const clean=state=>state?.status==='PASS'&&state.matches_baseline===true&&
 !state.error&&(state.residual_objects===undefined||
 Array.isArray(state.residual_objects)&&state.residual_objects.length===0);

// Rust renders one command per net change. Commands are ordered by dependency,
// while the report lists up to 100 changes by risk, so compare identities.
export function generatedPlanMatches(tx){
 try{
  const plan=tx.generated_rollback,r=tx.change_report;
  if(!clean(plan)||plan.native_verified!==false||typeof plan.script!=='string'||
     !Number.isSafeInteger(plan.command_count)||plan.command_count<=0||plan.command_count>2000||
     !Array.isArray(tx.changes)||!Array.isArray(r.changes))return false;
  const lines=plan.script.trimEnd().split('\n'),net=new Map();
  if(lines.length!==plan.command_count||r.net_changes!==lines.length||
    r.changes.length!==Math.min(lines.length,100))return false;
  for(const {action,object} of tx.changes){
   if(action==='unchanged')continue;
   if(typeof object!=='string'||!object.trim()||net.has(object)||
     !['create','update','delete'].includes(action))return false;
   net.set(object,action);
  }
  if(net.size!==lines.length||new Set(r.changes.map(c=>c.object)).size!==r.changes.length||
   !r.changes.every(c=>net.has(c.object)&&net.get(c.object)===c.action))return false;
  for(const line of lines){
   if(line.startsWith('delete ')){
    const key=line.slice(7);
    if(net.get(key)!=='create')return false;
    net.delete(key);
    continue;
   }
   const expected=line.startsWith('create ')?'delete':line.startsWith('modify ')?'update':null;
   if(!expected)return false;
   // A modify/create can include restored fields. Match full tokens only,
   // including singleton names that have no partition-qualified path.
   const rest=line.slice(7);
   let end=rest.indexOf(' '),key;
   for(let words=0;end>0&&words<5;words++){
    const candidate=rest.slice(0,end);
    if(net.get(candidate)===expected){key=candidate;break}
    end=rest.indexOf(' ',end+1);
   }
   if(!key&&expected==='delete'&&net.get(rest)===expected)key=rest;
   if(!key)return false;
   net.delete(key);
  }
  return net.size===0;
 }catch{return false}
}

function coherent(tx,mode){
 const r=tx?.change_report,back=r?.rollback,c=tx?.coverage;
 return tx?.mode===mode&&tx.strict===true&&tx.native_verified===false&&!tx.error&&
  tx.status==='PASS'&&tx.forward_status==='PASS'&&tx.network_objects===0&&
  tx.finding_count===0&&Array.isArray(tx.findings)&&tx.findings.length===0&&
  r?.schema==='bigip-offline/change-review-v1'&&r.mode===mode&&r.strict===true&&
  r.target===tx.target_version&&r.status==='PASS'&&r.forward_status==='PASS'&&
  r.finding_count===0&&r.coverage_gaps===0&&r.sha256?.network===null&&
  r.baseline_objects===tx.baseline_objects&&generatedGate(tx.rollback_gate)&&generatedGate(back?.gate)&&
  back.generated==='PASS'&&back.manual==='NOT_REQUESTED'&&back.residual_count===null&&
  tx.manual_rollback?.status==='NOT_REQUESTED'&&tx.manual_rollback.residual_objects===undefined&&
  c?.scope==='change_and_dependencies'&&c.truncated===false&&c.gap_count===0&&c.indexed_only===0&&
  c.clear===c.in_scope&&Number.isSafeInteger(c.in_scope)&&c.in_scope>=r.net_changes&&
  c.percent===100&&Array.isArray(c.gaps)&&c.gaps.length===0&&
  back.journal===(mode==='transaction'?'PASS':null)&&generatedPlanMatches(tx);
}

export function generatedRecovery(tx){
 try{
  if(!coherent(tx,'transaction')||tx.cancelled!==false||tx.applied!==false||
    !clean(tx.rollback)||!Array.isArray(tx.rollback.residual_objects)||
    !Array.isArray(tx.rollback.steps)||!Array.isArray(tx.steps))return false;
  // A batch may stage the same object multiple times, or include CLI control
  // commands. Journal unwind must cover every staged action in reverse order.
  const steps=tx.steps.filter(s=>s.status==='STAGED'),undo=tx.rollback.steps;
  if(!steps.length||steps.length!==tx.staged_count||steps.length!==undo.length||
    !tx.steps.every((s,i)=>s.step===i+1&&(s.status==='STAGED'||s.status==='CONTROL'&&s.object==='cli transaction')))return false;
  const touched=new Set(steps.map(s=>s.object));
  if(!tx.changes.every(c=>touched.has(c.object)))return false;
  return steps.every(({action,object,step},i)=>{
   const back=undo[steps.length-1-i];
   const inverse=action==='create'?'delete':action==='modify'?'restore':action==='delete'?'recreate':null;
   return !!inverse&&typeof object==='string'&&!!object&&back.undo_step===step&&back.object===object&&
    back.action===inverse&&back.status===undefined&&!back.error;
  });
 }catch{return false}
}

export function mergeRecovery(tx){
 try{
  return coherent(tx,'merge')&&tx.cancelled===undefined&&tx.rollback===undefined;
 }catch{return false}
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
 const hashes={...tx.change_report.sha256},script=tx.generated_rollback.script;
 const inputs={baseline,proposal,rollback:script};
 try{
  for(const [field,value] of Object.entries(inputs)){
   if(typeof hashes?.[field]!=='string'||!/^[a-f0-9]{64}$/.test(hashes[field]))return false;
   const bytes=new TextEncoder().encode(value);
   const result=await globalThis.crypto.subtle.digest('SHA-256',bytes);
   if(Array.from(new Uint8Array(result),b=>b.toString(16).padStart(2,'0')).join('')!==hashes[field])return false;
  }
  return check(tx)&&tx.generated_rollback.script===script&&
   Object.keys(inputs).every(field=>tx.change_report.sha256[field]===hashes[field]);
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
// A create/delete pair can disappear from the final graph. Both VE
// profiles rejected this pair even in a monitor-only transaction.
export const monitorRecoveryAdvice='Keep HTTPS monitor creation and deletion in separate transactions. Both TMOS 17.5.1.6 VEs rejected the combined example with MCPD 01020036. If the service needs a custom monitor, verify its removal against the resulting configuration. Reuse an existing monitor only if it meets the health check requirements.';
export function combinedMonitorWarning(batch){
 if(typeof batch!=='string')return false;
 const created=new Set();
 for(const raw of batch.split(/[;\n\r]/)){
  const line=raw.trim().replace(/^tmsh\s+/,'');
  if(/^(?:submit|delete)\s+\/?cli\s+transaction(?:\s|$)/.test(line)){created.clear();continue}
  const match=/^(create|delete)\s+\/?ltm\s+monitor\s+https\s+(?:"([^"]+)"|([^\s{}]+))(?=\s|$)/.exec(line);
  if(!match)continue;
  const name=match[2]??match[3],key=name.startsWith('/')?name:'/Common/'+name;
  if(match[1]==='create')created.add(key);
  else if(created.has(key))return true;
 }
 return false;
}

export function combinedConstraint(tx){
 if(!generatedRecovery(tx)||!Array.isArray(tx.changes))return null;
 const monitors=tx.changes.filter(c=>c.action==='create'&&c.object?.startsWith('ltm monitor https '));
 if(monitors.length&&tx.target_version==='17.5.1.6')return {code:'HTTPS_MONITOR_BATCH_RECOVERY',
  nativeCode:'01020036',objects:monitors.map(c=>c.object),combinedAllowed:false,message:monitorRecoveryAdvice};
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
