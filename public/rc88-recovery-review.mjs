// Rehearse fixed historical examples. Never use corrections or provisioning
// examples as evidence of recovery for a different proposal or baseline.
import archive from './qualification-data.mjs';
import {lookupMcpd} from './rc88-mcpd-index.mjs';
import {fullLookup,matrixLookup} from './rc88-full-lookup.mjs';
import {reviewOptions} from './rc88-review-editor.mjs';
import {serviceAdvice} from './rc88-review.mjs';
import {moduleReview} from './rc88-module-draft.mjs';
import {generateServiceFix} from './rc88-service-fixes.mjs';
import {settingsDraft} from './rc88-settings-draft.mjs';
import {modeledBaseline} from './merge-generator.mjs';
import {boundMergeRecovery,generatedPlanMatches} from './rollback-evidence.mjs';

const version='17.5.1.6',build='0.0.25';
const hash=async s=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',
 new TextEncoder().encode(s))),b=>b.toString(16).padStart(2,'0')).join('');
const check=ok=>{if(!ok)throw Error('Incomplete rollback evidence')};
const result=(status,message,other={})=>Object.freeze({status,message,...other,
 blocked:true,rollbackVerified:false,nativeVerified:false,eligible:false,deploymentEnabled:false});

// Only these archived service findings have a separately modeled inverse.
// A complete inverse must still carry the matching operational block.
export function serviceRisk(findings,modules){
 if(findings.at(-1)!=='ROLLBACK_REQUIRED')return null;
 const prior=findings.slice(0,-1).join(',');
 if(['MONITOR_ZERO','MONITOR_ZERO,MONITOR_TIMING','POOL_PRIORITY_CAPACITY','RATE_MASK_SCOPE'].includes(prior))
  return findings[0];
 // The original ASM + GTM + LTM inventory and the APM peer have no
 // matching inverse proof. Neither can borrow the ASM + LTM result.
 if(modules!=='asm,ltm')return null;
 if(prior==='ASM_DISABLED,LTM_POLICY_SCOPE')return 'ASM_DISABLED';
 return ['ASM_ASSOCIATION,LTM_POLICY_SCOPE','ASM_LOG_REVIEW,ASM_ASSOCIATION,LTM_POLICY_SCOPE'].includes(prior)
  ?'ASM_ASSOCIATION':null;
}
export function serviceBlocked(tx,risk){
 const r=tx.change_report;
 return !!risk&&r.decision==='BLOCK'&&tx.forward_status==='PASS'&&
  r.factors.filter(f=>f.code===risk&&f.points===80&&typeof f.reason==='string'&&f.reason.trim()).length===1&&
  r.factors.every(f=>Number.isSafeInteger(f.points)&&f.points>=0&&
   (f.points<80||f.points===80&&(f.code===risk||tx.status==='FAIL'&&f.code==='ROLLBACK_BLOCKED')))&&
  r.score===Math.min(100,r.factors.reduce((n,f)=>n+f.points,0));
}

async function paired(entry){
 const {row,profile,hash:proposalSha256,template}=entry;
 check(row.version===version&&row.build===build&&row.modules===profile&&row.status==='ACCEPTED'&&
  row.verdict==='REVIEW'&&row.rollback===0);
 for(const modules of ['asm,ltm','apm,ltm']){
  const baselineSha256=await hash(modeledBaseline(modules));
  const r=fullLookup({version,build,modules,proposalSha256,baselineSha256});
  check(r?.native==='ACCEPTED'&&r.template===template&&r.exact===!template&&!r.conflict&&
   r.engine===archive.engine&&r.eligible===false);
  if(entry.service&&serviceRisk(row.findings,profile)){
   const active=matrixLookup({version,build,modules,proposalSha256,baselineSha256});
   const expected=!!serviceRisk(row.findings,modules);
   check(r.strict==='REVIEW'&&!r.rollback&&JSON.stringify(r.warnings)===JSON.stringify(row.findings)&&
    active?.native==='ACCEPTED'&&active.exact&&!active.conflict&&active.eligible===false&&
    active.strict===(expected?'PASS':'REVIEW')&&active.rollback===expected);
  }
 }
}

function sameObjects(values,expected){
 return values.length===expected.length&&new Set(values).size===values.length&&
  expected.every(name=>values.includes(name));
}

// A rehearsal may invoke the worker several times with similar declarations.
// Bind each reply independently and reject an earlier reply reused by identity.
// Never trust a PASS flag or an empty gap list on its own.
function tally(items,counts){
 const terms=new Set(items);
 return Object.keys(counts).length===terms.size&&[...terms].every(key=>
  Object.hasOwn(counts,key)&&counts[key]===items.filter(t=>t===key).length);
}
function coverage(c,tx,removed,forward){
 const gaps=c.gaps;
 check(c.scope==='change_and_dependencies'&&c.truncated===false&&
  Number.isSafeInteger(c.in_scope)&&c.in_scope>=removed.size&&c.in_scope<=tx.changes.length&&
  (!forward||c.in_scope===tx.changes.length)&&c.gap_count===gaps.length&&
  c.clear===c.in_scope-gaps.length&&c.clear>=0&&
  c.percent===(c.in_scope?Math.floor(c.clear*1000/c.in_scope)/10:null)&&
  c.indexed_only===gaps.filter(g=>g.indexed_only).length&&
  new Set(gaps.map(g=>g.object)).size===gaps.length&&tally(gaps.map(g=>g.kind),c.by_kind));
 for(const g of gaps){
  check(g.source==='candidate'&&g.object.startsWith(g.kind+' ')&&
   g.removed===removed.has(g.object)&&typeof g.indexed_only==='boolean'&&
   tx.changes.some(v=>g.object===v.object&&g.line===v.line)&&
   Array.isArray(g.codes)&&g.codes.length>0&&g.codes.every(k=>/^[A-Z0-9_]+$/.test(k)));
  if(forward)check(g.codes.some(k=>tx.findings.some(f=>!f.phase&&f.code===k&&f.object===g.object)));
 }
}
export function reviewInspector(inspect,entry){
 const seen=new WeakSet();
 return async request=>{
  const {base,change,mode,target}=request;
  const raw=await inspect(Object.freeze({...request}));
  check(raw&&!seen.has(raw));
  seen.add(raw);
  const tx=structuredClone(raw),r=tx.change_report,h=r.sha256,m=tx.manual_rollback,a=tx.generated_rollback;
  const supplied=mode===9,script=supplied?target.slice(version.length+1):null;
  const pass=tx.status==='PASS',forward=tx.forward_status==='PASS',failure=tx.status==='FAIL';
  const risk=forward&&entry.service&&h.proposal===entry.hash&&serviceRisk(entry.row.findings,entry.profile);
  if(risk)check(serviceBlocked(tx,risk));
  const net=tx.changes.filter(c=>c.action!=='unchanged');
  check(!tx.error&&tx.cancelled===undefined&&tx.rollback===undefined&&
   r.coverage_gaps===tx.coverage.gap_count&&r.rollback.journal===null&&
   r.baseline_objects===tx.baseline_objects&&m.error===undefined&&
   request.strict===true&&request.network===''&&(supplied?target===version+'\n'+script&&!!script:mode===1&&target===version)&&
   tx.strict===true&&tx.native_verified===false&&tx.mode==='merge'&&tx.network_objects===0&&
   tx.target_version===version&&r.strict===true&&r.mode==='merge'&&r.target===version&&
   r.schema==='bigip-offline/change-review-v1'&&h.baseline===await hash(base)&&h.proposal===await hash(change)&&
   h.network===null&&h.rollback===(supplied||pass?await hash(script||a.script):null)&&
   r.status===tx.status&&r.forward_status===tx.forward_status&&
   tx.finding_count===tx.findings.length&&r.finding_count===tx.finding_count&&
   tally(tx.findings.map(f=>f.code),r.finding_codes)&&tx.findings.some(f=>f.level==='FAIL')===failure&&
   r.net_changes===net.length&&r.changes.length===net.length&&
   net.every((c,i)=>c.object===r.changes[i].object&&c.action===r.changes[i].action)&&
   tx.result_objects===tx.baseline_objects+net.filter(c=>c.action==='create').length&&
   r.rollback.generated===a.status&&r.rollback.manual===m.status&&
   r.rollback.residual_count===(supplied?m.residual_objects.length:null));
  for(const gate of [tx.rollback_gate,r.rollback.gate])check(gate.required===!!net.length&&
   gate.source===(!net.length?'none':supplied?'supplied':'generated')&&gate.verified===pass&&
   gate.status===(!net.length?'NO_CHANGE':pass?'VERIFIED':'BLOCKED'));
  coverage(tx.coverage,tx,new Set(),true);
  check(forward===(tx.coverage.gap_count===0));
  if(!forward&&net.length){
   const codes=tx.findings.filter(f=>!f.phase&&f.code!=='ROLLBACK_INCOMPLETE').map(f=>f.code);
   check(JSON.stringify([...new Set(codes)])===JSON.stringify(entry.row.findings));
  }
  if(pass){
   const lines=a.script.trimEnd().split('\n');
   check(generatedPlanMatches(tx)&&tx.findings.length===0&&a.matches_baseline===true&&a.native_verified===false&&a.status==='PASS'&&
    a.command_count===lines.length&&lines.length===net.length&&(!supplied||script===a.script)&&
    (risk||r.factors.every(f=>Number.isSafeInteger(f.points)&&f.points>=0&&f.points<80))&&
    r.score===Math.min(100,r.factors.reduce((sum,f)=>sum+f.points,0))&&
    r.decision===(risk?'BLOCK':r.score>=20||r.impact.untested_virtuals>0?'REVIEW':'READY_FOR_REVIEW'));
  }else check(a.status==='NOT_RUN'&&a.script===undefined&&a.matches_baseline!==true&&
   r.decision===(net.length?'BLOCK':'REVIEW'));
  if(supplied){
   const removed=new Set(m.steps.filter(s=>s.action==='delete'&&s.status==='STAGED').map(s=>s.object));
   coverage(m.coverage,tx,removed,false);
   if(!failure)check(m.coverage.in_scope===tx.changes.length&&
    sameObjects(m.coverage.gaps.map(g=>g.object),tx.coverage.gaps.map(g=>g.object))&&
    m.coverage.gaps.every(g=>tx.coverage.gaps.some(o=>o.object===g.object&&o.indexed_only===g.indexed_only&&
     JSON.stringify(o.codes)===JSON.stringify(g.codes.filter(c=>c!=='UNDO_STRUCTURE_ONLY')))));
   if(failure)check(tx.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'&&f.level==='FAIL'));
   if(entry.setting)check(m.steps.length===1&&m.steps[0].line===1);
  }else check(m.status==='NOT_REQUESTED'&&m.residual_objects===undefined&&m.steps===undefined);
  return tx;
 };
}

// Check every interrupted inverse. A truncated or misdirected script must
// fail for the expected residual objects, not just an unrelated error.
async function replay(inspect,base,change,undo,alternative,risk=null){
 const commands=undo.trimEnd().split('\n'),objects=commands.map(c=>c.slice(7));
 check(commands.length<=16&&commands.every(c=>/^delete [a-z0-9 -]+ \/Common\/[A-Za-z0-9_.-]+$/.test(c))&&
  new Set(objects).size===commands.length&&undo===commands.join('\n')+'\n');
 const baseline=await hash(base),proposal=await hash(change);
 let interrupted=0;
 for(let i=objects.length===1?0:1;i<=objects.length;i++){
  const complete=i===objects.length;
  const script=i?commands.slice(0,i).join('\n')+'\n':commands[0]+'_missing\n';
  const tx=structuredClone(await inspect({mode:9,target:version+'\n'+script,network:'',base,change,strict:true}));
  const r=tx.change_report,h=r.sha256,m=tx.manual_rollback;
  // The pinned historical worker still emits the original coverage gaps.
  // Lock to one strict outcome for every prefix and the complete script.
  if(!interrupted&&risk&&tx.forward_status==='REVIEW')risk=null;
  const forward=alternative||risk?'PASS':'REVIEW';
  const status=complete?forward:'FAIL',verified=status==='PASS';
  check(tx.strict===true&&tx.native_verified===false&&tx.mode==='merge'&&tx.network_objects===0&&
   tx.target_version===version&&r.strict===true&&r.mode==='merge'&&r.target===version&&
   r.schema==='bigip-offline/change-review-v1'&&h.baseline===baseline&&h.proposal===proposal&&
   h.network===null&&h.rollback===await hash(script)&&r.net_changes===objects.length&&
   tx.result_objects===tx.baseline_objects+objects.length&&tx.status===status&&r.status===status&&
   tx.forward_status===forward&&r.forward_status===tx.forward_status&&
   tx.finding_count===tx.findings.length&&r.finding_count===tx.finding_count&&
   m.status===status&&r.rollback.manual===status&&m.matches_baseline===complete&&
   sameObjects(m.residual_objects,objects.slice(i))&&r.rollback.residual_count===objects.length-i&&
   tx.generated_rollback.status===(verified?'PASS':'NOT_RUN')&&r.rollback.generated===tx.generated_rollback.status);
  for(const changes of [tx.changes,r.changes])
   check(changes.every(c=>c.action==='create')&&sameObjects(changes.map(c=>c.object),objects));
  for(const g of [tx.rollback_gate,r.rollback.gate])
   check(g.source==='supplied'&&g.required===true&&g.verified===verified&&g.status===(verified?'VERIFIED':'BLOCKED'));
  if(i)check(m.steps.length===i&&m.steps.every((step,j)=>step.action==='delete'&&step.status==='STAGED'&&
   step.step===j+1&&step.line===j+1&&step.object===objects[j]));
  if(!i){
   const missing=objects[0]+'_missing',step=m.steps[0];
   check(m.steps.length===1&&step.status==='FAILED'&&step.action==='delete'&&step.line===1&&
    step.step===1&&step.object===missing&&m.coverage.in_scope===0&&tx.findings.some(f=>
     f.phase==='rollback'&&f.code==='TRANSACTION'&&f.object===missing&&f.level==='FAIL'));
  }
  if(!verified)check(r.decision==='BLOCK'&&tx.findings.some(f=>f.code==='ROLLBACK_REQUIRED'));
  if(!complete){
   check(tx.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'));
   interrupted++;
   continue;
  }
  if(verified)check(tx.findings.length===0&&m.coverage.gap_count===0&&
   (risk?serviceBlocked(tx,risk):['READY_FOR_REVIEW','REVIEW'].includes(r.decision))&&tx.generated_rollback.script===undo&&
   tx.generated_rollback.matches_baseline===true&&tx.generated_rollback.command_count===i);
  else check(m.coverage.gap_count>0);
  return Object.freeze({objects:i,interrupted,strict:status,...(risk?{risk,decision:'BLOCK'}:{}),
   gaps:Object.freeze([...new Set(m.coverage.gaps.map(g=>g.object))])});
 }
 throw Error('Missing replay');
}

async function objectExamples(entry,inspect){
 const {source,service,row,profile}=entry;
 let original,base,change,undo,alternativeBase,modules,reason;
 if(service){
  const fix=generateServiceFix(service.index);
  original=fix.original;
  change=fix.corrected;
  modules=profile;
  base=alternativeBase=modeledBaseline(profile);
  const target=lookupMcpd({version,build,modules,baselineSha256:await hash(base),proposalSha256:await hash(change)});
  check(target?.exact&&target.decision==='ACCEPTED'&&target.strict==='PASS'&&target.rollback);
  reason=serviceAdvice(row,archive.rows[target.rowIndex]);
  check(reason);
  undo=row.correction.undo;
  const tx=structuredClone(await inspect({mode:1,strict:true,target:version,base,change,network:''}));
  check(await boundMergeRecovery(tx,base,change)&&tx.generated_rollback.script===undo);
 }else{
  const draft=await moduleReview(source,inspect);
  check(draft?.kind==='ALTERNATIVE'&&draft.alternative.modeledRollback===true);
  ({modules,base:alternativeBase,change,undo}=draft.alternative);
  original=change;
  base=row.recoveryControl.example.original;
  reason=draft.required[1];
 }
 const evidence=lookupMcpd({version,build,modules:profile,baselineSha256:await hash(base),proposalSha256:await hash(original)});
 check(evidence?.exact&&evidence.decision==='ACCEPTED'&&evidence.strict==='REVIEW'&&!evidence.rollback&&
  evidence.proposalSha256===entry.hash&&archive.rows[evidence.rowIndex]===row);
 const risk=service&&serviceRisk(row.findings,profile);
 const held=await replay(inspect,base,original,undo,false,risk);
 const alternate=await replay(inspect,alternativeBase,change,undo,true);
 const message='The original example remains blocked. Undo removed all '+held.objects+' modeled objects. '+
  (held.risk?'The original and alternative passed offline rollback. The original still carries a traffic risk ('+risk+'). Live rollback is unverified. ':
   'Strict coverage is incomplete for '+held.gaps.join(', ')+'. '+
   (service?'Only the changed service example passed strict rollback. ':
    'Strict rollback passed on a separate '+modules.toUpperCase().replaceAll(',', ' + ')+' model. '))+
  'Studio blocked all '+(held.interrupted+alternate.interrupted)+' incomplete or incorrect undo attempts. '+reason;
 return result('ALTERNATIVE',message,{held,alternate,alternativeModules:modules});
}

// The optional settings excerpt must be supplied explicitly. Never fill in
// missing prior values from a template or ask for a directory credential.
export async function recoveryReview(source,inspect,options={}){
 try{
  const entry=(await reviewOptions()).find(e=>e.source===source);
  check(entry&&options&&typeof options==='object'&&!Array.isArray(options)&&
   Reflect.ownKeys(options).every(k=>entry.setting&&k==='base'));
  const excerpt=options.base;
  await paired(entry);
  inspect=reviewInspector(inspect,entry);
  if(entry.template){
   const draft=await moduleReview(source,inspect);
   check(draft?.kind==='NEEDS_INPUT');
   return result('CREDENTIAL_REQUIRED',draft.message);
  }
  if(entry.setting){
   const {setting}=entry;
   check(await hash(setting.change)===entry.hash&&entry.row.platformExample.change===setting.change);
   if(!setting.prior)return result('RESIDUAL_STATE',setting.scope);
   if(!Object.hasOwn(options,'base'))return result('BASELINE_REQUIRED','Supply the current setting before checking recovery.');
   const r=await settingsDraft(source,excerpt,inspect);
   check(options.base===excerpt&&r.baseline===await hash(excerpt));
   if(r.status==='OMIT')return result('OMIT',r.message);
   check(r.status==='PASS'&&r.rollbackVerified&&r.proposal===setting.change&&!r.eligible);
   return result('EXCERPT_RESTORED',r.message,{baseline:r.baseline});
  }
  return await objectExamples(entry,inspect);
 }catch{
  return result('UNCONFIRMED','The example or its undo could not be verified. Keep this change blocked.');
 }
}
