// Rehearse fixed historical examples. Never use corrections or provisioning
// examples as evidence of recovery for a different proposal or baseline.
import archive from './qualification-data.mjs';
import {lookupMcpd} from './rc88-mcpd-index.mjs';
import {fullLookup} from './rc88-full-lookup.mjs';
import {reviewOptions} from './rc88-review-editor.mjs';
import {serviceAdvice} from './rc88-review.mjs';
import {moduleReview} from './rc88-module-draft.mjs';
import {generateServiceFix} from './rc88-service-fixes.mjs';
import {settingsDraft} from './rc88-settings-draft.mjs';
import {modeledBaseline} from './merge-generator.mjs';
import {boundMergeRecovery} from './rollback-evidence.mjs';

const version='17.5.1.6',build='0.0.25';
const hash=async s=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',
 new TextEncoder().encode(s))),b=>b.toString(16).padStart(2,'0')).join('');
const check=ok=>{if(!ok)throw Error('Incomplete rollback evidence')};
const result=(status,message,other={})=>Object.freeze({status,message,...other,
 blocked:true,rollbackVerified:false,nativeVerified:false,eligible:false,deploymentEnabled:false});

async function paired(entry){
 const {row,profile,hash:proposalSha256,template}=entry;
 check(row.version===version&&row.build===build&&row.modules===profile&&row.status==='ACCEPTED'&&
  row.verdict==='REVIEW'&&row.rollback===0);
 for(const modules of ['asm,ltm','apm,ltm']){
  const baselineSha256=await hash(modeledBaseline(modules));
  const r=fullLookup({version,build,modules,proposalSha256,baselineSha256});
  check(r?.native==='ACCEPTED'&&r.template===template&&r.exact===!template&&!r.conflict&&
   r.engine===archive.engine&&r.eligible===false);
 }
}

function sameObjects(values,expected){
 return values.length===expected.length&&new Set(values).size===values.length&&
  expected.every(name=>values.includes(name));
}

// Check every interrupted inverse. A truncated or misdirected script must
// fail for the expected residual objects, not just an unrelated error.
async function replay(inspect,base,change,undo,alternative){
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
  const status=complete?(alternative?'PASS':'REVIEW'):'FAIL',verified=status==='PASS';
  check(tx.strict===true&&tx.native_verified===false&&tx.mode==='merge'&&tx.network_objects===0&&
   tx.target_version===version&&r.strict===true&&r.mode==='merge'&&r.target===version&&
   r.schema==='bigip-offline/change-review-v1'&&h.baseline===baseline&&h.proposal===proposal&&
   h.network===null&&h.rollback===await hash(script)&&r.net_changes===objects.length&&
   tx.result_objects===tx.baseline_objects+objects.length&&tx.status===status&&r.status===status&&
   tx.forward_status===(alternative?'PASS':'REVIEW')&&r.forward_status===tx.forward_status&&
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
  if(!verified)check(r.decision==='BLOCK'&&tx.findings.some(f=>f.code==='ROLLBACK_REQUIRED'));
  if(!complete){
   check(tx.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'));
   interrupted++;
   continue;
  }
  if(verified)check(tx.findings.length===0&&m.coverage.gap_count===0&&
   ['READY_FOR_REVIEW','REVIEW'].includes(r.decision)&&tx.generated_rollback.script===undo&&
   tx.generated_rollback.matches_baseline===true&&tx.generated_rollback.command_count===i);
  else check(m.coverage.gap_count>0);
  return Object.freeze({objects:i,interrupted,strict:status,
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
 const held=await replay(inspect,base,original,undo,false);
 const alternate=await replay(inspect,alternativeBase,change,undo,true);
 const message='The original example remains blocked. Undo removed all '+held.objects+
  ' modeled objects, but strict coverage is incomplete for '+held.gaps.join(', ')+'. '+
  (service?'Only the changed service example passed strict rollback. ':
   'Strict rollback passed on a separate '+modules.toUpperCase().replaceAll(',', ' + ')+' model. ')+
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
  await paired(entry);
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
   const r=await settingsDraft(source,options.base,inspect);
   if(r.status==='OMIT')return result('OMIT',r.message);
   check(r.status==='PASS'&&r.rollbackVerified&&r.proposal===setting.change&&!r.eligible);
   return result('EXCERPT_RESTORED',r.message,{baseline:r.baseline});
  }
  return await objectExamples(entry,inspect);
 }catch{
  return result('UNCONFIRMED','The example or its undo could not be verified. Keep this change blocked.');
 }
}
