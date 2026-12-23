// Reproduce a previously reviewed declaration on an explicitly different,
// synthetic provisioning profile. Never suggest changing a customer's VE.
import snapshot from './qualification-data.mjs';
import index,{lookupMcpd} from './rc88-mcpd-index.mjs';
import {comparison,controlDigest,rehearseLdap} from './rc88-review.mjs';
import {boundMergeRecovery} from './rollback-evidence.mjs';

const version='17.5.1.6',build='0.0.25';
const access='apm profile access',ldap='apm aaa ldap',filter='apm url-filter';
const actions=new Map([
 [access,'Confirm policy, logging and listener associations. Validate allowed and denied sessions. Create and remove an access profile in separate transactions.'],
 [filter,'Verify category bindings, allowed and blocked URLs and their audit events. Capture a committed restore on a provisioned target.'],
 ['apm resource webtop','Compare assigned resources for permitted and denied users before and after recovery.'],
 ['security firewall policy','Compare attachments, rule order, allowed and dropped flows and their counters.'],
 ['security firewall rule-list','Capture all consuming policies and verify rule precedence and counters for matching and unrelated flows.'],
 ['gtm datacenter','Capture site membership and test DNS answers during site loss and recovery.'],
 ['gtm pool a','Verify pool member health and DNS answers with active and unavailable members.'],
 ['gtm wideip a','Capture the referenced A pool. Verify DNS answers and fallback when the pool is unavailable.'],
 ['gtm link','Check datacenter and router references, routing and link health after failover.'],
 ['ltm profile analytics','Capture listener associations and compare counters from a known request.'],
 ['ltm lsn-pool','Check translation ranges, port exhaustion and release after session closure.'],
 ['pem policy','Verify subscriber classification for matching and unrelated subscribers.'],
 ['security anti-fraud profile','Capture listener bindings. Test a synthetic alert alongside clean traffic.']
]);
const flags={blocked:true,eligible:false,deploymentEnabled:false,rollbackVerified:false,nativeVerified:false};
const check=value=>{if(!value)throw Error('Unverified module example')};
const hash=async text=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',
 new TextEncoder().encode(text))),n=>n.toString(16).padStart(2,'0')).join('');
const format=profile=>profile.toUpperCase().split(',').join(' + ');

function descriptors(){
 if(index.engine!==snapshot.engine)return [];
 return index.rows.flatMap(([v,b,modules,proposalSha256,baselineSha256,template,status,strict,rollback,,,i])=>{
  const row=snapshot.rows[i],source=row?.sources?.[0]?.[1];
  if(v!==version||b!==build||status!=='ACCEPTED'||strict!=='REVIEW'||rollback||
   !['visibility','credentials'].includes(row?.reviewAction)||row.modules!==modules||
   !source||source!==row.validation87?.original||row.validation87.template!==template||
   row.version!==version||row.build!==build||row.status!==status||row.verdict!==strict||row.rollback!==0)return [];
  const family=template?ldap:row.hiddenNamespace;
  if(!template&&(!actions.has(family)||controlDigest(row)!==proposalSha256))return [];
  return [{row,source,modules,family,template,proposalSha256,baselineSha256}];
 });
}
export function moduleCases(){
 return descriptors().map(({source,modules,family,template})=>({source,modules,family,template}));
}

function credentials(row){
 for(const state of ['absent','existing']){
  check(rehearseLdap(row,state).outcome==='MATCH');
  check(rehearseLdap(row,state,'stillValid').outcome==='MISMATCH');
 }
 return {kind:'NEEDS_INPUT',alternative:null,
  message:'The VE tested a temporary LDAP template. Studio cannot recover the original credential from a template.',
  required:[
   'Confirm APM provisioning and readable LDAP objects. Record whether the binding already exists.',
   'Keep directory secrets outside the draft. Retain a protected reference to the original binding and an independent directory health check.',
   'On an isolated directory, prove permitted and denied binds. Restore the previous binding or absence, revoke the temporary account and confirm it can no longer bind.',
   'Verify the original account can still bind after recovery. A timeout cannot establish a denial.'
  ]};
}

async function recover(entry,inspect){
 const {row,family,modules:originalModules,proposalSha256,baselineSha256}=entry;
 const control=row.recoveryControl;
 const {modules,example,undo,reference}=control;
 const {original,provisioned:base,change}=example;
 check(comparison(row,snapshot.rows)===modules&&modules!==originalModules);
 check(await hash(original)===baselineSha256&&await hash(change)===proposalSha256);
 const baseline=await hash(base),rollback=await hash(undo);
 const alternate=lookupMcpd({version,build,modules,proposalSha256,baselineSha256:baseline});
 // The SWG examples point to an external RC.46 control with no archive row.
 // Treat the replay only as a model result and never infer committed recovery.
 if(family===filter){
  check(reference==='RC.46 URL filter'&&modules==='apm,asm,ltm,swg'&&
   baseline==='e16cb910c79597bd238887b3b6c664d1455e751b62aab6a84e44b2eb54ce94c6');
 }else check(alternate?.exact&&alternate.decision==='ACCEPTED'&&alternate.strict==='PASS'&&
  alternate.rollback&&snapshot.rows[alternate.rowIndex].sources.some(s=>s[1]===reference));
 const run=async(mode,base,expected,script='')=>{
  const result=await inspect({mode,base,change,strict:true,target:version+(script?'\n'+script:''),network:''});
  const report=result.change_report,sha=report.sha256;
  check(result.mode==='merge'&&result.strict===true&&result.target_version===version&&result.native_verified===false&&
   report.strict===true&&report.mode==='merge'&&report.target===version&&sha.baseline===expected&&
   sha.proposal===proposalSha256&&sha.network===null&&result.status===report.status&&
   result.forward_status===result.status&&report.forward_status===result.status&&
   result.rollback_gate.required===true&&report.rollback.gate.required===true);
  return result;
 };
 const held=await run(1,original,baselineSha256);
 check(held.status==='REVIEW'&&held.change_report.decision==='BLOCK'&&held.rollback_gate.verified===false&&
  held.rollback_gate.status==='BLOCKED'&&held.change_report.sha256.rollback===null);
 const generated=await run(1,base,baseline);
 check(await boundMergeRecovery(generated,base,change)&&generated.generated_rollback.script===undo);
 const supplied=await run(9,base,baseline,undo);
 const lines=undo.trimEnd().split('\n'),manual=supplied.manual_rollback;
 for(const [result,source] of [[generated,'generated'],[supplied,'supplied']]){
  check(result.status==='PASS'&&result.change_report.sha256.rollback===rollback&&
   ['READY_FOR_REVIEW','REVIEW'].includes(result.change_report.decision)&&
   result.generated_rollback.script===undo&&result.generated_rollback.command_count===lines.length&&
   result.generated_rollback.matches_baseline===true&&result.generated_rollback.status==='PASS'&&
   result.change_report.rollback.residual_count===(source==='generated'?null:0)&&result.findings.length===0);
  for(const g of [result.rollback_gate,result.change_report.rollback.gate])
   check(g.source===source&&g.status==='VERIFIED'&&g.verified===true);
 }
 check(manual.status==='PASS'&&manual.matches_baseline===true&&manual.residual_objects.length===0&&
  manual.steps.length===lines.length&&manual.steps.every((s,i)=>s.action==='delete'&&s.status==='STAGED'&&
   s.step===i+1&&s.line===i+1&&lines[i]==='delete '+s.object));
 const required=[
  'Confirm licensing and read access for '+family+'. Capture prior objects, dependencies and references. A hidden object is not proof of absence.',
  actions.get(family),
  'Verify complete readback and behavior after recovery. Test interruption before relying on the inverse.'
 ];
 if(lines.length>1)required.push('The inverse covers the complete '+lines.length+'-object example. Rebuild recovery from readback after any partial failure.');
 return {kind:'ALTERNATIVE',message:'The declaration stays the same. Its offline inverse passed on the '+format(modules)+
  ' example. The original '+format(originalModules)+' profile still lacks verified recovery.',
  required,alternative:{modules,base,change,undo,reference,modeledRollback:true,
   recordedAcceptance:family!==filter,automaticProvisioning:false,eligible:false,deploymentEnabled:false}};
}

async function resolve(entries,inspect){
 if(entries.length!==1)return null;
 const entry=entries[0],{row,source,modules,family,template}=entry;
 const result=template?credentials(row):await recover(entry,inspect);
 return {...flags,source,modules,family,...result};
}

export async function moduleReview(source,inspect){
 try{return await resolve(descriptors().filter(e=>e.source===source),inspect)}catch{return null}
}
export async function moduleDraft(input,inspect){
 try{
  const {modules,base,change}=input;
  if(input.version!==version||input.build!==build||typeof base!=='string'||typeof change!=='string'||
     base.length>8192||change.length>65536)return null;
  const before=await hash(base),proposal=await hash(change);
  return await resolve(descriptors().filter(e=>e.modules===modules&&e.baselineSha256===before&&
   e.proposalSha256===proposal),inspect);
 }catch{return null}
}
