// Exact paired examples only. Keep the original strict REVIEW, even when
// deleting the modeled objects restores the synthetic baseline. A later
// modeled inverse for the original can never remove its traffic block.
import {serviceRisk,serviceBlocked} from './rc88-recovery-review.mjs';
import {fullLookup,matrixLookup} from './rc88-full-lookup.mjs';
import archive,{candidatesMcpd,lookupMcpd} from './rc88-mcpd-index.mjs';
import {modeledBaseline} from './merge-generator.mjs';
import {boundMergeRecovery} from './rollback-evidence.mjs';
import {settingsRows} from './rc88-settings-draft.mjs';
import remedies from './rc91-remedy-data.mjs';
import {serviceFixes,generateServiceFix} from './rc88-service-fixes.mjs';

const version='17.5.1.6',build='0.0.25';
const services=serviceFixes.map(f=>generateServiceFix(f.index));
const check=v=>{if(!v)throw Error('Unconfirmed offline exercise')};
const hash=async text=>Array.from(new Uint8Array(await crypto.subtle.digest('SHA-256',
 new TextEncoder().encode(text))),v=>v.toString(16).padStart(2,'0')).join('');
const flags={blocked:true,eligible:false,rollbackVerified:false,nativeVerified:false,deploymentEnabled:false};
const held=(kind,message,structuralMatch=false,alternative=null)=>
 Object.freeze({...flags,kind,message,structuralMatch,alternative});

function exercise(change,proposalSha256,settingProfile){
 const settings=settingsRows.find(s=>s.change===change);
 if(settings){
  if(settings.kind==='sslo')return null;
  // Never infer a missing current value. This separate, labeled example
  // includes an explicit earlier state. The original profile stays unchanged.
  return {kind:'CURRENT_SETTING',modules:settingProfile??settings.modules,change,prior:settings.prior,
   reason:'The original baseline lacks this setting. Capture its effective current value. The example uses a synthetic prior value. '+settings.scope};
 }
 const service=services.find(s=>s.original===change);
 if(service)return {kind:'SERVICE_CORRECTION',modules:service.modules,change:service.corrected,
  reason:service.reason+' The alternative changes the proposed service.'};
 const ref=archive.rows.find(([v,b,,p,,template,native,strict,rollback])=>
  v===version&&b===build&&p===proposalSha256&&!template&&native==='ACCEPTED'&&strict==='PASS'&&rollback);
 // The URL-filter example uses the isolated SWG model from RC.46.
 const swg=change==='apm url-filter /Common/qa_filter { description qa }\n';
 if(!ref&&!swg)return null;
 const modules=swg?'apm,asm,ltm,swg':ref[2];
 return {kind:'OTHER_PROFILE',modules,change,expected:ref?.[4],
  reason:'Check module provisioning and readable dependencies. The separate model uses '+modules.toUpperCase()+
   '. Do not change provisioning to reproduce this exercise.'};
}

async function context(modules,base,change){
 return {modules,base,change,version,build,baselineSha256:await hash(base),proposalSha256:await hash(change)};
}

// These fixed exercises have complete, untruncated coverage reports. A
// supplied inverse must independently account for the objects it inspected.
function checkCoverage(c){
 check(c.scope==='change_and_dependencies'&&c.truncated===false&&
  Number.isSafeInteger(c.in_scope)&&c.in_scope>=0&&Array.isArray(c.gaps)&&
  c.gap_count===c.gaps.length&&c.clear===c.in_scope-c.gap_count&&c.clear>=0&&
  c.indexed_only===c.gaps.filter(g=>g.indexed_only).length&&
  c.percent===(c.in_scope?Math.floor(c.clear*1000/c.in_scope)/10:null));
}

async function replay(input,inspect,forward,status,undo,risk=null){
 const {base,change,baselineSha256,proposalSha256}=input;
 const tx=await inspect({mode:undo?9:1,strict:true,base,change,network:'',target:version+(undo?'\n'+undo:'')});
 const r=tx.change_report,sha=r.sha256;
 check(tx.network_objects===0&&tx.native_verified===false&&tx.target_version===version&&r.target===version&&r.schema==='bigip-offline/change-review-v1'&&
  [tx,r].every(t=>t.mode==='merge'&&t.strict===true&&t.forward_status===forward&&t.status===status)&&
  sha.baseline===baselineSha256&&sha.proposal===proposalSha256&&sha.network===null&&
  tx.finding_count===tx.findings.length&&tx.finding_count===r.finding_count);
 const names=tx.changes.map(c=>c.object);
 checkCoverage(tx.coverage);
 check(tx.coverage.in_scope===names.length&&r.coverage_gaps===tx.coverage.gap_count&&
  (forward==='PASS')===(r.coverage_gaps===0)&&r.rollback.journal===null);
 check(names.length>0&&new Set(names).size===names.length&&r.net_changes===names.length&&
  r.changes.length===names.length&&tx.changes.every(c=>
   r.changes.some(other=>other.object===c.object&&other.action===c.action)));
 const pass=status==='PASS';
 check(tx.generated_rollback.status===(pass?'PASS':'NOT_RUN')&&
  r.rollback.generated===tx.generated_rollback.status&&r.rollback.manual===tx.manual_rollback.status&&
  tx.findings.every(f=>f.level==='REVIEW'||(status==='FAIL'&&f.level==='FAIL'))&&
  (pass||tx.findings.some(f=>f.code==='ROLLBACK_REQUIRED')));
 for(const gate of [tx.rollback_gate,r.rollback.gate]){
  check(gate.required===true&&gate.source===(undo?'supplied':'generated')&&
   gate.verified===pass&&gate.status===(pass?'VERIFIED':'BLOCKED'));
 }
 if(Array.isArray(risk)){
  // APM filters and combined access services can carry several hazards.
  // Require every block on each replay, including failed controls.
  const severe=r.factors.filter(f=>f.points>=80);
  const expected=status==='FAIL'?[...risk,'ROLLBACK_BLOCKED']:risk;
  check(forward==='PASS'&&r.decision==='BLOCK'&&severe.length===expected.length&&
   expected.every(code=>severe.filter(f=>f.code===code&&f.points===80&&typeof f.reason==='string'&&f.reason.trim()).length===1)&&
   r.factors.every(f=>Number.isSafeInteger(f.points)&&f.points>=0)&&
   r.score===Math.min(100,r.factors.reduce((n,f)=>n+f.points,0)));
 }else if(risk)check(serviceBlocked(tx,risk));
 check(pass?(risk||['REVIEW','READY_FOR_REVIEW'].includes(r.decision))&&!tx.findings.length:r.decision==='BLOCK');
 if(!undo){
  check(tx.manual_rollback.status==='NOT_REQUESTED'&&r.rollback.manual==='NOT_REQUESTED'&&
   r.rollback.residual_count===null);
  if(pass)check(await boundMergeRecovery(tx,base,change));
  else check(sha.rollback===null&&tx.generated_rollback.status==='NOT_RUN'&&!tx.generated_rollback.script);
  return tx;
 }
 const m=tx.manual_rollback,lines=undo.trimEnd().split('\n');
 checkCoverage(m.coverage);
 check(sha.rollback===await hash(undo)&&m.status===status&&r.rollback.manual===status&&
  m.steps.length===lines.length&&m.steps.every((s,i)=>s.step===i+1&&s.line===i+1)&&
  Array.isArray(m.residual_objects)&&r.rollback.residual_count===m.residual_objects.length);
 if(status==='FAIL'){
  // Verify the failed control itself. A residual object alone cannot
  // establish which command failed or whether later steps were skipped.
  const staged=new Set();
  let failed=false;
  for(const [i,step] of m.steps.entries()){
   if(failed){
    check(step.status==='SKIPPED'&&step.action==='command'&&step.object==='');
    continue;
   }
   check(step.action==='delete'&&lines[i]==='delete '+step.object);
   if(step.status==='FAILED'){failed=true;continue}
   check(step.status==='STAGED'&&names.includes(step.object)&&!staged.has(step.object));
   staged.add(step.object);
  }
  const remaining=names.filter(o=>!staged.has(o));
  check(m.matches_baseline===false&&m.residual_objects.length>0&&
   new Set(m.residual_objects).size===m.residual_objects.length&&
   m.residual_objects.length===remaining.length&&m.residual_objects.every(o=>remaining.includes(o))&&
   tx.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'&&f.level==='FAIL'));
 }else{
  const setting=settingsRows.find(s=>s.kind!=='sslo'&&s.prior&&(s.change===change||s.prior===change));
  check(m.matches_baseline===true&&!m.residual_objects.length&&m.coverage.in_scope===names.length&&
   m.coverage.gap_count===tx.coverage.gap_count&&
   names.length===lines.length&&names.every(o=>m.steps.some(s=>s.object===o))&&
   m.steps.every((s,i)=>s.status==='STAGED'&&
    (s.action==='delete'?lines[i]==='delete '+s.object:
     s.action==='modify'&&setting?.name===s.object&&lines[i].startsWith('modify '+s.object+' '))));
  if(pass)check(m.coverage.gap_count===0&&tx.generated_rollback.script===undo&&
   tx.generated_rollback.command_count===lines.length&&tx.generated_rollback.matches_baseline===true&&
   tx.generated_rollback.native_verified===false);
  else check(m.coverage.gap_count>0&&tx.findings.some(f=>f.phase==='rollback'&&
    ['STRICT_COVERAGE','UNDO_STRUCTURE_ONLY'].includes(f.code)));
 }
 return tx;
}

// Only the original services and the two recorded rename sets have
// independently checked alternatives. Exclude arbitrary customer edits.
export function correctionRisk(change,modules){
 // Only the original standalone listeners have paired corrections. The
 // worker must independently agree on the block and the exact proposal.
 if(['asm,ltm','apm,ltm'].includes(modules)){
  const listener=remedies.examples.find(r=>r.part==='transport'&&r.original===change);
  if(listener?.index===91)return 'UDP_CLIENTSSL_REVIEW';
  if(listener?.index===73||listener?.index===74)return 'DNS_SCOPE';
 }
 const prefix=/\/Common\/(vx|shopwest)_/.exec(change)?.[1];
 const fix=services.find(s=>(prefix?s.original.replaceAll('/Common/qa_','/Common/'+prefix+'_'):s.original)===change);
 if(modules==='asm,ltm'&&fix?.task==='asm/Policy attachment'){
  if(fix.before==='{ inactive ')return 'ASM_ASSOCIATION';
  if(fix.before==='{ asm disable }')return 'ASM_DISABLED';
 }
 return {'ltm/Pool monitor':'MONITOR_ZERO','ltm/Create pool':'POOL_PRIORITY_CAPACITY',
  'ltm/Create virtual server':'RATE_MASK_SCOPE'}[fix?.task]??null;
}
// Match the declaration on a different recorded VE inventory, then
// independently test removal on that inventory's modeled baseline. Never
// return a script or propagate another inventory's result to the original.
const labProfiles=['asm,ltm','apm,ltm'];
function acceptedRecord(record){
 return record?.native==='ACCEPTED'&&record.decision==='ACCEPTED'&&record.exact===true&&
  record.template===false&&!record.conflict&&record.codes.length===0&&record.eligible===false;
}
export async function compareRecordedProfiles(input,inspect){
 try{
  const {modules,base,change}=input;
  if(input.version!==version||input.build!==build||!labProfiles.includes(modules)||
     base!==modeledBaseline(modules)||typeof change!=='string'||!change||change.length>65536||
     change.includes('@EPHEMERAL@'))return null;
  const original=await context(modules,base,change),current=matrixLookup(original);
  if(!acceptedRecord(current)||current.strict!=='REVIEW'||current.rollback)return null;
  const candidates=new Set(labProfiles);
  for(const row of candidatesMcpd(original))if(row.native==='ACCEPTED'&&!row.template&&
     row.strict==='PASS'&&row.rollback)candidates.add(row.modules);
  candidates.delete(modules);
  const matches=[];
  for(const other of candidates){
   const alternative=await context(other,modeledBaseline(other),change);
   const ref=labProfiles.includes(other)?matrixLookup(alternative):lookupMcpd(alternative);
   if(!acceptedRecord(ref)||ref.strict!=='PASS'||ref.rollback!==true||ref.warnings.length)continue;
   check(ref.engine===current.engine&&ref.modules===other&&ref.baselineSha256===alternative.baselineSha256&&
    alternative.base!==base&&alternative.proposalSha256===original.proposalSha256);
   matches.push(alternative);
  }
  if(!matches.length)return null;
  const unchanged=()=>check(input.modules===modules&&input.base===base&&input.change===change&&
   input.version===version&&input.build===build);
  const run=async request=>{
   unchanged();
   const result=structuredClone(await inspect(request));
   unchanged();
   return result;
  };
  const heldReport=await replay(original,run,'REVIEW','REVIEW');
  check(JSON.stringify([...new Set(heldReport.findings.map(f=>f.code))])===JSON.stringify(current.warnings));
  const comparisons=[];
  for(const other of matches){
   const checked=await run({mode:1,base:other.base,change,network:'',target:version,strict:true});
   const {decision,factors}=checked.change_report;
   const high=factors.filter(f=>f.points>=80);
   let risk=high[0]?.code??null;
   if(other.modules==='apm,ltm'&&/^apm url-filter /m.test(change)){
    risk=['URL_FILTER_UNTESTED'];
    if(/^sys url-db url-category /m.test(change))risk.push('URL_CATEGORY_UNTESTED');
    if(/^ltm pool \/Common\/rc91_pool \{ \}$/m.test(change))risk.push('NO_BACKEND');
   }else check(decision==='BLOCK'?high.length===1&&risk:!high.length);
   const generated=await replay(other,async()=>checked,'PASS','PASS',null,risk);
   check(generated.changes.every(c=>c.action==='create')&&generated.changes.length===heldReport.changes.length&&
    heldReport.changes.every(c=>c.action==='create'&&generated.changes.some(d=>d.object===c.object)));
   const undo=generated.generated_rollback.script,lines=undo.trimEnd().split('\n');
   check(lines.every(l=>l.startsWith('delete ')));
   const complete=await replay(other,run,'PASS','PASS',undo,risk);
   check(complete.change_report.decision===decision&&
    JSON.stringify(complete.change_report.factors)===JSON.stringify(factors));
   const missing=lines.at(-1).slice(7);
   const broken=lines.length===1?lines[0]+'_absent\n':lines.slice(0,-1).join('\n')+'\n';
   const control=await replay(other,run,'PASS','FAIL',broken,risk);
   check(control.manual_rollback.residual_objects.length===1&&control.manual_rollback.residual_objects[0]===missing);
   const omitted=other.modules.split(',').filter(m=>!other.base.includes('sys provision '+m+' {'));
   comparisons.push(Object.freeze({modules:other.modules,baselineSha256:other.baselineSha256,
    accepted:true,modeledRestoration:true,negativeControlRejected:true,decision,
    risk:Array.isArray(risk)?risk.join(' + '):risk,
    reason:high.map(f=>f.reason).join(' ')||null,omitted:Object.freeze(omitted),...flags}));
  }
  unchanged();
  return Object.freeze({modules,proposalSha256:original.proposalSha256,baselineSha256:original.baselineSha256,
   comparisons:Object.freeze(comparisons),...flags});
 }catch{return null}
}

export async function acceptedReview(input,inspect){
 try{
  const {modules,base,change}=input;
  if(input.version!==version||input.build!==build||!['asm,ltm','apm,ltm'].includes(modules)||
     base!==modeledBaseline(modules)||typeof change!=='string'||!change||change.length>65536)return null;
  const unchanged=()=>check(input.modules===modules&&input.base===base&&input.change===change&&
   input.version===version&&input.build===build);
  const original=await context(modules,base,change),record=fullLookup(original);
  if(!record){
   const current=matrixLookup(original);
   if(current?.native!=='ACCEPTED'||!current.exact||current.template||current.eligible!==false)return null;
   const risk=current.strict==='PASS'&&current.rollback?correctionRisk(change,modules):null;
   if(current.strict!=='REVIEW'&&!risk)return null;
   const proof=await pairedRehearsal(original,inspect,risk);
   unchanged();
   return proof;
  }
  if(!record||record.conflict||record.native!=='ACCEPTED'||record.strict!=='REVIEW')return null;
  unchanged();
  if(record.template)return held('CREDENTIAL_REQUIRED',
   'The VE tested a temporary LDAP binding. Capture the original binding and retain a protected credential reference. A template cannot recover a credential.');
  check(record.exact);
  let risk=serviceRisk(record.warnings,modules);
  let before;
  if(risk){
   const current=matrixLookup(original);
   check(current?.exact&&current.native==='ACCEPTED'&&current.strict==='PASS'&&current.rollback&&
    current.eligible===false&&services.some(s=>s.original===change));
   // The archive worker retains its original review and all its findings.
   // Never credit structural recovery unless this specific report proves it.
   const first=await inspect({mode:1,strict:true,base,change,network:'',target:version});
   if(first.forward_status==='REVIEW')risk=null;
   const expected=risk?'PASS':'REVIEW';
   before=await replay(original,async()=>first,expected,expected,null,risk);
  }
  else before=await replay(original,inspect,'REVIEW','REVIEW');
  const strict=risk?'PASS':'REVIEW';
  if(!risk)check(JSON.stringify([...new Set(before.findings.map(f=>f.code))])===JSON.stringify(record.warnings));
  unchanged();
  if(change==='sys provision sslo { level nominal }\n')return held('FIRST_USE_BLOCKED',
   'First use left a residual provisioning entry. Omit the setting only when nominal SSLO is already confirmed. Otherwise keep the change blocked.');
  // RC.88 replays keep the original catalog profile. The RC.91 editor
  // can now exercise an explicit prior on either selected lab profile.
  const draft=exercise(change,original.proposalSha256,input.keepSettingProfile===true?modules:null);
  check(draft);
  const alt=await context(draft.modules,modeledBaseline(draft.modules)+(draft.prior||''),draft.change);
  check((alt.base!==base||alt.change!==change)&&(!draft.expected||draft.expected===alt.baselineSha256));
  const generated=await replay(alt,inspect,'PASS','PASS');
  const undo=generated.generated_rollback.script,lines=undo.trimEnd().split('\n');
  check(lines.length===generated.generated_rollback.command_count&&lines.every(s=>/^(delete|modify) /.test(s)));
  const broken=lines.length===1?'delete ltm node /Common/qa_absent\n':lines.slice(1).join('\n')+'\n';
  await replay(alt,inspect,'PASS','PASS',undo);
  await replay(alt,inspect,'PASS','FAIL',broken);
  const structuralMatch=draft.kind!=='CURRENT_SETTING';
  if(structuralMatch){
   // For a service correction only object bodies change. Check the original
   // object identities against the exact inverse before reusing it.
   check(before.changes.length===lines.length&&before.changes.every(c=>c.action==='create'&&lines.includes('delete '+c.object)));
   await replay(original,inspect,strict,strict,undo,risk);
   await replay(original,inspect,strict,'FAIL',broken,risk);
  }
  unchanged();
  const alternative=Object.freeze({...alt,undo,strict:true,negativeControlRejected:true,
   risk:generated.change_report.decision,...flags});
  if(risk)return held(draft.kind,'The model restored the original and alternative examples. The original remains blocked for traffic risk ('+
   risk+'). '+draft.reason+' Live rollback remains unverified.',true,alternative);
  const originalResult=structuralMatch?
   'Removing the modeled objects restored the original object list. Strict coverage remains incomplete. ':'';
  return held(draft.kind,originalResult+draft.reason+
   ' The inverse passed strict replay only in the separate offline example. Live rollback remains unverified.',structuralMatch,alternative);
 }catch{return null}
}

// Only these complete Deny services have matching validation records on
// both original profiles. The three-module inventory is never a VE record.
async function denyService(original,example){
 check(example.modules==='apm,asm,ltm'&&example.base===modeledBaseline(example.modules));
 const {accessfixExamples}=await import('./rc91-accessfix-examples.mjs');
 const {tlsfixExamples}=await import('./rc91-tlsstack-examples.mjs');
 const fixed=accessfixExamples().some(r=>r.text===original.change&&
  ['waf-fix-default','waf-fix-localized-default','waf-fix-classic','waf-fix-classic-localized','waf-fix-full'].includes(r.id))||
  tlsfixExamples().some(r=>r.text===original.change&&
   ['protected-standard','protected-source','protected-forward','protected-inherit'].includes(r.id));
 check(fixed);
 await pairedAccessHold(original);
}

// Determine the second hold from the original indexed declaration, never
// from the synthetic result whose two independent factors we must verify.
function accessHazard(original){
 const ref=matrixLookup(original);
 if(!ref?.warnings.includes('ACCESS_PROFILE_REVIEW')||!ref.warnings.includes('WAF_ATTACHMENT_SCOPE'))return null;
 const hazards=ref.warnings.filter(code=>['SNAT','SNAT_MODE_REVIEW','SNAT_DUPLICATE_REVIEW',
  'SNAT_FAMILY','PERSIST_DEFAULT','PERSIST_DUPLICATE_COOKIE'].includes(code));
 check(hazards.length<=1);
 // Only these two mixed IPv4 + IPv6 pools (SNAT 105 and holdout 70)
 // lack a family warning in the original, less provisioned inventory.
 if(['ddd56bfb49be81b6c918efc73c23c636c7522da89471987344401e4e843130fd',
     '8dd148a4bd82f59142555cd644797171e01c5e339d8194ac453fd4e72d06e617'].includes(original.proposalSha256)){
  check(!hazards.length||hazards[0]==='SNAT_FAMILY');
  return 'SNAT_FAMILY';
 }
 return hazards[0]??null;
}

async function pairedAccessHold(original,secondary=null){
 for(const modules of labProfiles){
  const query=await context(modules,modeledBaseline(modules),original.change);
  const ref=matrixLookup(query);
  check(acceptedRecord(ref)&&
   ref.version===version&&ref.build===build&&ref.modules===modules&&
   ref.proposalSha256===original.proposalSha256&&ref.baselineSha256===query.baselineSha256&&
   ref.strict==='REVIEW'&&ref.rollback===false&&accessHazard(query)===secondary&&
   ['ACCESS_PROFILE_REVIEW','WAF_ATTACHMENT_SCOPE','ROLLBACK_REQUIRED'].every(k=>ref.warnings.includes(k)));
 }
}

// Compare a complete, separately recorded service. Never substitute
// addresses or policy names into a declaration and reuse its receipt.
async function accessSetting(original,example,code,inspect){
 const persistence=code.startsWith('PERSIST');
 const rows=persistence?(await import('./rc91-persistence-examples.mjs')).persistenceExamples():
  (await import('./rc91-snat-examples.mjs')).snatExamples();
 const sameService=rows.some(row=>row.group==='combined'&&row.text===original.change);
 const choices={
  SNAT:['pool','Specify type snat and reference the two-address pool.'],
  SNAT_MODE_REVIEW:['pool','Use type snat if the pool is intended. Confirm the return path before changing modes.'],
  SNAT_DUPLICATE_REVIEW:['single','List one translation address once. Confirm translation capacity.'],
  SNAT_FAMILY:['single','Use a single IPv4 translation for the IPv4 backends. Verify address ownership and routing.'],
  PERSIST_DEFAULT:['first','Set cookie as the default and explicitly mark source address as secondary.'],
  PERSIST_DUPLICATE_COOKIE:['cookie','Keep one default cookie profile. Confirm session affinity with the application.']
 };
 const [suffix,advice]=choices[code];
 const row=rows.find(r=>r.id==='combined-'+suffix);
 check(row&&row.text!==original.change);
 const comparison=await context(example.modules,example.base,row.text);
 await pairedAccessHold(comparison);
 const risk=['ACCESS_PROFILE_REVIEW'];
 const checkSetting=await replay(comparison,inspect,'PASS','PASS',null,risk);
 const undo=checkSetting.generated_rollback.script;
 const manual=await replay(comparison,inspect,'PASS','PASS',undo,risk);
 check(JSON.stringify(checkSetting.change_report.factors)===JSON.stringify(manual.change_report.factors));
 return Object.freeze({...flags,advice,sameService,proposalSha256:comparison.proposalSha256});
}

// The RC.91 additions have their own observed profiles. Keep the initial
// report separate from both a change in inventory and a service correction.
// A nominal inventory can support a complete inverse and still have an
// unsafe service. Keep both the original hold and the separate traffic block.
// Do not expose a script for a baseline the operator did not supply.
async function blockedInventory(original,before,example,generated,inspect,secondary){
 check(example.change===original.change&&example.base!==original.base&&
  example.proposalSha256===original.proposalSha256&&example.baselineSha256!==original.baselineSha256);
 const factors=generated.change_report.factors;
 const hazards=factors.filter(f=>f.points>=80);
 check(hazards.length===(secondary?2:1));
 const site=secondary==='DNS_FIREWALL_SITE',access=secondary==='ACCESS_DEPENDENCIES';
 const primary=secondary?hazards.find(f=>f.code===(site?'AFM_ATTACHMENT_REVIEW':'ACCESS_PROFILE_REVIEW')):hazards[0];
 check(primary);
 const {code,reason}=primary;
 const names=before.changes.map(c=>c.object);
 const has=prefix=>names.some(name=>name.startsWith(prefix+' '));
 const nominal=m=>example.modules.split(',').includes(m);
 const dns=['DNS_SITE_ORDER','DNS_QUERY_TRANSPORT','DNS_SITE_METHOD'].includes(code);
 const deny=has('apm policy agent ending-deny');
 let extra;
 if(site||access){
  check(!deny&&example.base===modeledBaseline(example.modules)&&has('ltm virtual')&&
   has('ltm pool')&&has('ltm node')&&has('security firewall policy')===nominal('afm')&&
   has('gtm wideip')===nominal('gtm'));
  if(site)check(has('asm policy')&&has('ltm policy')&&has('gtm server')&&
   ['afm,asm,gtm,ltm','afm,apm,asm,gtm,ltm'].includes(example.modules));
  else check(reason.includes('no configured decision path')&&has('apm profile access')&&
   has('apm policy access-policy')&&nominal('apm')&&(nominal('gtm')||nominal('afm')));
  for(const modules of labProfiles){
   const query=await context(modules,modeledBaseline(modules),original.change);
   const ref=matrixLookup(query);
   check(acceptedRecord(ref)&&ref.strict==='REVIEW'&&ref.rollback===false&&ref.modules===modules&&
    ref.version===version&&ref.build===build&&ref.baselineSha256===query.baselineSha256&&
    ref.proposalSha256===original.proposalSha256&&ref.warnings.includes('ROLLBACK_REQUIRED')&&
    ref.warnings.includes(site?'AFM_ATTACHMENT_REVIEW':'ACCESS_PROFILE_REVIEW')&&
    !ref.warnings.includes('AFM_POLICY_REFERENCE'));
  }
  const second=hazards.find(f=>f.code===secondary);
  check(second&&second.reason!==reason);
  extra={secondaryCode:secondary,secondaryReason:second.reason};
 }else if(secondary){
  check(!deny&&example.modules==='apm,asm,ltm'&&example.base===modeledBaseline(example.modules)&&
   has('asm policy')&&has('ltm policy')&&has('ltm pool')&&has('ltm node')&&
   (secondary.startsWith('SNAT')?has('ltm snatpool'):!has('ltm snatpool'))&&
   reason.includes('no configured decision path')&&reason.includes('WAF'));
  const second=hazards.find(f=>f.code===secondary);
  check(second&&second.reason!==reason&&
   factors.filter(f=>f.code===code||f.code===secondary).length===2);
  extra={secondaryCode:secondary,secondaryReason:second.reason};
  await pairedAccessHold(original,secondary);
  extra.setting=await accessSetting(original,example,secondary,inspect);
 }
 if(deny){
  check(code==='APM_PAIR'&&hazards[0].points===80&&reason.includes('Deny')&&reason.includes('WAF')&&
   has('apm profile access')&&has('apm policy access-policy')&&has('apm policy policy-item')&&
   has('asm policy')&&has('ltm policy')&&has('ltm virtual')&&has('ltm pool')&&has('ltm node'));
  await denyService(original,example);
 }
 check(code==='NO_BACKEND'&&has('ltm virtual')&&has('ltm pool')||
  code==='APM_PAIR'&&deny||
  code==='AFM_DETACHED'&&nominal('afm')&&names.every(n=>n.startsWith('security firewall '))||
  code==='AFM_ATTACHMENT_REVIEW'&&nominal('afm')&&has('security firewall policy')&&has('ltm virtual')||
  code==='ACCESS_PROFILE_REVIEW'&&nominal('apm')&&(nominal('asm')||access&&!original.change.includes('/Common/websecurity'))&&has('apm profile access')&&
   has('apm policy access-policy')&&has('ltm virtual')||
  code==='DNS_WAF_SITE'&&nominal('gtm')&&nominal('asm')&&nominal('ltm')&&has('gtm wideip')&&
   has('gtm server')&&has('asm policy')&&has('ltm policy')&&has('ltm virtual')&&has('ltm pool')||
  dns&&nominal('gtm')&&has('gtm wideip'));
 const expected=JSON.stringify(factors);
 const risk=secondary?[code,secondary]:code;
 const strict=await replay(example,async()=>generated,'PASS','PASS',null,risk);
 const undo=strict.generated_rollback.script,lines=undo.trimEnd().split('\n');
 check(lines.length===strict.generated_rollback.command_count&&names.length===lines.length&&
  before.changes.every(c=>c.action==='create'&&lines.includes('delete '+c.object))&&
  strict.changes.length===names.length&&strict.changes.every(c=>c.action==='create'&&names.includes(c.object)));
 const full=await replay(example,inspect,'PASS','PASS',undo,risk);
 check(JSON.stringify(full.change_report.factors)===expected);
 // A one-line omission would request generation again. Test a different
 // target instead. Multi-object checks also exercise every omission.
 async function control(script,missing){
  const failed=await replay(example,inspect,'PASS','FAIL',script,risk);
  check(failed.manual_rollback.residual_objects.includes(missing)&&
   JSON.stringify(failed.change_report.factors.filter(f=>f.code!=='ROLLBACK_BLOCKED'))===expected);
 }
 if(lines.length>1)for(const [i,line] of lines.entries()){
  await control(lines.filter((_,j)=>j!==i).join('\n')+'\n',line.slice(7));
 }
 const wrong=lines.with(0,lines[0]+'_absent').join('\n')+'\n';
 await control(wrong,lines[0].slice(7));
 return Object.freeze({...flags,base:example.base,modules:example.modules,
  baselineSha256:example.baselineSha256,proposalSha256:example.proposalSha256,
  modeledRestoration:true,negativeControlRejected:true,omissions:lines.length>1?lines.length:0,
  serviceCode:code,serviceReason:reason,...extra});
}

// Compare only a complete, paired archive example. Missing firewall
// attachments were sometimes accepted by MCPD. Never infer a customer
// policy name or transfer the corrected example's inverse to the original.
async function bindingRepair(original,inspect){
 const {change,modules}=original;
 const rows=change.includes('/Common/bind91_vip ')?
  (await import('./rc91-bindings-examples.mjs')).bindingsExamples():
  (await import('./rc91-edge-examples.mjs')).edgeExamples();
 const row=rows.find(r=>r.text===change);
 if(!row?.repair)return null;
 const fixed=rows.find(r=>r.id===row.repair&&r.group===row.group);
 check(fixed&&fixed.text!==change);
 const changes=[];
 const text=change.split('\n').map(line=>{
  const match=/^ltm virtual (\/Common\/\w+) .*?fw-(?:enforced|staged)-policy ((\/Common\/(?:bind91|edge91)_filter)_(?:absent|unknown|missing)) /.exec(line);
  if(!match)return line;
  const [,listener,from,to]=match;
  changes.push(Object.freeze({listener,from,to}));
  return line.replace(from,to);
 }).join('\n');
 check(changes.length>0&&changes.length<=3&&text===fixed.text);
 for(const profile of labProfiles){
  const input=await context(profile,modeledBaseline(profile),change);
  const prior=matrixLookup(input);
  check(acceptedRecord(prior)&&prior.modules===profile&&prior.proposalSha256===original.proposalSha256&&
   prior.baselineSha256===input.baselineSha256&&prior.strict==='REVIEW'&&prior.rollback===false&&
   prior.warnings.includes('AFM_POLICY_REFERENCE'));
 }
 const input=await context(modules,original.base,text);
 const before=await replay(input,inspect,'REVIEW','REVIEW',null);
 check(!before.findings.some(f=>f.code==='AFM_POLICY_REFERENCE'));
 const inventoryModules=modules==='asm,ltm'?'afm,asm,gtm,ltm':'afm,apm,asm,gtm,ltm';
 const example=await context(inventoryModules,modeledBaseline(inventoryModules),text);
 const tx=await inspect({mode:1,strict:true,base:example.base,change:text,network:'',target:version});
 const inventory=await blockedInventory(input,before,example,tx,inspect,'DNS_FIREWALL_SITE');
 return Object.freeze({...flags,text,proposalSha256:input.proposalSha256,
  changes:Object.freeze(changes),inventory});
}

async function pairedRehearsal(original,inspect,risk){
 const {rehearseStructure}=await import('./rc91-structural-inverse.mjs');
 const {adjustedExample}=await import('./rc91-remedies.mjs');
 const {mergeForecast}=await import('./rc91-merge-forecast.mjs');
 const {base,modules,change}=original;
 const status=risk?'PASS':'REVIEW';
 const before=await replay(original,inspect,status,status,null,risk);
 let structure;
 if(risk){
  const undo=before.generated_rollback.script,lines=undo.trimEnd().split('\n');
  const listener=['DNS_SCOPE','UDP_CLIENTSSL_REVIEW'].includes(risk);
  check(lines.every(s=>s.startsWith('delete '))&&(listener?
   lines.length===1&&before.changes.length===1&&before.changes[0].action==='create'&&
   lines[0]==='delete '+before.changes[0].object&&lines[0].startsWith('delete ltm virtual /Common/'):
   lines.length>1));
  // An empty inverse requests automatic generation. Use a different
  // listener to prove that the exact new object must be removed.
  const broken=listener?lines[0]+'_absent\n':lines.slice(1).join('\n')+'\n';
  await replay(original,inspect,'PASS','PASS',undo,risk);
  await replay(original,inspect,'PASS','FAIL',broken,risk);
  structure={structuralMatch:true,negativeControls:1,message:'The original passed modeled rollback but remains blocked for traffic risk ('+risk+').'};
 }else structure=await rehearseStructure({...original,tx:before},inspect);
 check(structure);
 if(structure.outcome==='MISSING_PRIOR'){
  const row=settingsRows.find(s=>s.kind!=='sslo'&&s.prior===change);
  if(row){
   // Rehearse the opposite direction on a separate snapshot. Never copy an
   // effective default or a populated fixture into the original baseline.
   const example=await context(modules,base+row.change,change);
   const generated=await replay(example,inspect,'PASS','PASS');
   const undo=generated.generated_rollback.script;
   const expected=row.change.slice(row.name.length+3,-3).replace(' { ',' replace-all-with { ');
   check(undo==='modify '+row.name+' '+expected+'\n');
   check(generated.changes.length===1&&generated.changes[0].action==='update'&&
    generated.changes[0].object===row.name&&generated.generated_rollback.command_count===1);
   await replay(example,inspect,'PASS','PASS',undo);
   await replay(example,inspect,'PASS','FAIL','delete ltm node /Common/qa_absent\n');
   const alternative=Object.freeze({...example,undo,strict:true,negativeControlRejected:true,
    risk:generated.change_report.decision,...flags});
   return held('CURRENT_SETTING','This example restores a synthetic populated setting. The original baseline lacks this setting. Capture its stanza and effective fields before building an inverse. A proposed default cannot establish the prior value. '+row.scope,false,alternative);
  }
  check(change.includes('sys provision sslo { level nominal }'));
  return held('FIRST_USE_BLOCKED','This example includes SSLO provisioning. Capture the current provisioning level and verify reversal before changing it. Removing the other objects would leave the provisioning change behind.');
 }
 check(structure.structuralMatch&&structure.negativeControls===1);
 if(!risk&&before.findings.some(f=>f.code==='AFM_POLICY_REFERENCE')&&
    /^gtm wideip a /m.test(change)&&/^security firewall policy /m.test(change)){
  const repair=await bindingRepair(original,inspect);
  if(repair)return Object.freeze({...held('STRUCTURAL_ONLY',structure.message+
   ' The original listener references a missing firewall policy. Review the separate attachment correction. Deployment remains blocked.',true),repair});
 }
 const scope=await mergeForecast(before,base,change,modules);
 check(scope);
 const suggestion=adjustedExample(change);
 if(risk)check(suggestion);
 let example,reason,receipt=null;
 if(suggestion){
  const data=remedies;
  const binding=data.links[original.proposalSha256];
  check(binding&&binding===await hash(suggestion.change)&&data.version===version&&data.build===build&&
   data.profiles.includes(modules)&&data.validationOnly===true&&data.unchanged===true&&data.deploymentEnabled===false);
  // A corrected WAF declaration still requires the ASM namespace.
  // Use the separately observed ASM inventory for the alternative only.
  const needsAsm=modules==='apm,ltm'&&/^asm policy /m.test(suggestion.change);
  const profile=needsAsm?'asm,ltm':suggestion.change.startsWith('ltm lsn-pool ')?'cgnat,'+modules:modules;
  check(data.profiles.includes('asm,ltm'));
  example=await context(profile,modeledBaseline(profile),suggestion.change);
  receipt=data.finished;
  reason=suggestion.reason+' Both VEs accepted this different declaration during validation only.'+
    (needsAsm?' The separate rollback uses the ASM + LTM lab profile. The selected APM + LTM inventory cannot confirm ASM policy access.':
      example.base!==base?' The rollback example also adds a synthetic CGNAT provisioning level.':'');
 }else{
  // RC.46 could restore an APM URL filter only with this four-module
  // inventory. Do not offer a combined rehearsal with additional modules.
  const filter=before.changes.some(c=>c.object.startsWith('apm url-filter '));
  const required=filter?['apm','asm','swg','ltm',...scope.missing.filter(k=>!['dos','urldb'].includes(k))]:scope.missing;
  const provided=modules.split(',');
  // A stock Web Security attachment still requires explicit ASM inventory.
  const web=change.includes('/Common/websecurity')&&/^apm profile access /m.test(change)&&
   /^(gtm wideip|security firewall policy) /m.test(change);
  const other=[...new Set([...required,...provided,...(web?['asm']:[])])].sort();
  const missing=other.filter(k=>!provided.includes(k));
  const synthetic=modeledBaseline(other.join(','));
  if(missing.length&&synthetic!==base&&(!filter||other.length===4)){
   example=await context(other.join(','),synthetic,change);
   reason='This separate example adds modeled provisioning for '+missing.join(', ').toUpperCase()+
    '. Neither appliance was reconfigured or tested with this synthetic baseline.'+
    ' Confirm module availability and read back every affected object on the intended target before relying on the inverse.';
  }
 }
 const basic=()=>held('STRUCTURAL_ONLY',structure.message+' '+actionFor(before),true);
 if(!example)return basic();
 const generated=await inspect({mode:1,strict:true,base:example.base,change:example.change,network:'',target:version});
 const declares=kind=>before.changes.some(c=>c.object.startsWith(kind+' '));
 const publication=declares('gtm server')&&declares('security firewall policy')&&declares('asm policy');
 const access=declares('apm profile access')&&(declares('security firewall policy')||declares('gtm wideip'));
 const secondary=generated.status!=='PASS'?null:publication?'DNS_FIREWALL_SITE':access?'ACCESS_DEPENDENCIES':accessHazard(original);
 if(generated.status==='PASS'&&(secondary||before.changes.some(c=>c.object.startsWith('apm policy agent ending-deny '))))
  check(generated.change_report?.decision==='BLOCK');
 if(generated.status==='PASS'&&generated.change_report?.decision==='BLOCK'){
  check(!suggestion&&!risk);
  const inventory=await blockedInventory(original,before,example,generated,inspect,secondary);
  return Object.freeze({...held('STRUCTURAL_ONLY',structure.message+
   ' Only the synthetic inventory restored the model under strict verification. Deployment remains blocked. '+
   [inventory.serviceReason,inventory.secondaryReason,reason].filter(Boolean).join(' '),true),inventory});
 }
 if(generated.status!=='PASS'){
  check(!suggestion);
  return basic();
 }
 // Check all bindings on the returned report before using its inverse.
 const strict=await replay(example,async()=>generated,'PASS','PASS');
 const undo=strict.generated_rollback.script,lines=undo.trimEnd().split('\n');
 check(lines.length===strict.generated_rollback.command_count&&lines.every(s=>s.startsWith('delete ')));
 const broken=lines.length===1?'delete ltm node /Common/qa_absent\n':lines.slice(1).join('\n')+'\n';
 await replay(example,inspect,'PASS','PASS',undo);
 await replay(example,inspect,'PASS','FAIL',broken);
 const alternative=Object.freeze({...example,undo,strict:true,negativeControlRejected:true,
  risk:strict.change_report.decision,recordedAlternativeAt:receipt,...flags});
 return held(suggestion?'SERVICE_CORRECTION':'OTHER_PROFILE',structure.message+' '+reason+
  (risk?' The separate correction also passed modeled rollback. The original change remains blocked. Live recovery remains unverified.':
   ' Only the separate example passed strict rollback replay. The original change remains blocked.'),true,alternative);
}
function actionFor(tx){
 const has=code=>tx.findings.some(f=>f.code===code);
 if(has('SELF_SERVICE_SCOPE'))return 'Self IP service access is implicit. Confirm which inbound services are required. Set allow-service none only where none are needed, then verify again.';
 if(has('SNI_DETACHED'))return 'Attach the SSL profile to the intended listener or remove it from the proposal, then verify again.';
 if(has('ACCESS_PROFILE_REVIEW'))return 'Test allowed and denied sessions on a provisioned APM sandbox and check policy detachment.';
 if(has('AFM_ATTACHMENT_REVIEW'))return 'Verify rule order, counters and allowed and denied traffic on an AFM sandbox.';
 if(has('DNS_SCOPE'))return 'Check pool membership and DNS responses before and after restoration on a provisioned sandbox.';
 if(has('IRULE_STATIC')&&tx.changes.some(c=>c.object.startsWith('ltm rule ')))
  return 'Confirm the attached rule compiles on the target build. Check event handling and the selected pool for matching and nonmatching traffic before and after rollback.';
 if(tx.changes.some(c=>c.object.startsWith('ltm pool ')))return 'Check active members and the intended backend response.';
 return 'Verify each module dependency and compare readback before and after rollback in a sandbox.';
}
