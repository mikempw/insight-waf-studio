// Local policy projections only. Never send policy exports, credentials or
// signature definitions to a device or include them in the review record.
import {check} from './policy.mjs';
import {documentOf,edit,object,parse} from './document.mjs';
import {signatureID} from './coverage.mjs';
import {boundMergeRecovery,boundRecovery} from './rollback-evidence.mjs';

const policy='WAF policy',attachment='Policy attachment',signature='Signature settings';
const settings=['enabled','performStaging','alarm','block'];
const modes=['transparent','blocking'];
const name=s=>typeof s==='string'&&/^[A-Za-z][A-Za-z0-9_-]{0,47}$/.test(s);
const path=s=>typeof s==='string'&&/^\/Common\/[A-Za-z][A-Za-z0-9_.-]{0,62}$/.test(s);
function fields(input,required){
 check(object(input)&&[Object.prototype,null].includes(Object.getPrototypeOf(input))&&
  Object.keys(input).length===required.length&&required.every(k=>Object.hasOwn(input,k)),
  'Supply exactly the fields in the example. Keep policy exports and credentials out of this review.');
}
function review(task,input){
 const warnings=[],blockers=[];
 let target,field;
 if(task===attachment){
  fields(input,['virtualServer','listenerPolicy','profiles','before','after']);
  const {virtualServer,listenerPolicy,profiles,before,after}=input;
  check(path(virtualServer)&&path(listenerPolicy)&&path(after)&&(before===null||path(before)),
   'Use /Common/ paths. Set before to null only for a listener with no current WAF association.');
  check(Array.isArray(profiles)&&profiles.length<=32&&new Set(profiles).size===profiles.length&&profiles.every(path),
   'List distinct profile paths for the intended virtual server.');
  for(const profile of ['/Common/tcp','/Common/http','/Common/websecurity']){
   if(!profiles.includes(profile))blockers.push('Confirm '+profile+' on the listener before reviewing this attachment.');
  }
  if(profiles.some(s=>s.toLowerCase()==='/common/fastl4'))blockers.push('Use a full TCP and HTTP proxy for this WAF attachment.');
  target={virtualServer,listenerPolicy,profiles:[...profiles]};
  field='wafPolicy';
  warnings.push('This is an association plan. Check the current listener policy, active WAF policy, rule order and traffic on the target. No policy document is changed.');
 }else if(task===policy){
  fields(input,['policy','before','after']);
  check(modes.includes(input.before)&&modes.includes(input.after),'Use transparent or blocking for both modes.');
  target={policy:input.policy};
  field='enforcementMode';
  warnings.push(input.after==='blocking'?'Blocking may interrupt valid requests. Check staged signatures, violations and exceptions first.':
   'Transparent mode can allow requests that were previously blocked.');
 }else{
  check(task===signature,'Choose an available WAF review task.');
  fields(input,['policy','signatureId','setting','before','after']);
  const id=signatureID(input.signatureId);
  check(id&&settings.includes(input.setting),'Enter a valid signature ID and one supported setting.');
  check((input.before===null||typeof input.before==='boolean')&&typeof input.after==='boolean',
   'Use Boolean flags. Set before to null only for an inherited setting.');
  target={policy:input.policy,signatureId:id};
  field=input.setting;
  warnings.push('Review signature membership, installed revision, staging and policy enforcement. A single override cannot establish protection.');
 }
 if(task!==attachment)check(name(input.policy),'Use a Studio policy name starting with a letter, up to 48 letters, digits, underscores or hyphens.');
 const {before,after}=input;
 const show=value=>value===null?(task===attachment?'unassigned':'inherited'):String(value);
 const changed=before!==after;
 if(!changed)blockers.push('The proposed and current values match. Choose a different setting.');
 return {module:'asm',task,status:blockers.length?'BLOCK':'REVIEW',target,
  changes:changed?[field+' · '+show(before)+' → '+show(after)]:[],warnings,blockers,
  restore:changed?['Restore '+field+' to '+show(before)+' only if the current value still equals '+show(after)+'.']:[],
  diff:changed?[{field,before,after}]:[],restoreDiff:changed?[{field,before:after,after:before}]:[],
  rollbackVerified:false,nativeVerified:false,productionApproved:false,deploymentEnabled:false};
}

function taskReview(task,example){
 return Object.freeze({module:'asm',task,example:Object.freeze(example),review:input=>review(task,input)});
}
export const reviews=Object.freeze([
 taskReview(policy,{policy:'customer-portal',before:'transparent',after:'blocking'}),
 taskReview(attachment,{virtualServer:'/Common/qa_service',listenerPolicy:'/Common/qa_bind',
  profiles:Object.freeze(['/Common/tcp','/Common/http','/Common/websecurity']),before:null,after:'/Common/qa_waf'}),
 taskReview(signature,{policy:'customer-portal',signatureId:200000001,setting:'performStaging',before:true,after:false})
]);

// A release projection deliberately excludes credentials, policy content and
// signature definitions. It cannot prove the origin of a supplied reading.
const version='17.5.1.6',build='0.0.25',modules='asm,ltm';
const limits={productionApproved:false,deploymentEnabled:false,rollbackVerified:false,
 nativeVerified:false,policyContentVerified:false,trafficVerified:false,liveTargetChecked:false};
const modeFlag=mode=>mode==='blocking'?'enabled':'disabled';
const equal=(a,b)=>a===b||(Array.isArray(a)&&Array.isArray(b)&&a.length===b.length&&
 b.every((x,i)=>equal(a[i],x)))||(object(a)&&object(b)&&Object.keys(a).length===Object.keys(b).length&&
 Object.keys(b).every(k=>Object.hasOwn(a,k)&&equal(a[k],b[k])));

function project(task,original,change,value){
 const state=structuredClone(original);
 if(task===policy){
  state.enforcementMode=value;
  state.blockingMode=modeFlag(value);
 }else if(task===signature)state.rule[change.setting]=value;
 else state.listener.wafPolicy=value;
 return state;
}
function imported(state){
 const {policy,enforcementMode,rule}=state;
 return {status:'COMPLETED',warningCount:0,policy,enforcementMode,...(rule?{rule:structuredClone(rule)}:{})};
}
export function wafReleaseExample(task){
 const spec=reviews.find(r=>r.task===task);
 check(spec,'Choose an available WAF review task.');
 const change=structuredClone(spec.example);
 const mode=task===policy?change.before:'blocking';
 const original={policy:task===attachment?change.after.slice(8):change.policy,
  enforcementMode:mode,blockingMode:modeFlag(mode),active:true,isModified:false};
 if(task===attachment)original.listener={virtualServer:change.virtualServer,listenerPolicy:change.listenerPolicy,
  profiles:[...change.profiles],wafPolicy:change.before,published:true,attached:true,rule:'qa_default',strategy:'first-match'};
 if(task===signature){
  original.installed={signatureId:change.signatureId,revision:'1',isUserDefined:false};
  original.rule={signatureId:change.signatureId,revision:'1',inPolicy:true,enabled:true,performStaging:true,
   alarm:true,block:true};
  original.attackSignatureBlock=true;
 }
 const applied=project(task,original,change,change.after);
 return {version,build,modules,change,original,...(task===attachment?{}:{imported:imported(applied)}),
  applied,rollbackFrom:structuredClone(applied),...(task===attachment?{}:{rollbackImported:imported(original)}),
  restored:structuredClone(original)};
}

// The proposed draft supplies intent independently of the observations. The
// two device readings can agree with each other and still violate that intent.
function checkDraft(task,doc,expectedName,applied,change,requireMatch){
 const {policy:p}=documentOf(doc.raw);
 const full='/Common/'+expectedName;
 requireMatch((p.name===expectedName||p.name===full)&&
  (!Object.hasOwn(p,'partition')||p.partition==='Common')&&
  (!Object.hasOwn(p,'fullPath')||p.fullPath===full),
  'The proposed draft and observed policy identity differ. Check the name, partition and full path.');
 requireMatch(modes.includes(p.enforcementMode)&&p.enforcementMode===applied.enforcementMode&&
  modeFlag(p.enforcementMode)===applied.blockingMode,
  task===attachment&&p.enforcementMode==='transparent'&&applied.enforcementMode==='blocking'?
   'The draft requests transparent mode but the supplied export shows blocking. Both VEs recorded this mismatch for fixture 44. Stop and check the policy before attaching it.':
   'The proposed draft must specify the same enforcement mode as the applied JSON export and TMSH blocking mode.');
 if(task===signature){
  const entry=findSignature(p,signatureID(change.signatureId));
  requireMatch(Object.hasOwn(entry,change.setting)&&
   settings.every(k=>!Object.hasOwn(entry,k)||entry[k]===applied.rule[k]),
   'The selected inline override or another explicit signature flag differs from the applied rule. Check the draft and staging state.');
  // Individual signature flags cannot override a disabled violation.
  // A minimal draft may omit the section and use the observed effective flag.
  if(Object.hasOwn(p,'blocking-settings')){
   const blocking=p['blocking-settings'];
   const violations=blocking?.violations;
   const matches=Array.isArray(violations)?violations.filter(v=>v?.name==='VIOL_ATTACK_SIGNATURE'):[];
   const inline=value=>object(value)&&!('$action' in value)&&!('$ref' in value);
   requireMatch(inline(blocking)&&matches.length===1&&inline(matches[0])&&matches[0].block===applied.attackSignatureBlock,
    'Check VIOL_ATTACK_SIGNATURE in the draft. Supply one explicit blocking violation that matches the observed setting.');
  }
 }
}

export function verifyWafRelease(task,input,draft){
 const attach=task===attachment;
 fields(input,['version','build','modules','change','original','applied','rollbackFrom','restored',
  ...(attach?[]:['imported','rollbackImported'])]);
 const {change,original,applied,rollbackFrom,restored}=input;
 const report=review(task,change),{blockers,warnings}=report;
 const requireMatch=(ok,message)=>{if(!ok)blockers.push(message)};
 requireMatch(input.version===version&&input.build===build&&input.modules===modules,
  'The reference covers TMOS 17.5.1.6 build 0.0.25 with ASM and LTM. Confirm the target profile.');
 const expectedName=attach?change.after.slice(8):change.policy;
 const stateFields=['policy','enforcementMode','blockingMode','active','isModified',
  ...(attach?['listener']:task===signature?['installed','rule','attackSignatureBlock']:[])];
 for(const [phase,state] of [['Original',original],['Applied',applied],['Before recovery',rollbackFrom],['Restored',restored]]){
  fields(state,stateFields);
  requireMatch(name(state.policy)&&state.policy===expectedName,phase+' policy identity differs. Check the policy name and partition.');
  requireMatch(modes.includes(state.enforcementMode)&&state.blockingMode===modeFlag(state.enforcementMode),
   phase+' JSON enforcement mode and TMSH blocking mode disagree. Read both again.');
  requireMatch(state.active===true&&state.isModified===false,phase+' policy must be active with no unapplied edits.');
  if(attach){
   const l=state.listener;
   fields(l,['virtualServer','listenerPolicy','profiles','wafPolicy','published','attached','rule','strategy']);
   requireMatch(l.virtualServer===change.virtualServer&&l.listenerPolicy===change.listenerPolicy&&equal(l.profiles,change.profiles),
    phase+' virtual server, listener policy or profiles differ from the attachment plan.');
   requireMatch(l.attached===true&&l.published===true&&l.rule==='qa_default'&&l.strategy==='first-match',
    phase+' requires the published listener policy and modeled first-match default rule. Check attachment and rule order.');
  }else if(task===signature){
   const {installed,rule}=state;
   fields(installed,['signatureId','revision','isUserDefined']);
   fields(rule,['signatureId','revision','inPolicy',...settings]);
   const id=report.target.signatureId;
   requireMatch(signatureID(installed.signatureId)===id&&signatureID(rule.signatureId)===id&&
    installed.isUserDefined===false&&typeof installed.revision==='string'&&/^[1-9]\d{0,14}$/.test(installed.revision)&&
    installed.revision===rule.revision,phase+' needs the installed vendor signature and matching policy revision.');
   requireMatch(rule.inPolicy===true&&settings.every(k=>typeof rule[k]==='boolean'),
    phase+' needs explicit effective signature membership, staging and action flags. Resolve inherited settings first.');
   requireMatch(state.enforcementMode==='blocking'&&state.attackSignatureBlock===true,
    phase+' requires blocking mode and a blocking attack signature violation.');
  }
 }
 if(draft!==undefined)checkDraft(task,draft,expectedName,applied,change,requireMatch);
 const expected=project(task,original,change,change.after);
 requireMatch(equal(original,project(task,original,change,change.before)),
  'The original value differs from the proposal. Refresh the starting policy or association.');
 if(!attach){
  for(const [phase,observed,target] of [['Forward',input.imported,expected],['Recovery',input.rollbackImported,original]]){
   const wanted=imported(target);
   fields(observed,Object.keys(wanted));
   requireMatch(equal(observed,wanted),phase+' import must complete without warnings and export the intended settings.');
  }
 }
 requireMatch(equal(applied,expected),'Applied settings differ from the requested change. Stop and inspect the exported mode, policy and effective settings.');
 if(attach){
  requireMatch(change.before===null,'An existing WAF binding needs its own policy and recovery check. Only a new association is modeled.');
  requireMatch(original.enforcementMode==='blocking'&&applied.enforcementMode==='blocking',
   'Fixture 44 requested transparent mode but both VEs read back blocking. Hold the service merge. Replay the detached policy and check its mode separately before testing the binding.');
 }
 if(task===signature)requireMatch(applied.rule.enabled&&applied.rule.performStaging===false&&applied.rule.block&&applied.rule.alarm,
  'The applied override must be enabled, out of staging, alarming and blocking for this protection check.');
 requireMatch(equal(rollbackFrom,applied),'The state changed after application. Do not run the inverse against a different state.');
 requireMatch(equal(restored,original)&&equal(project(task,rollbackFrom,change,change.before),original),
  'Recovery must reverse only the requested change and restore every supplied original field.');
 warnings.push('Local comparison of supplied fields only. Check the full policy, installed inventory and allowed and blocked traffic on a matching sandbox.');
 if(blockers.length){
  report.restore=[];
  report.restoreDiff=[];
  warnings.push('Do not apply an inverse from this comparison. Reconcile the live policy, binding and recovery state first.');
 }
 return {...report,status:blockers.length?'BLOCK':'REVIEW',localReleaseMatched:blockers.length===0,
  draftCompared:draft!==undefined,localRestoreCompared:true,...limits};
}

// Replay only the fixed, empty-baseline commands from the two recorded
// WAF lifecycles. No user input or policy export enters the worker.
const base='sys global-settings { hostname lab.example.invalid }\n';
const policyObject='asm policy /Common/qa_guard';
const setup=[
 'ltm profile server-ssl /Common/qa_guard_tls { defaults-from /Common/serverssl }',
 policyObject+' { active policy-type security blocking-mode enabled policy-builder disabled encoding utf-8 }',
 'ltm policy /Common/qa_enforce { controls { asm } requires { http } rules { qa_default { actions { 0 { asm enable policy /Common/qa_guard } } } } strategy /Common/first-match }',
 'ltm node /Common/qa_a { address 192.0.2.81 }',
 'ltm node /Common/qa_b { address 192.0.2.82 }',
 'ltm pool /Common/qa_pool { members { /Common/qa_a:8443 { address 192.0.2.81 } /Common/qa_b:8443 { address 192.0.2.82 } } monitor /Common/https load-balancing-mode round-robin }',
 'ltm virtual /Common/qa_service { destination /Common/198.51.100.91:80 ip-protocol tcp pool /Common/qa_pool profiles { /Common/websecurity { } /Common/tcp { } /Common/http { } /Common/qa_guard_tls { context serverside } } persist { /Common/cookie { default yes } } policies { /Common/qa_enforce { } } source-address-translation { type automap } }'
].join('\n')+'\n';
const cleanup=['ltm virtual /Common/qa_service','ltm policy /Common/qa_enforce',policyObject,
 'ltm pool /Common/qa_pool','ltm profile server-ssl /Common/qa_guard_tls','ltm node /Common/qa_a','ltm node /Common/qa_b'];
const proposals={
 32:'812cfb5d59a4510e758468b1792752bfdb59bc63db0b630e942faf6956150509',
 44:'7f79c00b46c9c71c5bda55c85d7c90b06652edced49b90aee77aa56f7631bcbb',
 create:'9428286631d0d8df255bf28b8a2544a8287ddeefede8320dd9fe47c7661db33f'
};
function runLocal(worker,data){
 return new Promise((resolve,reject)=>{
  const done=value=>{
   clearTimeout(timer);
   if(value)resolve(value);
   else reject(Error('Local WAF replay did not finish. No deployment is authorized.'));
  };
  const timer=setTimeout(()=>done(null),15000);
  worker.onmessage=e=>done(e.data);
  worker.onerror=worker.onmessageerror=()=>done(null);
  try{worker.postMessage({base,network:'',strict:true,...data})}catch{done(null)}
 });
}
async function replay(worker,fixture){
 const detached=fixture==='create';
 const change=detached?'create '+policyObject+' active policy-type security blocking-mode disabled policy-builder disabled encoding utf-8':
  fixture===44?setup.replace('blocking-mode enabled','blocking-mode disabled'):setup;
 const objects=detached?[policyObject]:cleanup;
 const inverse=objects.map(key=>'delete '+key).join('\n');
 const generated=await runLocal(worker,{mode:detached?7:1,change,target:version});
 const bound=detached?boundRecovery:boundMergeRecovery;
 check(generated.target_version===version&&generated.baseline_objects===1&&generated.result_objects===objects.length+1&&
  generated.change_report?.sha256?.proposal===proposals[fixture]&&await bound(generated,base,change),
  'The generated inverse did not match the fixed WAF example.');
 const supplied=await runLocal(worker,{mode:detached?8:9,change,target:version+'\n'+inverse});
 const expected=structuredClone(generated);
 expected.rollback_gate.source=expected.change_report.rollback.gate.source='supplied';
 expected.change_report.rollback.manual='PASS';
 expected.change_report.rollback.residual_count=0;
 expected.change_report.sha256.rollback=detached?'2746f662a19d706d4ddaffe05e1b8c434e1251b31df896510413157710e10c49':
  'f693d449d5ac6eaae7d15ccaa993c10e6ec4de81fd300ac2850cbba546ffdf37';
 expected.manual_rollback={status:'PASS',coverage:generated.coverage,matches_baseline:true,residual_objects:[],
  steps:objects.map((object,i)=>({action:'delete',line:i+1,object,status:'STAGED',step:i+1}))};
 check(equal(expected,supplied),'The recorded WAF inverse did not restore every modeled object.');
 const requested=fixture===32?'blocking':'transparent',observed=detached?'transparent':'blocking';
 return {fixture,change,inverse,requested,observed,modeledRollback:true,
  status:requested===observed?'REVIEW':'BLOCK',...limits};
}

// Reuse only the already checked fixed rows. Compare a service-only merge
// against the detached declaration. The recorded lab recovery and matching
// manual inverse do not close the two gaps in the strict offline model.
async function splitAttachment(worker,merged,detached){
 const lines=merged.change.split('\n');
 const [policyLine]=lines.splice(1,1);
 const change=lines.join('\n'),objects=cleanup.filter(key=>key!==policyObject);
 const inverse=objects.map(key=>'delete '+key).join('\n');
 check('create '+policyLine.replace(' { ',' ').slice(0,-2)===detached.change,
  'The detached policy differs from the requested declaration.');
 const result=await runLocal(worker,{mode:9,base:base+policyLine+'\n',change,target:version+'\n'+inverse});
 const manual=result.manual_rollback;
 const gaps=[['baseline',policyObject,['PARTIAL_MODEL']],['candidate','ltm policy /Common/qa_enforce',['LTM_POLICY_SCOPE']]];
 check(result.mode==='merge'&&result.strict===true&&result.native_verified===false&&result.target_version===version&&
  result.status==='REVIEW'&&result.change_report?.decision==='BLOCK'&&
  equal(result.change_report.sha256,{
   baseline:'ee9d1a72dd565143b8694d8deea66f4e6208b310fc1dde6745b3618722177a32',network:null,
   proposal:'df1874021cbb43e5a8f01b81f9a524ef06ba12c6a58c9f97ec0bed92a6737b21',
   rollback:'e69a7c2014dfd9c76e8b57191ce070c9a385cf6410514ae8ba9a9b0ad0328de7'
  })&&equal(result.rollback_gate,{required:true,source:'supplied',status:'BLOCKED',verified:false})&&
  result.generated_rollback?.status==='NOT_RUN'&&result.coverage?.truncated===false&&
  equal(result.coverage.gaps.map(g=>[g.source,g.object,g.codes]),gaps)&&
  manual?.status==='REVIEW'&&manual.matches_baseline===true&&equal(manual.residual_objects,[])&&
  equal(manual.steps,objects.map((object,i)=>({action:'delete',line:i+1,object,status:'STAGED',step:i+1}))),
  'The split policy replay could not be confirmed.');
 return {status:'BLOCK',fixture:44,change,manualBaselineMatched:true,gaps,...limits};
}

export async function replayWafLifecycle(){
 check(!arguments.length,'Only the fixed WAF examples can be replayed.');
 const worker=new Worker('/offline-worker.js');
 try{
  const records=[];
  for(const fixture of [32,44,'create',32])records.push(await replay(worker,fixture));
  const split=await splitAttachment(worker,records[1],records[2]);
  return {version,build,modules,records,split,source:'Recorded first VE and disposable second VE copy',...limits};
 }finally{worker.terminate()}
}

function findSignature(p,id){
 check(Array.isArray(p.signatures),'Open a JSON policy with inline signature overrides.');
 const ids=new Set();
 let match;
 for(const entry of p.signatures){
  const key=signatureID(entry?.signatureId);
  check(object(entry)&&key&&!ids.has(key)&&!('$ref' in entry)&&!('$action' in entry),
   'Use unambiguous, inline signature IDs without external references or pending actions.');
  ids.add(key);
  if(key===id)match=entry;
 }
 check(match&&match.inPolicy!==false&&match.inPolicy!=='false','Choose a signature already in this policy.');
 return match;
}

// Keep the complete document inside the editor. The exported report contains
// only the selected public fields. Reparse before editing so unrelated policy
// settings and lossless numeric tokens survive the forward and inverse edits.
export function reviewWafDraft(task,input,doc){
 const report=review(task,input);
 check(task!==attachment,'An attachment belongs to the listener plan, outside the policy document.');
 check(!report.blockers.length&&typeof doc?.raw==='string','Open a policy and resolve review blockers first.');
 const original=documentOf(doc.raw);
 check(original.policy.name===report.target.policy,'Select the policy named in the review.');
 const field=report.diff[0].field;
 function change(source,from,to){
  return edit(source,p=>{
   const record=task===policy?p:findSignature(p,report.target.signatureId);
   check(from===null?!Object.hasOwn(record,field):record[field]===from,
    'The starting value differs from the current draft. Refresh the review.');
   if(to===null)delete record[field];else record[field]=to;
  });
 }
 const candidate=change(original,input.before,input.after);
 const restored=change(candidate,input.after,input.before);
 check(JSON.stringify(original.root)===JSON.stringify(restored.root),'The inverse did not restore the original policy fields.');
 return {report:{...report,localRestoreCompared:true},candidate};
}

function releasePanel({task,el,content,work}){
 const panel=el('details'),input=el('textarea'),entry=el('label','Sanitized release observations (JSON)');
 const compare=el('button','Check release and recovery'),report=el('div');
 panel.className='planVerify';
 input.value=JSON.stringify(wafReleaseExample(task),null,2);
 input.rows=12;input.maxLength=65536;input.spellcheck=false;input.autocomplete='off';
 entry.append(input);
 report.setAttribute?.('aria-live','polite');
 input.oninput=()=>report.replaceChildren();
 compare.type='button';
 compare.onclick=()=>{
  report.replaceChildren();
  try{
   check(input.value.length<=65536,'Use at most 65,536 characters.');
   const current=work.state().doc;
   const result=verifyWafRelease(task,parse(input.value),current??undefined);
   report.append(el('p',result.draftCompared?
    'Compared the active draft as the proposed policy. Only the selected fields were checked.':
    'No active policy draft. Only the supplied observations were compared.'));
   const headline=el('strong',result.localReleaseMatched?'Supplied fields match through recovery. Review required.':'Resolve the release blockers');
   if(!result.localReleaseMatched)headline.className='bad';
   report.append(headline,...[...result.blockers,...result.warnings,...result.restore].map(line=>el('p',line)));
  }catch(e){report.append(el('p',e.message))}
 };
 panel.append(el('summary','Check WAF release and recovery locally'),
  el('p','The example is synthetic. Replace the fields with sanitized observations. Keep credentials and exports out. No changes are sent or saved.'),
  el('p','Compare the original, applied and restored states. Use rollbackFrom for the state immediately before undo.'),
  entry,compare,report);
 if(task!==signature){
  const replayButton=el('button','Replay recorded WAF examples offline'),result=el('div');
  result.setAttribute?.('aria-live','polite');
  replayButton.type='button';
  replayButton.onclick=async()=>{
   if(replayButton.disabled)return;
   replayButton.disabled=true;
   result.replaceChildren(el('p','Checking both modeled inverses for each fixed example…'));
   try{
    const history=await replayWafLifecycle();
    result.replaceChildren(el('p',history.source+' · TMOS '+version+' build '+build+' · ASM and LTM'),
     el('p','Fixture 44 is blocked. Both VEs reported blocking after a combined merge requested transparent mode. The first VE also reported blocking when the policy file was merged alone.'),
     el('p','Direct creation kept the policy transparent on both VEs. See the create example for the exact command and its inverse. This check covers the mode only.'));
    for(const row of history.records){
     const detail=el('details');
     detail.append(el('summary',String(row.fixture)+' · '+row.status+' · requested '+row.requested+' · recorded '+row.observed),
      el('h4','Fixed proposal'),el('pre',row.change),el('h4','Recorded inverse'),el('pre',row.inverse));
     result.append(detail);
    }
    const candidate=el('details');
    candidate.append(el('summary','Transparent mode · separate policy and service · blocked'),
     el('p','Recorded on disposable copies of both VEs. No traffic was tested.'),
     el('p','1. The test created the policy separately. TMSH showed blocking disabled and the export showed transparent mode.'),
     el('p','2. The test merged only the LTM service. The policy stayed transparent before attachment, while attached and after detachment.'),
     el('h4','Service-only test input'),el('pre',history.split.change),
     el('p','3. The test removed the six new service objects first, checked the unchanged policy, then removed the newly created policy. Both inventories returned to their starting state. Never remove a pre-existing policy.'),
     el('p','Deployment stays blocked. The offline model cannot fully check the existing policy or the listener rule. Verify policy content, request handling and rollback for your own configuration.'));
    result.append(candidate);
   }catch{result.replaceChildren(el('p','Local replay failed. Keep this change on hold.'))}
   finally{replayButton.disabled=false}
  };
  panel.append(el('p','Replay fixed lab commands separately. This cannot verify your policy, signature settings, traffic or live rollback.'),replayButton,result);
 }
 content.append(panel);
 return ()=>report.replaceChildren();
}

// Optional wizard panel. Supply canEdit from the existing replay/workspace
// guard to allow an explicit draft edit. Otherwise the panel stays read-only.
export function renderWafReview({content,el,$,work,dialog,task,download,canEdit,openEditor}){
 check(reviews.some(r=>r.task===task),'Choose an available WAF review task.');
 const panel=el('details'),inputs=el('div'),output=el('div');
 panel.append(el('summary','Review the active policy draft'),inputs,output);
 content.append(panel);
 const clearRelease=releasePanel({task,el,content,work});
 const button=(label,fn)=>{
  const b=el('button',label);
  b.type='button';
  b.onclick=()=>{try{fn()}catch(e){output.replaceChildren(el('p',e.message))}};
  return b;
 };
 if($&&dialog)for(const [id,title] of [['chooseNew','Create a policy'],['chooseFile','Open policy file']]){
  inputs.append(button(title,()=>{dialog.close();$(id).click()}));
 }
 if(task===attachment){
  inputs.append(el('p','The policy editor does not change listener associations. Review the virtual server and its current WAF binding in the attachment plan.'));
  return;
 }
 const snapshot=work.state(),doc=snapshot.doc;
 if(!doc?.policy){
  inputs.append(el('p','Open a declarative JSON policy, then return to this task.'));
  return;
 }
 inputs.append(el('p','Local policy · '+doc.policy.name));
 let revision=0;
 function field(label,choices){
  const l=el('label',label),input=el(choices?'select':'input');
  if(choices)for(const value of choices){
   const option=el('option',value);option.value=value;input.append(option);
  }
  input.autocomplete='off';
  input.oninput=()=>{revision++;output.replaceChildren()};
  l.append(input);inputs.append(l);return input;
 }
 let id,setting;
 if(task===signature){
  id=field('Existing signature ID');id.inputMode='numeric';id.maxLength=10;
  setting=field('Signature setting',settings);
 }
 const desired=field('Proposed value',task===policy?modes:['true','false']);
 if(task===policy)desired.value=doc.policy.enforcementMode==='blocking'?'transparent':'blocking';
 function current(version){
  const s=work.state();
  check(version===revision&&panel.isConnected&&(!dialog||dialog.open)&&s.generation===snapshot.generation&&s.doc===doc,
   'The workspace or inputs changed. Reopen this task to review the current draft.');
 }
 inputs.append(button('Preview local change',()=>{
  const version=++revision;
  current(version);
  const input={policy:doc.policy.name};
  if(task===policy)Object.assign(input,{before:doc.policy.enforcementMode,after:desired.value});
  else{
   const signatureId=signatureID(id.value);
   const entry=findSignature(doc.policy,signatureId);
   const key=setting.value;
   check(settings.includes(key)&&['true','false'].includes(desired.value),'Choose a signature setting and a Boolean value.');
   Object.assign(input,{signatureId,setting:key,before:Object.hasOwn(entry,key)?entry[key]:null,after:desired.value==='true'});
  }
  const {report,candidate}=reviewWafDraft(task,input,doc);
  const json=JSON.stringify(report,null,2);
  output.replaceChildren(el('pre',json),el('p','Only the draft was compared. No device verification or deployment has run.'));
  if(download)output.append(button('Save local review JSON',()=>{
   current(version);download('waf-draft-review.json',json,'application/json');
  }));
  if(canEdit)output.append(button('Apply reviewed change to draft',()=>{
   current(version);
   check(canEdit()===true,'Finish the active replay before changing the draft.');
   revision++;
   work.commit(candidate,'overview',[]);
   clearRelease();
   output.replaceChildren(el('p','Changed the local draft. Use Undo in Policy workspace to restore it.'));
   if(openEditor){dialog?.close();openEditor()}
  }));
 }));
}
