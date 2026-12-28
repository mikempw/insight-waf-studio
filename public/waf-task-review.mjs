// Local policy projections only. Never send policy exports, credentials or
// signature definitions to a device or include them in the review record.
import {check} from './policy.mjs';
import {documentOf,edit,object} from './document.mjs';
import {signatureID} from './coverage.mjs';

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

// Optional wizard panel. Supply canEdit from the existing replay/workspace
// guard to allow an explicit draft edit. Otherwise the panel stays read-only.
export function renderWafReview({content,el,$,work,dialog,task,download,canEdit,openEditor}){
 check(reviews.some(r=>r.task===task),'Choose an available WAF review task.');
 const panel=el('details'),inputs=el('div'),output=el('div');
 panel.append(el('summary','Review the active policy draft'),inputs,output);
 content.append(panel);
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
   output.replaceChildren(el('p','Changed the local draft. Use Undo in Policy workspace to restore it.'));
   if(openEditor){dialog?.close();openEditor()}
  }));
 }));
}
