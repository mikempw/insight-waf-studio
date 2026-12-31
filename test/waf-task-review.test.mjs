import test from 'node:test';
import assert from 'node:assert/strict';
import {documentOf} from '../public/document.mjs';
import {compile,defaults} from '../public/policy.mjs';
import {reviews,reviewWafDraft,renderWafReview} from '../public/waf-task-review.mjs';

const [mode,attach,signature]=reviews;
const custom='sample-local-definition';
function draft(){
 const result=compile(defaults());
 result.policy.signatures=[{signatureId:200000001,performStaging:true,enabled:true},
  {signatureId:'200000002',enabled:false,block:false}];
 result.policy['signature-sets']=[{name:'Example',alarm:true}];
 result.policy.extension={preserve:custom};
 return documentOf(JSON.stringify(result));
}

test('populated WAF reviews return a reversible field diff without device approval or a command',()=>{
 assert.deepEqual(reviews.map(r=>r.task),['WAF policy','Policy attachment','Signature settings']);
 for(const entry of reviews){
  const input=structuredClone(entry.example);
  const result=entry.review(input);
  assert.deepEqual(input,entry.example);
  assert.equal(result.module,'asm');
  assert.equal(result.status,'REVIEW');
  for(const key of ['deploymentEnabled','productionApproved','nativeVerified','rollbackVerified'])assert.equal(result[key],false);
  assert.equal(result.command,undefined);
  assert.ok(result.changes.length&&result.restore.length&&result.warnings.length);
  const [{field,before,after}]=result.diff;
  assert.deepEqual(result.restoreDiff,[{field,before:after,after:before}]);
  assert.deepEqual(JSON.parse(JSON.stringify(result)),result);
  assert.equal(entry.review({...input,before:input.after}).status,'BLOCK');
  for(const invalid of [null,{},[],{...input,password:'not-a-secret'},{...input,after:'bad\ncommand'}])
   assert.throws(()=>entry.review(invalid));
 }
});

test('listener association stays separate from policy JSON and needs TCP, HTTP and websecurity',()=>{
 const input=attach.example;
 for(const removed of input.profiles){
  const result=attach.review({...input,profiles:input.profiles.filter(p=>p!==removed)});
  assert.equal(result.status,'BLOCK');
  assert.ok(result.blockers.some(b=>b.includes(removed)));
 }
 assert.equal(attach.review({...input,profiles:[...input.profiles,'/Common/fastL4']}).status,'BLOCK');
 for(const key of ['virtualServer','listenerPolicy','before','after'])
  assert.throws(()=>attach.review({...input,[key]:'/Common/../unsafe'}));
 assert.throws(()=>attach.review({...input,profiles:[...input.profiles,input.profiles[0]]}));
 assert.throws(()=>reviewWafDraft(attach.task,input,draft()),/listener plan/);
});

test('mode and signature edits preserve all other fields and restore inherited absence locally',()=>{
 const doc=draft();
 const previous=doc.raw;
 const cases=[[mode,mode.example],[signature,signature.example],
  [signature,{...signature.example,setting:'alarm',before:null,after:true}]];
 for(const [entry,input] of cases){
  const {candidate,report}=reviewWafDraft(entry.task,input,doc);
  const expected=JSON.parse(previous);
  if(entry===mode)expected.policy.enforcementMode=input.after;
  else expected.policy.signatures[0][input.setting]=input.after;
  assert.deepEqual(JSON.parse(candidate.raw),expected);
  assert.equal(report.localRestoreCompared,true);
  assert.equal(report.rollbackVerified,false);
  assert.equal(report.restoreDiff[0].after,input.before);
  assert.ok(!JSON.stringify(report).includes(custom));
  assert.equal(doc.raw,previous);
 }
 const bare=documentOf(JSON.stringify(doc.policy));
 assert.equal(reviewWafDraft(mode.task,mode.example,bare).candidate.root.enforcementMode,'blocking');
 assert.throws(()=>reviewWafDraft(mode.task,{...mode.example,policy:'other'},doc));
 assert.throws(()=>reviewWafDraft(signature.task,{...signature.example,before:null},doc));
});

test('ambiguous or external signature overrides and stale input cannot become draft edits',()=>{
 const input=signature.example,run=doc=>reviewWafDraft(signature.task,input,doc);
 for(const signatureId of [0,1.1,-1,'01','5;','4294967296',null,[]])assert.throws(()=>signature.review({...input,signatureId}));
 for(const setting of ['signatureId','__proto__','custom'])assert.throws(()=>signature.review({...input,setting}));
 for(const value of [false,'false']){
  const obj=JSON.parse(draft().raw);
  obj.policy.signatures[0].inPolicy=value;
  assert.throws(()=>run(documentOf(JSON.stringify(obj))));
 }
 for(const row of [{signatureId:'200000001'},{$ref:'example'},{$action:'delete',signatureId:200000004}]){
  const obj=JSON.parse(draft().raw);
  obj.policy.signatures.push(row);
  assert.throws(()=>run(documentOf(JSON.stringify(obj))));
 }
 assert.throws(()=>run(documentOf(draft().raw.replace('200000001','200000011'))));
});

function panel(task,canEdit){
 const el=(tag,textContent='')=>({tag,textContent,isConnected:true,children:[],append(...nodes){this.children.push(...nodes)},
  replaceChildren(...nodes){this.children=nodes}});
 const all=node=>[node,...node.children.flatMap(all)];
 const content=el('main');
 const find=title=>all(content).find(n=>n.textContent===title);
 const trigger=title=>{const b=find(title);assert.ok(b,title);b.onclick()};
 let state={doc:draft(),generation:1};
 const calls=[];
 const work={state:()=>state,commit:next=>{calls.push('commit');state={doc:next,generation:state.generation+1}}};
 const dialog={open:true,close(){this.open=false}};
 const $=id=>({click:()=>calls.push(id)});
 renderWafReview({task,el,content,work,$,dialog,canEdit,download:(_,data)=>calls.push(JSON.parse(data))});
 return {find,trigger,calls,dialog,work,stale(){state={...state,generation:state.generation+1}}};
}

test('the editor handoff is explicit, guarded and scoped to the reviewed workspace generation',()=>{
 const view=panel(mode.task);
 view.trigger('Preview local change');
 assert.deepEqual(view.calls,[]);
 assert.equal(view.find('Apply reviewed change to draft'),undefined);
 view.trigger('Save local review JSON');
 assert.equal(view.calls[0].localRestoreCompared,true);
 assert.ok(!JSON.stringify(view.calls).includes(custom));
 for(const action of ['stale','blocked','closed','changed','commit']){
  let permitted=true;
  const ui=panel(mode.task,()=>permitted);
  ui.trigger('Preview local change');
  const apply=ui.find('Apply reviewed change to draft');
  assert.deepEqual(ui.calls,[]);
  if(action==='stale')ui.stale();
  if(action==='blocked')permitted=false;
  if(action==='closed')ui.dialog.close();
  if(action==='changed')ui.find('Proposed value').children[0].oninput();
  apply.onclick();
  apply.onclick();
  assert.deepEqual(ui.calls,action==='commit'?['commit']:[]);
  assert.equal(ui.work.state().doc.policy.enforcementMode,action==='commit'?'blocking':'transparent');
 }
});

test('the release panel compares the active draft and clears obsolete observations after a local edit',()=>{
 const ui=panel(mode.task,()=>true);
 ui.trigger('Check release and recovery');
 assert.ok(ui.find('Resolve the release blockers'));
 assert.equal(ui.find('Supplied fields match through recovery. Review required.'),undefined);
 ui.trigger('Preview local change');
 ui.trigger('Apply reviewed change to draft');
 assert.equal(ui.find('Resolve the release blockers'),undefined);
 ui.trigger('Check release and recovery');
 assert.ok(ui.find('Supplied fields match through recovery. Review required.'));
 assert.deepEqual(ui.calls,['commit']);
});

test('signature review uses only the selected inline override and file buttons reuse existing controls',()=>{
 const ui=panel(signature.task,()=>true);
 ui.find('Existing signature ID').children[0].value='200000001';
 ui.find('Signature setting').children[0].value='performStaging';
 ui.find('Proposed value').children[0].value='false';
 ui.trigger('Preview local change');
 ui.trigger('Apply reviewed change to draft');
 assert.equal(ui.work.state().doc.policy.signatures[0].performStaging,false);
 for(const [label,id] of [['Create a policy','chooseNew'],['Open policy file','chooseFile']]){
  const attachment=panel(attach.task,()=>true);
  assert.equal(attachment.find('Apply reviewed change to draft'),undefined);
  attachment.trigger(label);
  assert.equal(attachment.dialog.open,false);
  assert.deepEqual(attachment.calls,[id]);
 }
});
