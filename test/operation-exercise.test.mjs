import test from 'node:test';
import assert from 'node:assert/strict';
import {exerciseOperation,renderExercise} from '../public/operation-exercise.mjs';
import {extendedOperation} from '../public/extended-operations.mjs';
import {examples as first} from '../public/operation-examples-a.mjs';
import {examples as second} from '../public/operation-examples-b.mjs';

const examples=[...first,...second];
const form=({module,task})=>extendedOperation(module,task);
const draft=({module,task,object,value,address})=>({module,task,object,value,address});
const get=task=>examples.find(e=>e.task===task);
function localOnly(report){
 for(const flag of ['nativeVerified','rollbackVerified','productionApproved','deploymentEnabled']){
  assert.equal(report[flag],false,flag);
 }
}

test('all 36 synthetic examples run the typed generator, inverse and readback with no authority',()=>{
 assert.equal(examples.length,36);
 assert.equal(new Set(examples.map(e=>e.module+'/'+e.task)).size,36);
 const holds=[];
 for(const e of examples){
  const op=form(e),input=draft(op);
  const report=exerciseOperation({...input,command:'run ignored',productionApproved:true,
    inverse(){throw Error('untrusted override')},readback(){return false}},e.before,e.after);
  localOnly(report);
  assert.equal(report.matched,true,e.task);
  assert.equal(report.controls.unchangedRefused,true,e.task);
  assert.equal(report.controls.duplicateRefused,true,e.task);
  const steps=[...(e.prior||[]),input],rows=steps.map(r=>({...r,command:form(r).compile(r)}));
  assert.deepEqual(report.commands,rows.map(r=>r.command));
  for(const row of rows)assert.equal(form(row).readback(row,e.after,e.before),true);
  if(report.status==='HOLD'){
   holds.push(e.module+'/'+e.task);
   assert.deepEqual(report.inverse,[]);
   assert.match(report.findings.join(' '),/01070295/);
   assert.equal(report.controls.existingRefused,null);
   assert.throws(()=>op.inverse(rows.at(-1),e.before,rows.slice(0,-1)));
  }else{
   assert.equal(report.status,'MATCH',e.task);
   assert.equal(report.controls.existingRefused,true,e.task);
   assert.deepEqual(report.findings,[]);
   assert.deepEqual(report.inverse,rows.map((r,i)=>form(r).inverse(r,e.before,rows.slice(0,i))).reverse(),e.task);
  }
 }
 assert.deepEqual(holds.sort(),['apm/Access policy','apm/Access profile']);
});

test('unchanged and duplicate postimages never provide an inverse preview',()=>{
 for(const e of examples){
  const input=draft(form(e));
  for(const after of [e.before,e.after+'\n'+e.after]){
   const report=exerciseOperation(input,e.before,after);
   localOnly(report);
   assert.equal(report.status,'HOLD',e.task);
   assert.equal(report.matched,false,e.task);
   assert.deepEqual(report.inverse,[]);
  }
 }
});

test('AFM inverse preview uses only built-in dependency rows and holds on dependency drift',()=>{
 const e=get('Firewall policy'),input={...draft(form(e)),prior:[]};
 const report=exerciseOperation(input,e.before,e.after);
 assert.deepEqual(report.inverse,[
  'delete security firewall policy /Common/qa_guard',
  'delete security firewall rule-list /Common/qa_rules',
  'delete security firewall address-list /Common/qa_addr'
 ]);
 for(const after of [e.after.replace('192.0.2.17','192.0.2.18'),e.after.replace(/security firewall rule-list .*\n/,'')]){
  const drift=exerciseOperation(input,e.before,after);
  assert.equal(drift.status,'HOLD');
  assert.deepEqual(drift.inverse,[]);
 }
});

test('system edit restores the supplied preimage rather than a hard-coded default',()=>{
 const e=get('DNS resolvers'),input=draft(form(e));
 const report=exerciseOperation(input,e.before.replace('192.0.2.19','192.0.2.7').replaceAll('\n','\r\n'),e.after);
 assert.deepEqual(report.inverse,['modify sys dns name-servers replace-all-with { 192.0.2.7 }']);
 const stale=exerciseOperation(input,e.after,e.after);
 assert.equal(stale.status,'HOLD');
 assert.deepEqual(stale.inverse,[]);
});

test('malformed, executable and sensitive text is refused without echoing input',()=>{
 const e=get('DNS profile'),input=draft(form(e));
 for(const listing of ['',' '.repeat(65536)+'x','x\0','\r','-----BEGIN PRIVATE KEY-----','password secretval',
   'token secretval','key /Common/secretval.key','sys file ssl-key /Common/secretval { }',
   'ltm pool /Common/x { description [secretval] }','tmsh create secretval','run secretval','load sys config',
   'https://secretval.invalid','<script>secretval</script>']){
  for(const fn of [()=>exerciseOperation(input,listing,e.after),()=>exerciseOperation(input,e.before,listing)]){
   assert.throws(fn,error=>/sanitized/.test(error.message)&&!error.message.includes('secretval'));
  }
 }
 assert.throws(()=>exerciseOperation({...input,value:'x\nsubmit cli transaction'},e.before,e.after));
 assert.throws(()=>exerciseOperation({...input,task:'unknown'},e.before,e.after));
});

function el(tag,text=''){
 return {tag,text,children:[],attributes:{},
  append(...nodes){this.children.push(...nodes)},
  setAttribute(k,v){this.attributes[k]=v},
  replaceChildren(...nodes){this.children=nodes}
 };
}
function nodes(root){return [root,...root.children.flatMap(nodes)]}

test('worked example stays separate from draft, errors hide rejected snippets, every edit clears results',()=>{
 const content=el('section'),sample=get('DNS profile'),op=form(sample);
 let reads=0,input={...draft(op),object:'/Common/test_dns'};
 const clear=renderExercise({content,el,op,read:()=>{reads++;return input}});
 const elements=nodes(content),buttons=elements.filter(n=>n.tag==='button');
 const [before,after]=elements.filter(n=>n.tag==='textarea');
 const result=elements.find(n=>n.attributes.role==='status');
 const text=()=>nodes(result).map(n=>n.text).join('\n');
 const click=label=>buttons.find(n=>n.text===label).onclick();
 assert.equal(before.value,sample.before);
 assert.equal(after.value,sample.after);
 assert.ok(buttons.every(n=>n.type==='button'));
 click('Run worked example');
 assert.equal(reads,0);
 assert.match(text(),/Worked example · Local fields matched/);
 assert.match(text(),/rollback remains unverified/);
 assert.doesNotMatch(text(),/test_dns/);
 clear();
 assert.equal(text(),'');
 click('Check draft against listings');
 assert.equal(reads,1);
 assert.match(text(),/Draft comparison · Review needed/);
 assert.doesNotMatch(text(),/Proposed inverse/);
 after.value=after.value.replace('studio_dns','test_dns');
 after.oninput();
 assert.equal(text(),'');
 click('Check draft against listings');
 assert.match(text(),/Draft comparison · Local fields matched/);
 assert.match(text(),/delete ltm profile dns \/Common\/test_dns/);
 before.value+='password hidden-sentinel';
 before.oninput();
 assert.equal(text(),'');
 click('Check draft against listings');
 assert.match(text(),/No result/);
 assert.doesNotMatch(text(),/hidden-sentinel|matched|delete/);
 click('Restore example listings');
 assert.equal(text(),'');
 assert.equal(before.value,sample.before);
 assert.equal(after.value,sample.after);
 input=draft(form(get('Firewall policy')));
 click('Check draft against listings');
 assert.match(text(),/No result/);
});

import {createHash} from 'node:crypto';
import linked from '../evidence/detached-107-live.json' with {type:'json'};
test('the APM record matches both live transaction digests and never supplies a draft inverse',()=>{
 const trials=linked.trials.filter(row=>row.result.family==='linked');
 assert.deepEqual(trials.map(row=>row.slot).sort(),[1,2]);
 for(const name of ['Access policy','Access profile']){
  const op=form(get(name)),content=el('section');
  renderExercise({content,el,op,read:()=>draft(op)});
  const click=text=>nodes(content).find(n=>n.tag==='button'&&n.text===text).onclick();
  const result=nodes(content).find(n=>n.attributes.role==='status');
  click('Run worked example');
  const details=nodes(result).find(n=>n.tag==='details');
  const commands=nodes(details).filter(n=>n.tag==='pre').map(n=>n.text);
  assert.equal(commands.length,2);
  const hashes=commands.map(s=>createHash('sha256').update(s).digest('hex'));
  for(const {result} of trials)assert.deepEqual(hashes,[result.proposal,result.inverse]);
  click('Check draft against listings');
  assert.ok(!nodes(result).some(n=>n.tag==='details'||n.text.includes('delete apm')));
  assert.deepEqual(exerciseOperation(draft(op),get(name).before,get(name).after).inverse,[]);
 }
});
