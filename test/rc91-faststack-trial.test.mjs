import test from 'node:test';
import assert from 'node:assert/strict';
import {faststackScopes} from './rc91-faststack-scopes.mjs';
import {faststackVectors} from './rc91-faststack-vectors.mjs';
import {faststackScript,checkFaststackReceipt,gatewayScript} from './rc91-protocol-trial.mjs';
import {isInspection} from './rc57-authority.mjs';
import {request88} from '../scripts/rc88-recheck.mjs';

test('fixed transport trial has no arbitrary input or commit route',()=>{
 const guards=s=>[s.slice(0,s.indexOf('\ntrial ')),s.slice(s.lastIndexOf('\nempty\n'))];
 const rows=faststackVectors();
 assert.equal(rows.length,164);
 assert.equal(new Set(rows.map(r=>r.commands.join('\n'))).size,164);
 assert.equal(new Set(rows.map(r=>r.id)).size,164);
 assert.throws(()=>faststackVectors('fpclear'));
 for(const key of faststackScopes){
  const script=faststackScript(key);
  assert.equal(isInspection(key+'91'),true);
  assert.equal(isInspection(key+'91-commit'),false);
  assert.deepEqual(JSON.parse(request88(key+'-rc91').trimEnd().split('\n').at(-1)).params,
   {name:'bigip_lab_'+key+'_rc91',arguments:{}});
  assert.deepEqual(guards(script),guards(gatewayScript()));
  assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
  assert.doesNotMatch(script,/save sys|load sys|commit cli/);
  const part=rows.filter(v=>key==='fp'+v.group);
  assert.deepEqual(script.split('\n').filter(l=>l.startsWith('trial ')),
   part.map(r=>'trial '+r.id+" '"+r.commands.join("' '")+"'"));
  for(const row of part){
   assert.ok(Object.isFrozen(row)&&Object.isFrozen(row.commands));
   assert.ok(row.commands.every(c=>/^create ltm (?:virtual|profile client-ssl|pool|node) \/Common\/qa_(?:fp|ctl)_[a-z]+ /.test(c)));
  }
  assert.throws(()=>faststackScript(key,'extra'));
  assert.throws(()=>checkFaststackReceipt(key,{}));
 }
 for(const key of ['__proto__','constructor','fpclear-commit','fpother',null,{}]){
  assert.throws(()=>faststackScript(key));
  assert.throws(()=>request88(key+'-rc91'));
 }
});

test('fixed repair batches only reset or remove their own listener and dependencies',async()=>{
 const {fprepairVectors}=await import('./rc91-fprepair-vectors.mjs');
 const script=faststackScript('fprepair');
 const rows=fprepairVectors();
 assert.ok(isInspection('fprepair91'));
 assert.equal(isInspection('fprepair91-commit'),false);
 assert.throws(()=>fprepairVectors({}));
 assert.equal(new Set(rows.map(r=>r.commands.join('\n'))).size,28);
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.doesNotMatch(script,/save sys|load sys|commit cli/);
 assert.deepEqual(script.split('\n').filter(l=>l.startsWith('trial ')),
  rows.map(r=>'trial '+r.id+" '"+r.commands.join("' '")+"'"));
 for(const {commands,id} of rows){
  const objects=new Set();
  for(const line of commands){
   const [,method,name]=/^(create|delete|modify) (ltm (?:node|pool|virtual|profile client-ssl) \/Common\/qa_fp_[a-z]+)(?: |$)/.exec(line);
   if(method==='create'){
    assert.ok(!objects.has(name));
    objects.add(name);
   }else if(method==='modify'){
    assert.ok(objects.has(name));
    assert.ok(line.startsWith('modify ltm virtual /Common/qa_fp_vip profiles replace-all-with { '));
   }else assert.ok(objects.delete(name));
  }
  assert.equal(objects.size,id.endsWith('cleanup')?0:4);
 }
});

test('the stock TLS context matrix changes only profiles on new lab objects',async()=>{
 const {fpcontextVectors}=await import('./rc91-fpcontext-vectors.mjs');
 const {commands}=await import('./ltm-transaction.mjs');
 const rows=fpcontextVectors();
 assert.throws(()=>fpcontextVectors('all'));
 assert.equal(new Set(rows.map(r=>r.commands.join('\n'))).size,27);
 assert.deepEqual(rows.find(r=>r.id==='cookie-all-all').commands,commands);
 assert.deepEqual(rows.find(r=>r.id==='bridge-empty-all').commands,faststackVectors().find(r=>r.id==='bridge-stock').commands);
 assert.equal(isInspection('fpcontext91'),true);
 assert.equal(isInspection('fpcontext91-commit'),false);
 const script=faststackScript('fpcontext');
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.doesNotMatch(script,/save sys|load sys|commit cli/);
 assert.deepEqual(script.split('\n').filter(l=>l.startsWith('trial ')),
  rows.map(r=>'trial '+r.id+" '"+r.commands.join("' '")+"'"));
 for(const {commands:batch} of rows){
  assert.ok(Object.isFrozen(batch)&&batch.every(c=>/^create ltm (node|virtual|pool) \/Common\/qa_[a-z_]+ /.test(c)));
 }
});

test('stock dual TLS context edits can only target the newly staged listener',async()=>{
 const {fpmodifyVectors}=await import('./rc91-fpmodify-vectors.mjs');
 const rows=fpmodifyVectors();
 assert.throws(()=>fpmodifyVectors({}));
 assert.equal(rows.length,29);
 assert.equal(new Set(rows.map(r=>r.commands.join('\n'))).size,29);
 assert.equal(isInspection('fpmodify91'),true);
 assert.equal(isInspection('fpmodify91-commit'),false);
 const script=faststackScript('fpmodify');
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.doesNotMatch(script,/save sys|load sys|commit cli/);
 assert.deepEqual(script.split('\n').filter(l=>l.startsWith('trial ')),
  rows.map(r=>'trial '+r.id+" '"+r.commands.join("' '")+"'"));
 for(const {id,commands} of rows){
  assert.ok(Object.isFrozen(commands));
  const objects=new Set();
  for(const cmd of commands){
   const [,operation,object]=/^(create|modify|delete) (ltm (?:node|pool|virtual) \/Common\/qa_ctl_[a-z]+)(?: |$)/.exec(cmd);
   if(operation==='create'){
    assert.ok(!objects.has(object),id);
    objects.add(object);
   }else if(operation==='modify'){
    assert.equal(object,'ltm virtual /Common/qa_ctl_vip');
    assert.ok(objects.has(object),id);
   }else assert.ok(objects.delete(object),id);
  }
  assert.equal(objects.size,id.endsWith('-teardown')?0:3,id);
 }
});
