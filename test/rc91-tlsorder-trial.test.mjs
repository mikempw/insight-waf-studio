import test from 'node:test';
import assert from 'node:assert/strict';
import {tlsorderScript,transitionScript} from './rc91-protocol-trial.mjs';
import {tlsorderVectors} from './rc91-tlsorder-vectors.mjs';

test('profile cleanup stays in the same fixed validation-only batch',()=>{
 const script=tlsorderScript(),rows=tlsorderVectors();
 assert.throws(()=>tlsorderScript('extra'));
 assert.throws(()=>tlsorderVectors('extra'));
 assert.equal(rows.length,28);
 assert.equal(new Set(rows.map(r=>r.commands.join('\n'))).size,28);
 const guards=script=>[script.slice(0,script.indexOf('\ntrial ')),script.slice(script.lastIndexOf('\nempty\n'))];
 assert.deepEqual(guards(script),guards(transitionScript()));
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.doesNotMatch(script,/save sys|load sys|commit cli/);
 assert.deepEqual(script.split('\n').filter(l=>l.startsWith('trial ')),
  rows.map(r=>'trial '+r.id+" '"+r.commands.join("' '")+"'"));
 for(const {id,commands} of rows){
  assert.ok(Object.isFrozen(commands));
  const staged=new Set();
  for(const cmd of commands){
   const [,op,obj]=/^(create|delete) (ltm (?:profile (?:client|server)-ssl|pool|node|virtual) \/Common\/qa_[a-z_]+)(?: |$)/.exec(cmd);
   if(op==='create')staged.add(obj);
   else assert.ok(staged.delete(obj),id);
  }
  if(id.endsWith('-orphan'))assert.deepEqual([...staged],['ltm profile '+id.split('-')[0]+'-ssl /Common/qa_tls_base']);
  if(/-(generated|complete|parent-first)$/.test(id))assert.equal(staged.size,0);
 }
});
