import {isInspection} from './rc57-authority.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {gatewayScript,transitionScript} from './rc91-protocol-trial.mjs';
import {gatewayVectors} from './rc91-gateway-vectors.mjs';

test('HTTP/2 cleanup stays in the same fixed validation-only batch',()=>{
 assert.equal(isInspection('gateway91'),true);
 assert.equal(isInspection('gateway91-commit'),false);
 const script=gatewayScript(),rows=gatewayVectors();
 assert.throws(()=>gatewayScript('extra'));
 assert.throws(()=>gatewayVectors('extra'));
 assert.equal(rows.length,41);
 assert.equal(new Set(rows.map(r=>r.commands.join('\n'))).size,41);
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
  if(id==='undo-no-profile')assert.deepEqual([...staged],['ltm profile client-ssl /Common/qa_client']);
  if(/-(complete|wrong-order)$/.test(id))assert.equal(staged.size,0);
 }
});
