// Only these fixed, deterministic merge texts are available to the lab tool.
import {bindingsExamples} from '../public/rc91-bindings-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function bindingsCases(){
 assert.equal(arguments.length,0);
 const cases=bindingsExamples();
 assert.equal(cases.length,34);
 assert.equal(sha(JSON.stringify(cases)),'0e15868a7e69b1a5682981e8d2da862226ba6c9a7eef2a8951ffbf7fac4bf9ed');
 assert.equal(new Set(cases.map(c=>c.id)).size,34);
 assert.equal(new Set(cases.map(c=>c.text)).size,34);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2800&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:security firewall policy|asm policy|ltm (?:pool|node|virtual|policy|profile dns)|gtm (?:datacenter|monitor tcp|server|pool a|wideip a)) \/Common\/bind91[a-z_0-9.]{1,53} \{(?: [A-Za-z0-9_./:%{} -]+)? \}$/.test(line)));
  return Object.freeze({index,module:'bindings/'+id,text,sha256:sha(text)});
 }));
}
