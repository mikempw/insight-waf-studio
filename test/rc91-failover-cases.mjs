// Only these fixed, deterministic merge texts are available to the lab tool.
import {failoverExamples} from '../public/rc91-failover-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function failoverCases(){
 assert.equal(arguments.length,0);
 const cases=failoverExamples();
 assert.equal(cases.length,66);
 assert.equal(sha(JSON.stringify(cases)),'44df93827c243d9925c32623e7b595618de381aebdf02b0ab13ffc8d73afd7b8');
 assert.equal(new Set(cases.map(c=>c.id)).size,66);
 assert.equal(new Set(cases.map(c=>c.text)).size,66);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2700&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^gtm datacenter \/Common\/site91_(?:east|west) \{ \}$/.test(line)||
   /^(?:gtm (?:datacenter|monitor tcp|server|pool a|wideip a)|asm policy|ltm (?:profile dns|pool|node|virtual|policy)) \/Common\/site91[a-z_0-9.]{1,53} \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'failover/'+id,text,sha256:sha(text)});
 }));
}
