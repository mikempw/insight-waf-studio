// Only these fixed, deterministic merge texts are available to the lab tool.
import {edgeExamples} from '../public/rc91-edge-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function edgeCases(){
 assert.equal(arguments.length,0);
 const cases=edgeExamples();
 assert.equal(cases.length,74);
 assert.equal(sha(JSON.stringify(cases)),'8704f6194467909875ddf2299704fbe449a7dca670e0ff4af82d5de0284cb800');
 assert.equal(new Set(cases.map(c=>c.id)).size,74);
 assert.equal(new Set(cases.map(c=>c.text)).size,74);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2800&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:security firewall policy|asm policy|ltm (?:pool|node|virtual|policy|profile dns)|gtm (?:datacenter|monitor tcp|server|pool a|wideip a)) \/Common\/edge91[a-z_0-9.]{1,53} \{(?: [A-Za-z0-9_./:%{} -]+)? \}$/.test(line)));
  return Object.freeze({index,module:'edge/'+id,text,sha256:sha(text)});
 }));
}
