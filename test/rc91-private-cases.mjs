// Only these fixed, deterministic merge texts are available to the lab tool.
import {privateExamples} from '../public/rc91-private-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function privateCases(){
 assert.equal(arguments.length,0);
 const cases=privateExamples();
 assert.equal(cases.length,51);
 assert.equal(sha(JSON.stringify(cases)),'05b476bdf56fcb0ba12bff0bd4381a94974c4502f820702f1ceca02ebcb3303f');
 assert.equal(new Set(cases.map(c=>c.id)).size,51);
 assert.equal(new Set(cases.map(c=>c.text)).size,51);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2800&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:security firewall policy|asm policy|ltm (?:pool|node|virtual|policy|profile dns)|gtm (?:datacenter|monitor tcp|server|pool a|wideip a)) \/Common\/orders91[a-z_0-9.]{1,53} \{(?: [A-Za-z0-9_./:%{} -]+)? \}$/.test(line)));
  return Object.freeze({index,module:'private/'+id,text,sha256:sha(text)});
 }));
}
