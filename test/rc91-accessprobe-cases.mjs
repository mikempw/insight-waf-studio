// Only these fixed, deterministic merge texts are available to the lab tool.
import {accessprobeExamples} from './rc91-accessprobe-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function accessprobeCases(){
 assert.equal(arguments.length,0);
 const cases=accessprobeExamples();
 assert.equal(cases.length,60);
 assert.equal(sha(JSON.stringify(cases)),'acb0a0bb73a165fb117aaab7407ca9629ab7840c89899a50f4f90b2cffe11731');
 assert.equal(new Set(cases.map(c=>c.id)).size,60);
 assert.equal(new Set(cases.map(c=>c.text)).size,60);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2800&&text.endsWith('\n')&&text.replace('ltm rule /Common/path91_rule {\n    when HTTP_REQUEST { return }\n}\n','').trimEnd().split('\n').every(line=>
   /^(?:apm (?:policy (?:customization-group|agent ending-deny|policy-item|access-policy)|profile access)|asm policy|ltm (?:pool|node|virtual|policy)) \/Common\/(?:path91|shop91)[a-z_0-9.]{1,53} \{(?: [A-Za-z0-9_./:%{} -]+)? \}$/.test(line)));
  return Object.freeze({index,module:'accessprobe/'+id,text,sha256:sha(text)});
 }));
}
