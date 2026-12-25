// Only these fixed, deterministic merge texts are available to the lab tool.
import {accessExamples} from '../public/rc91-access-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function accessCases(){
 assert.equal(arguments.length,0);
 const cases=accessExamples();
 assert.equal(cases.length,63);
 assert.equal(sha(JSON.stringify(cases)),'cd19061c1961e8ec9d06992eb98ade723000f7e8dd4f07779f3be21a90faa6fd');
 assert.equal(new Set(cases.map(c=>c.id)).size,63);
 assert.equal(new Set(cases.map(c=>c.text)).size,63);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1800&&text.endsWith('\n')&&text.replace('ltm rule /Common/path91_rule {\n    when HTTP_REQUEST { return }\n}\n','').trimEnd().split('\n').every(line=>
   /^(?:apm (?:policy (?:customization-group|agent ending-deny|policy-item|access-policy)|profile access)|asm policy|ltm (?:pool|node|virtual|policy)) \/Common\/path91[a-z_0-9.]{1,53} \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'access/'+id,text,sha256:sha(text)});
 }));
}
