// Only these fixed, deterministic merge texts are available to the lab tool.
import {accessfixExamples} from '../public/rc91-accessfix-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function accessfixCases(){
 assert.equal(arguments.length,0);
 const cases=accessfixExamples();
 assert.equal(cases.length,24);
 assert.equal(sha(JSON.stringify(cases)),'e16cc643d72cf3190f6d6aa6f23d200edc19f6dedc3318bda3b73f20faf90336');
 assert.equal(new Set(cases.map(c=>c.id)).size,24);
 assert.equal(new Set(cases.map(c=>c.text)).size,24);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2800&&text.endsWith('\n')&&text.replace('ltm rule /Common/path91_rule {\n    when HTTP_REQUEST { return }\n}\n','').trimEnd().split('\n').every(line=>
   /^(?:apm (?:policy (?:customization-group|agent ending-deny|policy-item|access-policy)|profile access)|asm policy|ltm (?:pool|node|virtual|policy)) \/Common\/path91[a-z_0-9.]{1,53} \{(?: [A-Za-z0-9_./:%{} -]+)? \}$/.test(line)));
  return Object.freeze({index,module:'accessfix/'+id,text,sha256:sha(text)});
 }));
}
