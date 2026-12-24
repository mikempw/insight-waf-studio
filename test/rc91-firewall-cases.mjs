// Only these fixed, deterministic merge texts are available to the lab tool.
import {firewallExamples} from '../public/rc91-firewall-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function firewallCases(){
 assert.equal(arguments.length,0);
 const cases=firewallExamples();
 assert.equal(cases.length,117);
 assert.equal(sha(JSON.stringify(cases)),'3ac6752444117c1fc9f386f92b090d6b2efc8d0c4cd71355439cd2d2d6161170');
 assert.equal(new Set(cases.map(c=>c.id)).size,117);
 assert.equal(new Set(cases.map(c=>c.text)).size,117);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:security firewall (?:policy|rule-list|address-list)|asm policy|ltm (?:pool|node|virtual|policy)) \/Common\/fw91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'firewall/'+id,text,sha256:sha(text)});
 }));
}
