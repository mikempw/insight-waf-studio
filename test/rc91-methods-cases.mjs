// Only these fixed, deterministic merge texts are available to the lab tool.
import {methodsExamples} from '../public/rc91-methods-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function methodsCases(){
 assert.equal(arguments.length,0);
 const cases=methodsExamples();
 assert.equal(cases.length,96);
 assert.equal(sha(JSON.stringify(cases)),'08e64ed798db512add262f04346c517eac48034ae4bfefe01b3437d7d6f980ab');
 assert.equal(new Set(cases.map(c=>c.id)).size,96);
 assert.equal(new Set(cases.map(c=>c.text)).size,96);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:security firewall (?:policy|rule-list|port-list)|asm policy|ltm (?:pool|node|virtual|policy)) \/Common\/method91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'methods/'+id,text,sha256:sha(text)});
 }));
}
