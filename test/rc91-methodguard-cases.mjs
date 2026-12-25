// Only these fixed, deterministic merge texts are available to the lab tool.
import {methodguardExamples} from '../public/rc91-methodguard-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function methodguardCases(){
 assert.equal(arguments.length,0);
 const cases=methodguardExamples();
 assert.equal(cases.length,56);
 assert.equal(sha(JSON.stringify(cases)),'265f86e8cab576327c92118ae988ae1520098104c054ca89d3cacc771589503f');
 assert.equal(new Set(cases.map(c=>c.id)).size,56);
 assert.equal(new Set(cases.map(c=>c.text)).size,56);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:security firewall (?:policy|rule-list|port-list)|asm policy|ltm (?:pool|node|virtual|policy)) \/Common\/method91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'methodguard/'+id,text,sha256:sha(text)});
 }));
}
