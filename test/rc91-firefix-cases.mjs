// Only these fixed, deterministic merge texts are available to the lab tool.
import {firefixExamples} from '../public/rc91-firefix-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function firefixCases(){
 assert.equal(arguments.length,0);
 const cases=firefixExamples();
 assert.equal(cases.length,64);
 assert.equal(sha(JSON.stringify(cases)),'9d2f0b14e7ef9f16770cfb807aafbc92d06f90158251176ca4a693dba750b8eb');
 assert.equal(new Set(cases.map(c=>c.id)).size,64);
 assert.equal(new Set(cases.map(c=>c.text)).size,64);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:security firewall (?:policy|rule-list|port-list)|asm policy|ltm (?:pool|node|virtual|policy)) \/Common\/ports91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'firefix/'+id,text,sha256:sha(text)});
 }));
}
