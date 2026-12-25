// Only these fixed, deterministic merge texts are available to the lab tool.
import {repairsExamples} from '../public/rc91-repairs-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function repairsCases(){
 assert.equal(arguments.length,0);
 const cases=repairsExamples();
 assert.equal(cases.length,54);
 assert.equal(sha(JSON.stringify(cases)),'e7a92022015408ead81f39b355140d891313547582b2e651253289ef905836b5');
 assert.equal(new Set(cases.map(c=>c.id)).size,54);
 assert.equal(new Set(cases.map(c=>c.text)).size,54);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:apm (?:policy access-policy|profile access)|asm policy|ltm (?:pool|node|virtual|policy|snatpool)) \/Common\/[A-Za-z][A-Za-z0-9_]{0,62} \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'repairs/'+id,text,sha256:sha(text)});
 }));
}
