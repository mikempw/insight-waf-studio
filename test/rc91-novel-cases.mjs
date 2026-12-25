// Only these fixed, deterministic merge texts are available to the lab tool.
import {novelExamples} from '../public/rc91-novel-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function novelCases(){
 assert.equal(arguments.length,0);
 const cases=novelExamples();
 assert.equal(cases.length,72);
 assert.equal(sha(JSON.stringify(cases)),'3a7b12ec9a6632744c2690b3e60e3536b6d0c60ce47f07b0113df94529d5710e');
 assert.equal(new Set(cases.map(c=>c.id)).size,72);
 assert.equal(new Set(cases.map(c=>c.text)).size,72);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^ltm snatpool \/Common\/[A-Za-z][A-Za-z0-9_]{0,55}_egress \{ \}$/.test(line)||
   /^(?:apm (?:policy access-policy|profile access)|asm policy|ltm (?:pool|node|virtual|policy|snatpool)) \/Common\/[A-Za-z][A-Za-z0-9_]{0,62} \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'novel/'+id,text,sha256:sha(text)});
 }));
}
