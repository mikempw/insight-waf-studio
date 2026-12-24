// Only these fixed, deterministic merge texts are available to the lab tool.
import {persistenceExamples} from '../public/rc91-persistence-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function persistenceCases(){
 assert.equal(arguments.length,0);
 const cases=persistenceExamples();
 assert.equal(cases.length,108);
 assert.equal(sha(JSON.stringify(cases)),'9498bedc17188ee52bc17f8026ff883b146e1d3eaeaeb9de54d6a6e60c2ce941');
 assert.equal(new Set(cases.map(c=>c.id)).size,108);
 assert.equal(new Set(cases.map(c=>c.text)).size,108);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:apm (?:policy access-policy|profile access)|asm policy|ltm (?:pool|node|virtual|policy)) \/Common\/stick91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'persistence/'+id,text,sha256:sha(text)});
 }));
}
