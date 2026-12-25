// Only these fixed, deterministic merge texts are available to the lab tool.
import {limitsExamples} from '../public/rc91-limits-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function limitsCases(){
 assert.equal(arguments.length,0);
 const cases=limitsExamples();
 assert.equal(cases.length,97);
 assert.equal(sha(JSON.stringify(cases)),'a629ca5b5ab8060cd59067e2168b9026445618cdb07386ef6574a677c2b6a94d');
 assert.equal(new Set(cases.map(c=>c.id)).size,97);
 assert.equal(new Set(cases.map(c=>c.text)).size,97);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1024&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^ltm (?:pool|node|virtual) \/Common\/health91_[a-z]{1,12} \{ [A-Za-z0-9_./:{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'limits/'+id,text,sha256:sha(text)});
 }));
}
