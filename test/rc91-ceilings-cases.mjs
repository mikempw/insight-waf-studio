// Only these fixed, deterministic merge texts are available to the lab tool.
import {ceilingsExamples} from '../public/rc91-ceilings-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function ceilingsCases(){
 assert.equal(arguments.length,0);
 const cases=ceilingsExamples();
 assert.equal(cases.length,32);
 assert.equal(sha(JSON.stringify(cases)),'68705339281d02fbddf85d7318e695145b4d7f198b737acf0ad5bf732696ff59');
 assert.equal(new Set(cases.map(c=>c.id)).size,32);
 assert.equal(new Set(cases.map(c=>c.text)).size,32);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1024&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^ltm (?:pool|node|virtual) \/Common\/ceiling91_[a-z]{1,12} \{ [A-Za-z0-9_./:{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'ceilings/'+id,text,sha256:sha(text)});
 }));
}
