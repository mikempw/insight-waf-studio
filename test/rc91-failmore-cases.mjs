// Only these fixed, deterministic merge texts are available to the lab tool.
import {failmoreExamples} from '../public/rc91-failmore-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function failmoreCases(){
 assert.equal(arguments.length,0);
 const cases=failmoreExamples();
 assert.equal(cases.length,30);
 assert.equal(sha(JSON.stringify(cases)),'91e1c8faee5277411280a3564237e710c3aab79371a3c781571cf7d3c2aca83d');
 assert.equal(new Set(cases.map(c=>c.id)).size,30);
 assert.equal(new Set(cases.map(c=>c.text)).size,30);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2700&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^gtm datacenter \/Common\/site91_other_(?:east|west) \{ \}$/.test(line)||
   /^(?:gtm (?:datacenter|monitor tcp|server|pool a|wideip a)|asm policy|ltm (?:profile dns|pool|node|virtual|policy)) \/Common\/site91[a-z_0-9.]{1,53} \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'failmore/'+id,text,sha256:sha(text)});
 }));
}
