// Only these fixed, deterministic merge texts are available to the lab tool.
import {fireportsExamples} from '../public/rc91-fireports-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function fireportsCases(){
 assert.equal(arguments.length,0);
 const cases=fireportsExamples();
 assert.equal(cases.length,96);
 assert.equal(sha(JSON.stringify(cases)),'dd2bc479051e3072589be4aa824df59cefcd17910c473b2b42397b2d79ccc8c2');
 assert.equal(new Set(cases.map(c=>c.id)).size,96);
 assert.equal(new Set(cases.map(c=>c.text)).size,96);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:security firewall (?:policy|rule-list|port-list)|asm policy|ltm (?:pool|node|virtual|policy)) \/Common\/ports91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'fireports/'+id,text,sha256:sha(text)});
 }));
}
