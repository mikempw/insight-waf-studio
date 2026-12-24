// Only these fixed, deterministic merge texts are available to the lab tool.
import {routingExamples} from '../public/rc91-routing-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function routingCases(){
 assert.equal(arguments.length,0);
 const cases=routingExamples();
 assert.equal(cases.length,123);
 assert.equal(sha(JSON.stringify(cases)),'47f4b1ff5392de84dd369edf72f90bfb6da8d6117f63ea81a97e82e86caf4628');
 assert.equal(new Set(cases.map(c=>c.id)).size,123);
 assert.equal(new Set(cases.map(c=>c.text)).size,123);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^ltm (?:pool|node|virtual|policy) \/Common\/route91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'routing/'+id,text,sha256:sha(text)});
 }));
}
