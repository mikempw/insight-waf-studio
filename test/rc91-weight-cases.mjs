// Only these fixed, deterministic merge texts are available to the lab tool.
import {weightExamples} from '../public/rc91-weight-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function weightCases(){
 assert.equal(arguments.length,0);
 const cases=weightExamples();
 assert.equal(cases.length,38);
 assert.equal(sha(JSON.stringify(cases)),'c3031987e596a2a19bbc1b20c2a0c1bb60038324a5a93bd6b83d1a369af74a97');
 assert.equal(new Set(cases.map(c=>c.id)).size,38);
 assert.equal(new Set(cases.map(c=>c.text)).size,38);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^ltm (?:pool|node|virtual) \/Common\/tier91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'weight/'+id,text,sha256:sha(text)});
 }));
}
