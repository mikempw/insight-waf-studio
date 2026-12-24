// Only these fixed, deterministic merge texts are available to the lab tool.
import {derivedExamples} from '../public/rc91-derived-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function derivedCases(){
 assert.equal(arguments.length,0);
 const cases=derivedExamples();
 assert.equal(cases.length,36);
 assert.equal(sha(JSON.stringify(cases)),'0c1b0667bc7492c38b73f122814b36bc28ff3ac3300285bf2955f991a4b8e95d');
 assert.equal(new Set(cases.map(c=>c.id)).size,36);
 assert.equal(new Set(cases.map(c=>c.text)).size,36);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:ltm (?:persistence (?:cookie|source-addr)|pool|node|virtual)) \/Common\/stick91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'derived/'+id,text,sha256:sha(text)});
 }));
}
