// Only these fixed, deterministic merge texts are available to the lab tool.
import {sourcemoreExamples} from '../public/rc91-sourcemore-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function sourcemoreCases(){
 assert.equal(arguments.length,0);
 const cases=sourcemoreExamples();
 assert.equal(cases.length,44);
 assert.equal(sha(JSON.stringify(cases)),'64d55812d09eb0a4badd073f5dbf54249ec7e7ddc0e6d1b11e452ce3b02f8ec9');
 assert.equal(new Set(cases.map(c=>c.id)).size,44);
 assert.equal(new Set(cases.map(c=>c.text)).size,44);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:ltm (?:persistence (?:cookie|source-addr)|pool|node|virtual)) \/Common\/stick91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'sourcemore/'+id,text,sha256:sha(text)});
 }));
}
