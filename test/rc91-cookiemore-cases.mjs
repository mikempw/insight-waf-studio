// Only these fixed, deterministic merge texts are available to the lab tool.
import {cookiemoreExamples} from '../public/rc91-cookiemore-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function cookiemoreCases(){
 assert.equal(arguments.length,0);
 const cases=cookiemoreExamples();
 assert.equal(cases.length,52);
 assert.equal(sha(JSON.stringify(cases)),'51c88731c5490e35383291f9e407ae2d5107d2baf5e5262c94c0e0cbc9ebf553');
 assert.equal(new Set(cases.map(c=>c.id)).size,52);
 assert.equal(new Set(cases.map(c=>c.text)).size,52);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:ltm (?:persistence (?:cookie|source-addr)|pool|node|virtual)) \/Common\/stick91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'cookiemore/'+id,text,sha256:sha(text)});
 }));
}
