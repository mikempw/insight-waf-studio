// Only these fixed, deterministic merge texts are available to the lab tool.
import {h2extraExamples} from '../public/rc91-h2extra-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function h2extraCases(){
 assert.equal(arguments.length,0);
 const cases=h2extraExamples();
 assert.equal(cases.length,46);
 assert.equal(sha(JSON.stringify(cases)),'2623acc2a548ebff244fe8effa6b4cae8986053b0d2008b9f72b7de801c8439c');
 assert.equal(new Set(cases.map(c=>c.id)).size,46);
 assert.equal(new Set(cases.map(c=>c.text)).size,46);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1536&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^ltm (?:pool|node|virtual|profile (?:http|client-ssl)) \/Common\/h2extra_[a-z_]{1,15} \{ [A-Za-z0-9_./:*{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'h2extra/'+id,text,sha256:sha(text)});
 }));
}
