// Only these fixed, deterministic merge texts are available to the lab tool.
import {tlsparentExamples} from '../public/rc91-tlsparent-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function tlsparentCases(){
 assert.equal(arguments.length,0);
 const cases=tlsparentExamples();
 assert.equal(cases.length,24);
 assert.equal(sha(JSON.stringify(cases)),'90e667868143e6bd0d6ce84eabe3a684501f3c53657719a0a0156d2d22e93f09');
 assert.equal(new Set(cases.map(c=>c.id)).size,24);
 assert.equal(new Set(cases.map(c=>c.text)).size,24);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1536&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^ltm (?:pool|node|virtual|profile (?:client|server)-ssl) \/Common\/base91_[a-z_]{1,15} \{ [A-Za-z0-9_./:*{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'tlsparent/'+id,text,sha256:sha(text)});
 }));
}
