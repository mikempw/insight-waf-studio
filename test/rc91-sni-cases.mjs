// Only these fixed, deterministic merge texts are available to the lab tool.
import {sniExamples} from '../public/rc91-sni-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function sniCases(){
 assert.equal(arguments.length,0);
 const cases=sniExamples();
 assert.equal(cases.length,96);
 assert.equal(sha(JSON.stringify(cases)),'81a88bf7766378ad9805c7f9e263e28985b10d34309ea8acd7526e27d8502810');
 assert.equal(new Set(cases.map(c=>c.id)).size,96);
 assert.equal(new Set(cases.map(c=>c.text)).size,96);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1536&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^ltm (?:pool|node|virtual|profile (?:client|server)-ssl) \/Common\/sni91_[a-z_]{1,15} \{ [A-Za-z0-9_./:*{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'sni/'+id,text,sha256:sha(text)});
 }));
}
