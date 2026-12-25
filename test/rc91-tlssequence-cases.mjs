// Only these fixed, deterministic merge texts are available to the lab tool.
import {tlssequenceExamples} from '../public/rc91-tlssequence-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function tlssequenceCases(){
 assert.equal(arguments.length,0);
 const cases=tlssequenceExamples();
 assert.equal(cases.length,20);
 assert.equal(sha(JSON.stringify(cases)),'066f6c2b96c41a2be7ef74bd6ebae7eda7248be83fedc509cbd608616bd0f951');
 assert.equal(new Set(cases.map(c=>c.id)).size,20);
 assert.equal(new Set(cases.map(c=>c.text)).size,20);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1536&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^ltm (?:pool|node|virtual|profile (?:client|server)-ssl) \/Common\/(?:seq91|qa)_[a-z_]{1,15} \{ [A-Za-z0-9_./:*{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'tlssequence/'+id,text,sha256:sha(text)});
 }));
}
