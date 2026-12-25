// Only these fixed, deterministic merge texts are available to the lab tool.
import {fastpathExamples} from '../public/rc91-fastpath-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function fastpathCases(){
 assert.equal(arguments.length,0);
 const cases=fastpathExamples();
 assert.equal(cases.length,96);
 assert.equal(sha(JSON.stringify(cases)),'250634e75646713d96519cca40b9cf7980182c7f32ee6cc40306764c712c6299');
 assert.equal(new Set(cases.map(c=>c.id)).size,96);
 assert.equal(new Set(cases.map(c=>c.text)).size,96);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1536&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^ltm (?:pool|node|virtual|profile (?:client|server)-ssl) \/Common\/fplab_[a-z_]{1,15} \{ [A-Za-z0-9_./:*{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'fastpath/'+id,text,sha256:sha(text)});
 }));
}
