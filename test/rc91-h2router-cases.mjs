// Only these fixed, deterministic merge texts are available to the lab tool.
import {h2routerExamples} from '../public/rc91-h2router-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function h2routerCases(){
 assert.equal(arguments.length,0);
 const cases=h2routerExamples();
 assert.equal(cases.length,64);
 assert.equal(sha(JSON.stringify(cases)),'65336a6f60c79e0d90c51da9f7d582abed0bc1d203de9cf8e99f9f20d13998d5');
 assert.equal(new Set(cases.map(c=>c.id)).size,64);
 assert.equal(new Set(cases.map(c=>c.text)).size,64);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1536&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^ltm (?:pool|node|virtual|profile (?:http|client-ssl)) \/Common\/h2r_[a-z_]{1,15} \{ [A-Za-z0-9_./:*{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'h2router/'+id,text,sha256:sha(text)});
 }));
}
