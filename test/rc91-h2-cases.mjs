// Only these fixed, deterministic merge texts are available to the lab tool.
import {h2Examples} from '../public/rc91-h2-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function h2Cases(){
 assert.equal(arguments.length,0);
 const cases=h2Examples();
 assert.equal(cases.length,114);
 assert.equal(sha(JSON.stringify(cases)),'a767ae2145224b6bb4d6dfc9a4961a201d419819f4cbb46f3876ec6709c7169a');
 assert.equal(new Set(cases.map(c=>c.id)).size,114);
 assert.equal(new Set(cases.map(c=>c.text)).size,114);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1536&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^ltm (?:pool|node|virtual|profile (?:client|server)-ssl) \/Common\/h2lab_[a-z_]{1,15} \{ [A-Za-z0-9_./:*{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'h2/'+id,text,sha256:sha(text)});
 }));
}
