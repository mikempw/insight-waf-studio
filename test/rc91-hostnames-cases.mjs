// Only these fixed, deterministic merge texts are available to the lab tool.
import {hostnamesExamples} from '../public/rc91-hostnames-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function hostnamesCases(){
 assert.equal(arguments.length,0);
 const cases=hostnamesExamples();
 assert.equal(cases.length,52);
 assert.equal(sha(JSON.stringify(cases)),'5b5aba3ab3a683a67864e4fc9a8dcd184b6c499a267b12658ee3eaaea968bf1a');
 assert.equal(new Set(cases.map(c=>c.id)).size,52);
 assert.equal(new Set(cases.map(c=>c.text)).size,52);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1536&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^ltm (?:pool|node|virtual|profile (?:client|server)-ssl) \/Common\/host91_[a-z_]{1,15} \{ [A-Za-z0-9_./:*{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'hostnames/'+id,text,sha256:sha(text)});
 }));
}
