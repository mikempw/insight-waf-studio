// Only these fixed, deterministic merge texts are available to the lab tool.
import {h2modeExamples} from '../public/rc91-h2mode-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function h2modeCases(){
 assert.equal(arguments.length,0);
 const cases=h2modeExamples();
 assert.equal(cases.length,64);
 assert.equal(sha(JSON.stringify(cases)),'d8ab6df4eab8273dcd4929376fd93f9177375ca0638ebb3b5ad1c385c76aa3dc');
 assert.equal(new Set(cases.map(c=>c.id)).size,64);
 assert.equal(new Set(cases.map(c=>c.text)).size,64);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1536&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^ltm (?:pool|node|virtual|profile (?:client|server)-ssl) \/Common\/h2mode_[a-z_]{1,15} \{ [A-Za-z0-9_./:*{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'h2mode/'+id,text,sha256:sha(text)});
 }));
}
