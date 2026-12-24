// Only these fixed, deterministic merge texts are available to the lab tool.
import {guardExamples} from '../public/rc91-guard-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function guardsCases(){
 assert.equal(arguments.length,0);
 const cases=guardExamples();
 assert.equal(cases.length,81);
 assert.equal(sha(JSON.stringify(cases)),'cd898a6a65df0f44b604ab3cbcb13314db2f3adf75fff883cbdca91b50104207');
 assert.equal(new Set(cases.map(c=>c.id)).size,81);
 assert.equal(new Set(cases.map(c=>c.text)).size,81);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:asm policy|ltm (?:pool|node|virtual|policy)) \/Common\/waf91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'guards/'+id,text,sha256:sha(text)});
 }));
}
