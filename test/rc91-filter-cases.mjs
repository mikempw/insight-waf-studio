// Only these fixed, deterministic merge texts are available to the lab tool.
import {filterExamples} from '../public/rc91-filter-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function filterCases(){
 assert.equal(arguments.length,0);
 const cases=filterExamples();
 assert.equal(cases.length,51);
 assert.equal(sha(JSON.stringify(cases)),'d5a558336e1b99687468ac37bd1abc56499302a4412fa3821e2c75ccdfc0a267');
 assert.equal(new Set(cases.map(c=>c.id)).size,51);
 assert.equal(new Set(cases.map(c=>c.text)).size,51);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:security firewall (?:policy|rule-list|address-list)|asm policy|ltm (?:pool|node|virtual|policy)) \/Common\/fw91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'filter/'+id,text,sha256:sha(text)});
 }));
}
