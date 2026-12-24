// Only these fixed, deterministic merge texts are available to the lab tool.
import {wafExamples} from '../public/rc91-waf-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function wafCases(){
 assert.equal(arguments.length,0);
 const cases=wafExamples();
 assert.equal(cases.length,99);
 assert.equal(sha(JSON.stringify(cases)),'6ce1b468b5307cbdbbfe226fee911e8b2c1086071d0ef65281ddfbe5c1a17500');
 assert.equal(new Set(cases.map(c=>c.id)).size,99);
 assert.equal(new Set(cases.map(c=>c.text)).size,99);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:asm policy|ltm (?:pool|node|virtual|policy)) \/Common\/waf91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'waf/'+id,text,sha256:sha(text)});
 }));
}
