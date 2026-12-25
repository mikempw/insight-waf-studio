// Only these fixed, deterministic merge texts are available to the lab tool.
import {healthExamples} from '../public/rc91-health-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function healthCases(){
 assert.equal(arguments.length,0);
 const cases=healthExamples();
 assert.equal(cases.length,91);
 assert.equal(sha(JSON.stringify(cases)),'e6f3c97f3fb04db4970a2d89fe573d7f8a2ff78929b4af05ce004558e06c60c1');
 assert.equal(new Set(cases.map(c=>c.id)).size,91);
 assert.equal(new Set(cases.map(c=>c.text)).size,91);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1024&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^ltm (?:monitor http|monitor tcp|pool|node|virtual) \/Common\/health91_[a-z]{1,12} \{ [A-Za-z0-9_./:{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'health/'+id,text,sha256:sha(text)});
 }));
}
