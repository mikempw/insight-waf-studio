// Only these fixed, deterministic merge texts are available to the lab tool.
import {probesExamples} from '../public/rc91-probes-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function probesCases(){
 assert.equal(arguments.length,0);
 const cases=probesExamples();
 assert.equal(cases.length,108);
 assert.equal(sha(JSON.stringify(cases)),'827f130442b3e6e62398c2d51f29f5fce2101522450b3090b7854a6482355f2b');
 assert.equal(new Set(cases.map(c=>c.id)).size,108);
 assert.equal(new Set(cases.map(c=>c.text)).size,108);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1024&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^ltm (?:monitor https?|monitor tcp|pool|node|virtual) \/Common\/health91_[a-z]{1,12} \{ [A-Za-z0-9_./:{}"\\* -]+ \}$/.test(line)));
  return Object.freeze({index,module:'probes/'+id,text,sha256:sha(text)});
 }));
}

export const timingWarningCandidate=index=>Number.isInteger(index)&&index>=0&&index<108&&
 [3,4,5,6,7,8,12,13,33,34].includes(index%36);
