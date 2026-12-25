// Only these fixed, deterministic merge texts are available to the lab tool.
import {cookielimitsExamples} from '../public/rc91-cookielimits-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function cookielimitsCases(){
 assert.equal(arguments.length,0);
 const cases=cookielimitsExamples();
 assert.equal(cases.length,30);
 assert.equal(sha(JSON.stringify(cases)),'e5585cdb07e2f00a7b5b26cba55db41cc715e53fb9f321fad25084d04cd7b670');
 assert.equal(new Set(cases.map(c=>c.id)).size,30);
 assert.equal(new Set(cases.map(c=>c.text)).size,30);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:ltm (?:persistence (?:cookie|source-addr)|pool|node|virtual)) \/Common\/stick91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'cookielimits/'+id,text,sha256:sha(text)});
 }));
}
