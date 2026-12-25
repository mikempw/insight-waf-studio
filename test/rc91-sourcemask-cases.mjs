// Only these fixed, deterministic merge texts are available to the lab tool.
import {sourcemaskExamples} from '../public/rc91-sourcemask-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function sourcemaskCases(){
 assert.equal(arguments.length,0);
 const cases=sourcemaskExamples();
 assert.equal(cases.length,88);
 assert.equal(sha(JSON.stringify(cases)),'13f52d40f32cc65eb4dd0330676dc6e8ac6711b54c750ad04e4ee585bd901c66');
 assert.equal(new Set(cases.map(c=>c.id)).size,88);
 assert.equal(new Set(cases.map(c=>c.text)).size,88);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:ltm (?:persistence (?:cookie|source-addr)|pool|node|virtual)) \/Common\/stick91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'sourcemask/'+id,text,sha256:sha(text)});
 }));
}
