// Only these fixed, deterministic merge texts are available to the lab tool.
import {selectionExamples} from '../public/rc91-selection-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function selectionCases(){
 assert.equal(arguments.length,0);
 const cases=selectionExamples();
 assert.equal(cases.length,100);
 assert.equal(sha(JSON.stringify(cases)),'ef35caba686eb032ecf6aa49f209cd64db31d00b215ff8c14ddd13b507c20234');
 assert.equal(new Set(cases.map(c=>c.id)).size,100);
 assert.equal(new Set(cases.map(c=>c.text)).size,100);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:net vlan|ltm (?:pool|node|virtual)) \/Common\/steer91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'selection/'+id,text,sha256:sha(text)});
 }));
}
