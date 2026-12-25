// Only these fixed, deterministic merge texts are available to the lab tool.
import {snatExamples} from '../public/rc91-snat-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function snatCases(){
 assert.equal(arguments.length,0);
 const cases=snatExamples();
 assert.equal(cases.length,108);
 assert.equal(sha(JSON.stringify(cases)),'6235edd559a2930d9630d1a12061ad0db2d2e7e73b05df21c529fdc962023620');
 assert.equal(new Set(cases.map(c=>c.id)).size,108);
 assert.equal(new Set(cases.map(c=>c.text)).size,108);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   line==='ltm snatpool /Common/snat91_egress { }'||
   /^(?:apm (?:policy access-policy|profile access)|asm policy|ltm (?:pool|node|virtual|policy|snatpool)) \/Common\/snat91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'snat/'+id,text,sha256:sha(text)});
 }));
}
