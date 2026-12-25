// Only these fixed, deterministic merge texts are available to the lab tool.
import {httpoptionsExamples} from '../public/rc91-httpoptions-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function httpoptionsCases(){
 assert.equal(arguments.length,0);
 const cases=httpoptionsExamples();
 assert.equal(cases.length,96);
 assert.equal(sha(JSON.stringify(cases)),'056bbef105a141a530ca902c771861a8281874025036e4bed97a8d0fe9595d01');
 assert.equal(new Set(cases.map(c=>c.id)).size,96);
 assert.equal(new Set(cases.map(c=>c.text)).size,96);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:ltm (?:profile http|pool|node|virtual)) \/Common\/stick91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'httpoptions/'+id,text,sha256:sha(text)});
 }));
}
