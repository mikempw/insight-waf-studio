// Only these fixed, deterministic merge texts are available to the lab tool.
import {httpchainsExamples} from '../public/rc91-httpchains-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function httpchainsCases(){
 assert.equal(arguments.length,0);
 const cases=httpchainsExamples();
 assert.equal(cases.length,84);
 assert.equal(sha(JSON.stringify(cases)),'8a2d7fb91daa0f8d0df718f72ea76d6abe8c64650091474b78d0004abd2c116b');
 assert.equal(new Set(cases.map(c=>c.id)).size,84);
 assert.equal(new Set(cases.map(c=>c.text)).size,84);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:apm (?:policy access-policy|profile access)|asm policy|ltm (?:profile http|pool|node|virtual|policy)) \/Common\/stick91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'httpchains/'+id,text,sha256:sha(text)});
 }));
}
