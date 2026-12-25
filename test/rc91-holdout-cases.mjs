// Only these fixed, deterministic merge texts are available to the lab tool.
import {holdoutExamples} from '../public/rc91-holdout-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function holdoutCases(){
 assert.equal(arguments.length,0);
 const cases=holdoutExamples();
 assert.equal(cases.length,72);
 assert.equal(sha(JSON.stringify(cases)),'3d060853a8f5e9e895ac3cd588253fd6e94c8b0f047ad1e85a63448eebd5b5f6');
 assert.equal(new Set(cases.map(c=>c.id)).size,72);
 assert.equal(new Set(cases.map(c=>c.text)).size,72);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^ltm snatpool \/Common\/[A-Za-z][A-Za-z0-9_]{0,55}_egress \{ \}$/.test(line)||
   /^(?:apm (?:policy access-policy|profile access)|asm policy|ltm (?:pool|node|virtual|policy|snatpool)) \/Common\/[A-Za-z][A-Za-z0-9_]{0,62} \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'holdout/'+id,text,sha256:sha(text)});
 }));
}
