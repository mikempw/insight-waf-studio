// Only these fixed, deterministic merge texts are available to the lab tool.
import {tlsfixExamples} from '../public/rc91-tlsstack-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function tlsfixCases(){
 assert.equal(arguments.length,0);
 const cases=tlsfixExamples();
 assert.equal(cases.length,32);
 assert.equal(sha(JSON.stringify(cases)),'61a9f1318870edd41d70ef40e3ecfbccdcc6aed2858a59e00b6068b93db9f30f');
 assert.equal(new Set(cases.map(c=>c.id)).size,32);
 assert.equal(new Set(cases.map(c=>c.text)).size,32);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2560&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:apm (?:policy (?:customization-group|agent ending-deny|policy-item|access-policy)|profile access)|asm policy|ltm (?:pool|node|virtual|policy|profile (?:client|server)-ssl)) \/Common\/tls91_[a-z_]{1,15} \{ [A-Za-z0-9_./:*{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'tlsfix/'+id,text,sha256:sha(text)});
 }));
}
