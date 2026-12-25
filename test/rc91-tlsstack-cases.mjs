// Only these fixed, deterministic merge texts are available to the lab tool.
import {tlsstackExamples} from '../public/rc91-tlsstack-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function tlsstackCases(){
 assert.equal(arguments.length,0);
 const cases=tlsstackExamples();
 assert.equal(cases.length,64);
 assert.equal(sha(JSON.stringify(cases)),'dbb8941ee373841f8114dae37cd40ff01593276a5f1c5bafd83378e4f7657106');
 assert.equal(new Set(cases.map(c=>c.id)).size,64);
 assert.equal(new Set(cases.map(c=>c.text)).size,64);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2560&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:apm (?:policy (?:customization-group|agent ending-deny|policy-item|access-policy)|profile access)|asm policy|ltm (?:pool|node|virtual|policy|profile (?:client|server)-ssl)) \/Common\/tls91_[a-z_]{1,15} \{ [A-Za-z0-9_./:*{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'tlsstack/'+id,text,sha256:sha(text)});
 }));
}
