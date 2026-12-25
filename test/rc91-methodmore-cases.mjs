// Only these fixed, deterministic merge texts are available to the lab tool.
import {methodmoreExamples} from './rc91-methodmore-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function methodmoreCases(){
 assert.equal(arguments.length,0);
 const cases=methodmoreExamples();
 assert.equal(cases.length,40);
 assert.equal(sha(JSON.stringify(cases)),'b4c2e5717c6669fb1cba2411ea3efabff265d147b88bef9f8fc7076796c971c6');
 assert.equal(new Set(cases.map(c=>c.id)).size,40);
 assert.equal(new Set(cases.map(c=>c.text)).size,40);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:security firewall (?:policy|rule-list|port-list)|asm policy|ltm (?:pool|node|virtual|policy)) \/Common\/method91_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'methodmore/'+id,text,sha256:sha(text)});
 }));
}
