// Only these fixed, deterministic merge texts are available to the lab tool.
import {aclMergeExamples} from '../public/rc91-acl-merge.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');
export function aclmergeCases(){
 assert.equal(arguments.length,0);
 const cases=aclMergeExamples();
 assert.equal(cases.length,17);
 assert.equal(sha(JSON.stringify(cases)),'059e0285ac1f1c5cc43842f6ba7e78e8c6c296a817328a75006efa17e5b76f9c');
 assert.equal(new Set(cases.map(c=>c.id)).size,17);
 assert.equal(new Set(cases.map(c=>c.text)).size,17);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1600&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^(?:security firewall (?:policy|rule-list|address-list)|asm policy|ltm (?:pool|node|virtual|policy)) \/Common\/qa_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'aclmerge/'+id,text,sha256:sha(text)});
 }));
}
