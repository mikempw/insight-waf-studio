// The only accepted input to this paired verify-merge run is the fixed
// corpus. No VLAN binds a port. No default route or customer data is used.
import {statuswordExamples} from './rc91-statuswords-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');

export function statuswordsCases(){
 assert.equal(arguments.length,0);
 const cases=statuswordExamples();
 assert.equal(cases.length,52);
 assert.equal(sha(JSON.stringify(cases)),'26c77648337697d5bb1157c7ec9f2d83d2f615c84733e3c2a7a494b316a38687');
 assert.equal(new Set(cases.map(c=>c.id)).size,52);
 assert.equal(new Set(cases.map(c=>c.text)).size,52);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1400&&text.endsWith('\n'));
  for(const line of text.trimEnd().split('\n')){
   assert.ok(/^ltm (?:node|pool|virtual) \/Common\/studio91_[a-z]+ \{ [A-Za-z0-9_./:{} -]+ \}$/.test(line));
  }
  return Object.freeze({index,module:'statuswords/'+id,text,sha256:sha(text)});
 }));
}
