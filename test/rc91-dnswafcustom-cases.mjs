// The appliance path accepts only this reviewed, deterministic catalog.
import {dnswafcustomExamples} from '../public/rc91-dnswafcustom-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');

export function dnswafcustomCases(){
 assert.equal(arguments.length,0);
 const cases=dnswafcustomExamples();
 assert.equal(cases.length,24);
 assert.equal(sha(JSON.stringify(cases)),'f87ee9cdb7aa61a6edfc7e1ee5f2784034a18cc7f8c14a4877e0440079aeaa51');
 assert.equal(new Set(cases.map(c=>c.id)).size,24);
 assert.equal(new Set(cases.map(c=>c.text)).size,24);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=2800&&text.endsWith('\n')&&text.trimEnd().split('\n').every(line=>
   /^gtm datacenter \/Common\/zone92_(east|west) \{ \}$/.test(line)||
   /^gtm wideip a \/Common\/(orders|away)\.example\.invalid \{ pools \{ \/Common\/zone92_pool \{ order 0 \} \} \}$/.test(line)||
   /^(?:gtm (?:monitor tcp|server|pool a)|asm policy|ltm (?:pool|node|profile dns|virtual|policy)) \/Common\/(?:zone92|shop92)_[a-z_]+ \{ [A-Za-z0-9_./:%{} -]+ \}$/.test(line)));
  return Object.freeze({index,module:'dnswafcustom/'+id,text,sha256:sha(text)});
 }));
}
