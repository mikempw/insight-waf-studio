// The only accepted input to this paired verify-merge run is the fixed
// corpus. No VLAN binds a port. No default route or customer data is used.
import {adminFlagsExamples} from '../public/rc91-adminflags-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');

export function adminflagsCases(){
 assert.equal(arguments.length,0);
 const cases=adminFlagsExamples();
 assert.equal(cases.length,52);
 assert.equal(sha(JSON.stringify(cases)),'64dfaa7abfd7036cfa6e98e3943f856be79b03d07ce0b07e20a4ddef7d809adb');
 assert.equal(new Set(cases.map(c=>c.id)).size,52);
 assert.equal(new Set(cases.map(c=>c.text)).size,52);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1400&&text.endsWith('\n'));
  for(const line of text.trimEnd().split('\n')){
   assert.ok(/^ltm (?:node|pool|virtual) \/Common\/edge91_[a-z]+ \{ [A-Za-z0-9_./:{} -]+ \}$/.test(line));
  }
  return Object.freeze({index,module:'adminflags/'+id,text,sha256:sha(text)});
 }));
}
