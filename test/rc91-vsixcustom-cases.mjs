// The only accepted input to this paired verify-merge run is the fixed
// corpus. No VLAN binds a port. No default route or customer data is used.
import {vsixcustomExamples} from './rc91-vsixcustom-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');

export function vsixcustomCases(){
 assert.equal(arguments.length,0);
 const cases=vsixcustomExamples();
 assert.equal(cases.length,52);
 assert.equal(sha(JSON.stringify(cases)),'1ae6b2a0f1a84313ae7d0e7718c1ff7dcab05b1ac7737d1c705a29269b4d1b7c');
 assert.equal(new Set(cases.map(c=>c.id)).size,52);
 assert.equal(new Set(cases.map(c=>c.text)).size,52);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1400&&text.endsWith('\n'));
  for(const line of text.trimEnd().split('\n')){
   assert.ok(/^net vlan \/Common\/edge91_(outside|inside) \{ tag 301[12] \}$/.test(line)||
    /^net self \/Common\/edge91_(front|back) \{ address [0-9a-fA-F:.]+\/(?:72|73|128) vlan \/Common\/edge91_[a-z]+ allow-service none \}$/.test(line)||
    /^net route \/Common\/edge91_(primary|secondary) \{ network [0-9a-fA-F:.]+\/(?:72|73|128) gw [0-9a-fA-F:.]+ \}$/.test(line)||
    /^ltm (?:node|pool|virtual) \/Common\/edge91_[a-z]+ \{ [A-Za-z0-9_./:{} -]+ \}$/.test(line));
  }
  return Object.freeze({index,module:'vsixcustom/'+id,text,sha256:sha(text)});
 }));
}
