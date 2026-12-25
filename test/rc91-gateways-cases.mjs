// The only accepted input to this paired verify-merge run is the fixed
// corpus. No VLAN binds a port. No default route or customer data is used.
import {gatewaysExamples} from '../public/rc91-gateways-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');

export function gatewaysCases(){
 assert.equal(arguments.length,0);
 const cases=gatewaysExamples();
 assert.equal(cases.length,72);
 assert.equal(sha(JSON.stringify(cases)),'6a92709a40a722edbb31b0144f7d071f307d2c104803edf53f0cecb258218930');
 assert.equal(new Set(cases.map(c=>c.id)).size,72);
 assert.equal(new Set(cases.map(c=>c.text)).size,72);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1400&&text.endsWith('\n'));
  for(const line of text.trimEnd().split('\n')){
   assert.ok(/^net vlan \/Common\/gw91_(outside|inside) \{ tag 281[12] \}$/.test(line)||
    /^net self \/Common\/gw91_(front|back) \{ address [0-9.]+\/2[45] vlan \/Common\/gw91_[a-z]+ allow-service none \}$/.test(line)||
    /^net route \/Common\/gw91_(primary|secondary) \{ network [0-9.]+\/2[45] gw [0-9.]+ \}$/.test(line)||
    /^ltm (?:node|pool|virtual) \/Common\/gw91_[a-z]+ \{ [A-Za-z0-9_./:{} -]+ \}$/.test(line));
  }
  return Object.freeze({index,module:'gateways/'+id,text,sha256:sha(text)});
 }));
}
