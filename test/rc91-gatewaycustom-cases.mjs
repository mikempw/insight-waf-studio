// The only accepted input to this paired verify-merge run is the fixed
// corpus. No VLAN binds a port. No default route or customer data is used.
import {gatewaycustomExamples} from './rc91-gatewaycustom-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');

export function gatewaycustomCases(){
 assert.equal(arguments.length,0);
 const cases=gatewaycustomExamples();
 assert.equal(cases.length,40);
 assert.equal(sha(JSON.stringify(cases)),'3ede89c6e5c40d3d7185b98dfc4253cd16e18d51a4e421e4018ea088a42e8d6f');
 assert.equal(new Set(cases.map(c=>c.id)).size,40);
 assert.equal(new Set(cases.map(c=>c.text)).size,40);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1400&&text.endsWith('\n'));
  for(const line of text.trimEnd().split('\n')){
   assert.ok(/^net vlan \/Common\/svc91_(outside|inside) \{ tag 307[12] \}$/.test(line)||
    /^net self \/Common\/svc91_(front|back) \{ address [0-9.]+\/2[45] vlan \/Common\/svc91_[a-z]+(?: allow-service none)? \}$/.test(line)||
    /^net route \/Common\/svc91_(primary|secondary) \{ network [0-9.]+\/2[45] gw [0-9.]+ \}$/.test(line)||
    /^ltm (?:node|pool|virtual) \/Common\/svc91_[a-z]+ \{ [A-Za-z0-9_./:{} -]+ \}$/.test(line));
  }
  return Object.freeze({index,module:'gatewaycustom/'+id,text,sha256:sha(text)});
 }));
}
