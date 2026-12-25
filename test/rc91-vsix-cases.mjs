// The only accepted input to this paired verify-merge run is the fixed
// corpus. No VLAN binds a port. No default route or customer data is used.
import {vsixExamples} from '../public/rc91-vsix-examples.mjs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
const sha=s=>createHash('sha256').update(s).digest('hex');

export function vsixCases(){
 assert.equal(arguments.length,0);
 const cases=vsixExamples();
 assert.equal(cases.length,96);
 assert.equal(sha(JSON.stringify(cases)),'428422cda102b9dfd7e8472df710efb2e6b6f9baab1992b6f7bdc65051220aee');
 assert.equal(new Set(cases.map(c=>c.id)).size,96);
 assert.equal(new Set(cases.map(c=>c.text)).size,96);
 return Object.freeze(cases.map(({id,text},index)=>{
  assert.ok(text.length<=1400&&text.endsWith('\n'));
  for(const line of text.trimEnd().split('\n')){
   assert.ok(/^net vlan \/Common\/vsix91_(outside|inside) \{ tag 291[12] \}$/.test(line)||
    /^net self \/Common\/vsix91_(front|back) \{ address [0-9a-fA-F:.]+\/(?:24|64|65|128|129) vlan \/Common\/vsix91_[a-z]+ allow-service none \}$/.test(line)||
    /^net route \/Common\/vsix91_(primary|secondary) \{ network [0-9a-fA-F:.]+\/(?:24|64|65|128|129) gw [0-9a-fA-F:.]+ \}$/.test(line)||
    /^ltm (?:node|pool|virtual) \/Common\/vsix91_[a-z]+ \{ [A-Za-z0-9_./:{} -]+ \}$/.test(line));
  }
  return Object.freeze({index,module:'vsix/'+id,text,sha256:sha(text)});
 }));
}
