import test from 'node:test';
import assert from 'node:assert/strict';
import {compileProposal} from '../lib/verified-plan.mjs';
import {readback} from '../lib/plan-mcp.mjs';

// Synthetic recursive listings with the target first, including named ports.
function verify(command,state,changes,undo){
 const rows=compileProposal(command);
 readback(rows,state,undo);
 for(const [from,to] of changes){
  const altered=state.replace(from,to);
  assert.notEqual(state,altered);
  assert.throws(()=>readback(rows,altered,undo),/READBACK/,from);
 }
}
test('only a complete and unique top-level object and property count as readback',()=>{
 const address='address 192.0.2.1';
 const state='ltm node Common/shop {\n    '+address+'\n}\n';
 verify('create ltm node /Common/shop '+address,state,[
  ['}\n',''],['}\n','    }\n'],['}\n','ltm node Common/other {\n}\n'],
  [address,address+'\n    address 192.0.2.2'],
  [address,'other {\n        '+address+'\n    }'],
  ['}\n','}\n'+state],['}\n','}\nltm node Common/shop { }\n']
 ]);
});
test('pool creation requires the exact members section and a single requested member',()=>{
 const state='ltm pool Common/shop {\n    members {\n        Common/node:http {\n            address 192.0.2.1\n        }\n    }\n}';
 verify('create ltm pool /Common/shop members add { /Common/node:80 { } }',state,[
  ['members','unrelated'],['Common/node','Common/node:8080 { }\n        Common/node'],
  ['Common/node','Common/node:80 { }\n        Common/node'],[':http',':https']
 ]);
});
test('priority is scoped to the exact member even with siblings and named ports',()=>{
 const state='ltm pool Common/shop {\n    members {\n        Common/node:https {\n            priority-group 5\n        }\n        Common/other:443 {\n            priority-group 5\n        }\n    }\n}';
 verify('modify ltm pool /Common/shop members modify { /Common/node:443 { priority-group 5 } }',state,[
  ['members','other'],['priority-group 5','priority-group 4'],
  ['priority-group 5','priority-group 5\n            priority-group 4'],
  ['Common/other','Common/node'],['priority-group 5','other {\n                priority-group 5\n            }']
 ]);
});
test('interface creation accepts only one untagged port and no additional flags',()=>{
 const state='net vlan Common/front {\n    interfaces {\n        1.1 {\n            untagged\n        }\n    }\n}';
 verify('create net vlan /Common/front interfaces add { 1.1 { untagged } }',state,[
  ['interfaces','other'],['1.1','1.2 { }\n        1.1'],
  ['untagged','untagged\n            tagged'],['untagged','tagged']
 ]);
});
test('listener creation requires TCP with all contexts and the exact profile set',()=>{
 const state='ltm virtual Common/site {\n    destination Common/192.0.2.1:https\n    pool Common/backend\n    ip-protocol tcp\n    profiles {\n        Common/tcp { }\n    }\n}';
 const command='create ltm virtual /Common/site destination /Common/192.0.2.1:443 ip-protocol tcp pool /Common/backend profiles add { /Common/tcp { } }';
 verify(command,state,[
  ['Common/tcp','Common/fastL4'],['profiles','rules'],['Common/tcp','Common/http { }\n        Common/tcp'],
  ['{ }','{\n            context clientside\n        }'],['pool Common/backend','pool Common/backend\n    pool Common/other']
 ]);
});
test('TLS attachment at the first header retains exactly the original profile set and contexts',()=>{
 const state='ltm virtual Common/site {\n    profiles {\n        Common/clientssl {\n            context clientside\n        }\n        Common/http {\n            context serverside\n        }\n        Common/tcp { }\n    }\n}';
 const prefix='modify ltm virtual /Common/site profiles ';
 verify(prefix+'add { /Common/clientssl { context clientside } }',state,[
  ['Common/http','Common/other'],['        Common/tcp { }\n',''],['context serverside','context all'],
  ['context clientside','context serverside'],['Common/tcp','Common/extra { }\n        Common/tcp'],
  ['context clientside','context clientside\n            context all'],['profiles','rules']
 ],prefix+'replace-all-with { /Common/tcp { context all } /Common/http { context serverside } }');
});
