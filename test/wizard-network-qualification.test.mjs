// Synthetic inventory and readbacks. Actual VE results come from attended trials.
import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync} from 'node:fs';
import {priority} from './rc32-live.mjs';
import {networkBatches,interfaceBatch} from './wizard-network-qualification.mjs';
import {readback} from '../lib/plan-mcp.mjs';
import {nativePath} from '../lib/plan-runtime.mjs';
import {compileProposal,qualifyTransaction} from '../lib/verified-plan.mjs';
import {ruleBatch} from '../public/change-wizard.mjs';

const [batch]=networkBatches;
const empty='sys global-settings { hostname sandbox.invalid }\nnet route-domain Common/0 { id 0 }\n';
const service=priority.map(cmd=>cmd
 .replace(/^create ((?:ltm|net) \S+ \S+) (.*)$/,'$1 { $2 }')
 .replaceAll(' add {',' {').replaceAll('/Common/','Common/')
 .replaceAll(':8443 ',':pcsync-https ').replace(':80 ',':http ')).join('\n')+
 '\nnet route-domain Common/0 { id 0 vlans { Common/qa_client Common/qa_server } }\n';

const created=`net vlan Common/studio_trial_transit {
    dag-adjustment none
    fwd-mode l3
    if-index 301
    mtu 1492
    tag 4094
}
net vlan Common/studio_trial_auto {
    dag-adjustment none
    fwd-mode l3
    if-index 302
    tag 4093
}
net self Common/studio_trial_self {
    address 192.0.2.129/29
    allow-service none
    vlan Common/studio_trial_transit
}
net route Common/studio_trial_route {
    gw 192.0.2.130
    network 203.0.113.0/24
}
net route-domain Common/studio_trial_rd {
    id 241
}
`;
const untagged=`net vlan Common/studio_trial_interface {
    interfaces {
        1.1 {
            untagged
        }
    }
    tag 4094
}
`;
test('fixed network qualification covers the six network tasks, with the data port isolated',()=>{
 assert.equal(networkBatches.length,1);
 assert.deepEqual(ruleBatch(batch).map(r=>r.task),['VLAN','Create tagged VLAN','Self IP','Static route','Route domain']);
 assert.deepEqual(ruleBatch(interfaceBatch).map(r=>r.task),['Interface']);
 assert.doesNotMatch(batch,/ interfaces | tag /);
 assert.doesNotMatch(interfaceBatch,/ tag /);
 for(const command of [batch,interfaceBatch])for(const r of compileProposal(command))
  assert.ok(r.create&&r.object.startsWith('/Common/studio_trial_'));
});

test('network readback checks the object identity, values, port lockdown and interface',()=>{
 const rows=compileProposal(batch),port=compileProposal(interfaceBatch);
 readback(rows,service+created);
 readback(port,empty+untagged);
 for(const [from,to] of [['mtu 1492','mtu 1500'],['tag 4093',''],['tag 4093','tag 65535'],['tag 4093','tag 0'],
  ['tag 4093','tag 4093\n    tag 4092'],['192.0.2.129/29','192.0.2.132/29'],
  ['allow-service none','allow-service default'],['vlan Common/studio_trial_transit\n','vlan Common/qa_client\n'],
  ['gw 192.0.2.130','gw 192.0.2.133'],['203.0.113.0/24','203.0.113.0/25'],['id 241','id 242']]){
  const wrong=created.replace(from,to);
  assert.notEqual(wrong,created);
  assert.throws(()=>readback(rows,service+wrong),/READBACK/);
 }
 const swapped=untagged.replace('untagged','tagged\n        }\n        1.2 {\n            untagged');
 for(const wrong of [untagged.replace('1.1','1.2'),untagged.replace('untagged','tagged'),swapped,untagged+untagged])
  assert.throws(()=>readback(port,empty+wrong),/READBACK/);
});

test('strict Rust and WASM replay restore the priority service and reject occupied resources',
 {skip:!existsSync(nativePath)},async()=>{
 const result=await qualifyTransaction(service,batch);
 assert.deepEqual(result.undo.split('\n'),[
  'delete net route /Common/studio_trial_route',
  'delete net self /Common/studio_trial_self',
  'delete net route-domain /Common/studio_trial_rd',
  'delete net vlan /Common/studio_trial_auto',
  'delete net vlan /Common/studio_trial_transit'
 ]);
 assert.equal((await qualifyTransaction(empty,interfaceBatch)).undo,'delete net vlan /Common/studio_trial_interface');
 await assert.rejects(qualifyTransaction(service,interfaceBatch),/RUST_UNTAGGED_CONFLICT/);
 await assert.rejects(qualifyTransaction(service,batch.replace('192.0.2.130','192.0.2.138')),/RUST_TRANSACTION/);
 await assert.rejects(qualifyTransaction(service+'net route-domain Common/taken { id 241 }\n',batch),/RUST_TRANSACTION/);
});
