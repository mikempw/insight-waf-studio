// Synthetic recursive TMSH listings. No credentials, appliance exports or
// network access are used in this suite.
import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync} from 'node:fs';
import {nativePath} from '../lib/plan-runtime.mjs';
import {compileProposal,qualifyTransaction} from '../lib/verified-plan.mjs';
import {readback} from '../lib/plan-mcp.mjs';
import {serviceBatch,editBatch} from './wizard-ltm-qualification.mjs';
import {priority} from './rc32-live.mjs';

const skip=!existsSync(nativePath)&&'Requires the native review engine';
const before=`ltm node Common/qa_backend_a {
    address 198.18.78.4
}
ltm node Common/qa_backend_b {
    address 198.18.78.5
}
ltm pool Common/qa_origin {
    members {
        Common/qa_backend_a:pcsync-https {
            address 198.18.78.4
            priority-group 10
        }
        Common/qa_backend_b:pcsync-https {
            address 198.18.78.5
            priority-group 5
        }
    }
    min-active-members 1
    monitor Common/http
}
ltm virtual Common/qa_vip {
    destination Common/198.18.77.3:http
    ip-protocol tcp
    mask 255.255.255.255
    pool Common/qa_origin
    profiles {
        Common/tcp { }
    }
}
`;
const created=before+`ltm node Common/studio_trial_node {
    address 192.0.2.167
    connection-limit 0
}
ltm pool Common/studio_trial_pool {
    members {
        Common/qa_backend_a:pcsync-https {
            address 198.18.78.4
        }
    }
    monitor none
}
ltm virtual Common/studio_trial_vip {
    creation-time 2026-01-01:10:10:10
    destination Common/198.18.77.6:18081
    ip-protocol tcp
    last-modified-time 2026-01-01:10:10:10
    mask 255.255.255.255
    pool Common/studio_trial_pool
    profiles {
        Common/tcp { }
    }
    vs-index 7
}
`;
const edited=created.replace('connection-limit 0','connection-limit 100')
 .replace('monitor none','monitor Common/tcp')
 .replace('    pool Common/studio_trial_pool','    pool Common/qa_origin');
const fields=compileProposal(editBatch);

test('the monitored trial pool uses the priority service listener and keeps the new node separate',()=>{
 const [node,pool]=compileProposal(serviceBatch);
 const listener=pool.value+':'+pool.port;
 assert.equal(listener,'/Common/qa_backend_a:8443');
 assert.notEqual(node.object,pool.value);
 assert.equal(fields[0].value,'/Common/tcp');
 assert.ok(priority.includes('create ltm node '+pool.value+' address 198.18.78.4'));
 assert.ok(priority.some(cmd=>cmd.startsWith('create ltm pool /Common/qa_origin ')&&cmd.includes(listener+' { priority-group 10 }')));
 const wrong=before+created.slice(before.length).replace('Common/qa_backend_a:pcsync-https','Common/studio_trial_node:18081');
 assert.throws(()=>readback([pool],wrong),/READBACK_VALUE/);
});

test('the six wizard operations touch only the new node, pool and virtual',()=>{
 const creates=compileProposal(serviceBatch);
 assert.deepEqual(creates.map(row=>row.task),['Create node','Create pool','Create virtual server']);
 assert.deepEqual(fields.map(row=>row.task),['Pool monitor','Node connection limit','Virtual server pool']);
 const objects=creates.map(row=>row.key).sort();
 assert.deepEqual(objects,['ltm node /Common/studio_trial_node','ltm pool /Common/studio_trial_pool','ltm virtual /Common/studio_trial_vip']);
 assert.deepEqual(fields.map(row=>row.key).sort(),objects);
 assert.ok(edited.startsWith(before));
 readback(creates,created);
 readback(fields,edited);
 for(const listing of [
  edited.replace('connection-limit 100','connection-limit 10'),
  edited.replace('monitor Common/tcp','monitor Common/http'),
  before+edited.slice(before.length).replace('    pool Common/qa_origin','    pool Common/studio_trial_pool')
 ])assert.throws(()=>readback(fields,listing),/READBACK_VALUE/);
 assert.throws(()=>readback(creates,before),/READBACK_OBJECT/);
});

test('Rust and WASM restore the original edits before removing the service in dependency order',{skip},async()=>{
 await assert.rejects(qualifyTransaction('sys global-settings { hostname sandbox.invalid }\n',serviceBatch),/RUST_UNRESOLVED/);
 const service=await qualifyTransaction(before,serviceBatch);
 assert.deepEqual(service.undo.split('\n'),[
  'delete ltm virtual /Common/studio_trial_vip',
  'delete ltm pool /Common/studio_trial_pool',
  'delete ltm node /Common/studio_trial_node'
 ]);
 const edit=await qualifyTransaction(created,editBatch);
 assert.deepEqual(edit.undo.split('\n').sort(),[
  'modify ltm node /Common/studio_trial_node connection-limit 0',
  'modify ltm pool /Common/studio_trial_pool monitor none',
  'modify ltm virtual /Common/studio_trial_vip pool /Common/studio_trial_pool'
 ]);
 const nondefault=created.replace('connection-limit 0','connection-limit 37').replace('monitor none','monitor Common/http');
 const restored=await qualifyTransaction(nondefault,editBatch);
 assert.notEqual(edit.baseline,restored.baseline);
 assert.match(restored.undo,/connection-limit 37/);
 assert.match(restored.undo,/monitor \/Common\/http/);
});

test('missing original values cannot silently produce an arbitrary inverse',{skip},async()=>{
 for(const property of ['monitor none','connection-limit 0']){
  const partial=created.replace('    '+property+'\n','');
  await assert.rejects(qualifyTransaction(partial,editBatch),/RUST_ROLLBACK_REQUIRED/);
 }
});
