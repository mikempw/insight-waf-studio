import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync} from 'node:fs';
import {nativePath} from '../lib/plan-runtime.mjs';
import {ruleBatch} from '../public/change-wizard.mjs';
import {compileProposal,inverseLines,qualifyTransaction} from '../lib/verified-plan.mjs';
import {readback} from '../lib/plan-mcp.mjs';
import {profileBatch,attachBatch} from './wizard-profile-qualification.mjs';

// Synthetic recursive output, including the untouched HTTP sentinel and
// the plain virtual server retained by the service trial.
const sentinel=`ltm node Common/qa_backend_a {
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
    pool Common/qa_origin
    profiles {
        Common/http { }
        Common/tcp { }
    }
    source 198.18.77.0/29
    source-address-translation {
        type automap
    }
    vlans {
        Common/qa_client
    }
    vlans-enabled
}
net vlan Common/qa_client {
    interfaces {
        1.1 {
            untagged
        }
    }
    tag 4001
}
net vlan Common/qa_server {
    interfaces {
        1.2 {
            untagged
        }
    }
    tag 4002
}
`;
const service=`ltm node Common/studio_trial_node {
    address 192.0.2.167
}
ltm pool Common/studio_trial_pool {
    members {
        Common/studio_trial_node:18081 {
            address 192.0.2.167
        }
    }
}
ltm virtual Common/studio_trial_vip {
    destination Common/198.18.77.6:18081
    ip-protocol tcp
    pool Common/studio_trial_pool
    profiles {
        Common/tcp { }
    }
}
`;
const created=`ltm profile client-ssl Common/studio_trial_client {
    defaults-from Common/clientssl
}
ltm profile server-ssl Common/studio_trial_server {
    defaults-from Common/serverssl
}
ltm profile client-ssl Common/studio_trial_cert {
    cert Common/default.crt
    defaults-from Common/clientssl
    key Common/default.key
}
ltm virtual Common/studio_trial_tls {
    destination Common/198.18.77.5:18082
    ip-protocol tcp
    pool Common/qa_origin
    profiles {
        Common/studio_trial_client {
            context clientside
        }
        Common/tcp { }
    }
}
`;
const attached=service.replace('        Common/tcp { }',`        Common/clientssl {
            context clientside
        }
        Common/tcp { }`);
const profiles=compileProposal(profileBatch),attach=compileProposal(attachBatch);

test('TLS trial links only the disposable listeners and keeps the HTTP sentinel untouched',()=>{
 const rows=ruleBatch(profileBatch);
 assert.deepEqual(rows.map(r=>r.task),['Client SSL profile','Server SSL profile','Certificate reference','Create TLS virtual server']);
 assert.deepEqual(rows.at(-1).dependsOn,[rows[0].key]);
 assert.equal(attach[0].task,'TLS profile');
 assert.equal(attach[0].object,'/Common/studio_trial_vip');
 assert.doesNotMatch(profileBatch+attachBatch,/qa_vip/);
 assert.equal(new Set([...profiles,...attach].map(r=>r.object)).size,5);
});

test('native Rust and WASM restore profiles in dependency order and restore the original listener exactly',
 {skip:!existsSync(nativePath)},async()=>{
 const base=sentinel+service;
 const proposal=await qualifyTransaction(base,profileBatch);
 const undo=inverseLines(profiles,proposal.undo);
 assert.equal(undo[0],'delete ltm virtual /Common/studio_trial_tls');
 assert.deepEqual(new Set(undo.slice(1)),new Set([
  'delete ltm profile client-ssl /Common/studio_trial_cert',
  'delete ltm profile client-ssl /Common/studio_trial_client',
  'delete ltm profile server-ssl /Common/studio_trial_server'
 ]));
 const attachment=await qualifyTransaction(base,attachBatch);
 assert.equal(attachment.undo,'modify ltm virtual /Common/studio_trial_vip profiles replace-all-with { /Common/tcp { } }');
 await assert.rejects(qualifyTransaction(sentinel,attachBatch));
 await assert.rejects(qualifyTransaction(base+created,profileBatch));
});

test('profile readback requires the intended certificate, key, parent, endpoint and client context',()=>{
 readback(profiles,sentinel+service+created);
 readback(attach,sentinel+attached);
 for(const bad of [
  created.replace('default.crt','other.crt'),created.replace('default.key','other.key'),
  created.replace('Common/serverssl','Common/other'),created.replace('18082','18081'),
  created.replace('context clientside','context serverside'),
  created.replace('Common/studio_trial_client {\n            context','Common/other {\n            context')
 ])assert.throws(()=>readback(profiles,sentinel+service+bad),/READBACK/);
 const wrong=attached.replace('context clientside','context serverside').replace('Common/tcp { }',
  'Common/tcp {\n            context clientside\n        }');
 assert.throws(()=>readback(attach,sentinel+wrong),/READBACK/);
});
