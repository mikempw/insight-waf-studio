import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {services} from './rc63-services.mjs';
import {inverses} from './rc70-inverse.mjs';
import {priorityDigests} from '../lib/pool-priority-adapter.mjs';
import {compare88,project88} from '../scripts/rc88-evidence.mjs';
import previous from './rc88-transactions-live-3.json' with {type:'json'};
import merge from './rc91-ve-merge.json' with {type:'json'};
import current from './rc91-ve-priority.json' with {type:'json'};

const sha=text=>createHash('sha256').update(text).digest('hex');
const suite=rows=>sha(JSON.stringify(rows.map(r=>r.commands)));

test('RC.91 paired MCPD receipt binds the adapter commands and independent inverse cases',()=>{
 const {pair,settings}=current;
 assert.deepEqual(project88(pair,settings,settings.finished),current);
 assert.ok(merge.finished<pair.started);
 assert.equal(compare88(previous,current).observations,2);
 assert.deepEqual(pair.profiles.map(p=>p.modules),['asm,ltm','apm,ltm']);
 const forward=services(),recovery=inverses();
 assert.equal(forward.length,24);
 assert.equal(recovery.length,16);
 assert.deepEqual(pair.suites,[suite(forward),suite(recovery)]);
 assert.equal(pair.batches,2*(forward.length+recovery.length));
 assert.equal(pair.negativeControls,4);
 for(const id of ['v4-http','v4-tls','v6-http','v6-tls']){
  const combined=forward.find(r=>r.id===id&&r.stage==='inverse').commands;
  assert.equal(sha(combined.at(-2)),priorityDigests.proposal);
  assert.equal(sha(combined.at(-1)),priorityDigests.inverse);
  const restore=recovery.find(r=>r.id===id&&r.stage==='restore').commands;
  assert.equal(sha(restore.at(-1)),priorityDigests.inverse);
  assert.ok(restore.every(command=>sha(command)!==priorityDigests.proposal));
  assert.match(restore[6],/qa_backend_b:8443 \{ priority-group 15 \}/);
 }
 assert.equal(current.validationOnly,true);
 assert.equal(current.unchanged,true);
 assert.equal(current.rollbackVerified,false);
 assert.equal(current.deploymentEnabled,false);
});
