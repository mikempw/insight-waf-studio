import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {change,undo} from './rc49-service.mjs';
import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {priorityDigests} from '../lib/pool-priority-adapter.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
const c={TextEncoder,TextDecoder,atob,postMessage:r=>c.r=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),c);
const base=`ltm node /Common/qa_backend_a { address 198.18.78.4 }
ltm node /Common/qa_backend_b { address 198.18.78.5 }
ltm pool /Common/qa_origin {
 members {
  /Common/qa_backend_a:8443 { address 198.18.78.4 priority-group 10 }
  /Common/qa_backend_b:8443 { address 198.18.78.5 priority-group 5 }
 }
 min-active-members 1
 monitor /Common/http
}
`;

async function inspect(initial,command,supplied){
 const target='17.5.1.6';
 c.r=null;
 await c.onmessage({data:{mode:supplied?8:7,strict:true,base:initial,change:command,network:'',
  target:supplied?target+'\n'+supplied:target}});
 return c.r;
}

test('strict browser replay and pinned adapter agree on both directions of the priority change',async()=>{
 const edited=base.replace('priority-group 5','priority-group 15');
 for(const [initial,command,digest] of [[base,change,priorityDigests.inverse],[edited,undo,priorityDigests.proposal]]){
  const result=await inspect(initial,command);
  assert.equal(result.status,'PASS');
  assert.equal(result.rollback_gate.verified,true);
  assert.equal(result.generated_rollback.matches_baseline,true);
  assert.equal(sha(result.generated_rollback.script.trimEnd()),digest);
  assert.equal(result.native_verified,false);
 }
});

test('an otherwise valid change from a different priority cannot reuse the fixed inverse',async()=>{
 const drift=base.replace('priority-group 5','priority-group 7');
 const modeled=await inspect(drift,change);
 assert.equal(modeled.status,'PASS');
 assert.match(modeled.generated_rollback.script,/priority-group 7 /);
 assert.notEqual(sha(modeled.generated_rollback.script.trimEnd()),priorityDigests.inverse);
 assert.equal((await inspect(base,change,undo)).rollback_gate.verified,true);
 const stale=await inspect(drift,change,undo);
 assert.equal(stale.rollback_gate.verified,false);
 assert.notEqual(stale.status,'PASS');
});
