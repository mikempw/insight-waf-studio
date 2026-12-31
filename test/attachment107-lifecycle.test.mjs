import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {hash} from '../lib/live-verify.mjs';
import {attachmentFixture,attachmentProgram} from './attachment107-lifecycle.mjs';
import {rule107} from '../lib/rule107-inventory.mjs';
import {extendedOperation} from '../public/extended-operations.mjs';
import {join} from 'node:path';
const bash=process.platform==='win32'?join(process.env.ProgramFiles,'Git/bin/bash.exe'):'/bin/bash';
for(const [index,modules] of ['asm,ltm','apm,ltm'].entries()){
 test('attended HTTP attachment binds the exact wizard operation, guards and isolated copy '+index,()=>{
  const ref={name:'F5BIGIP'+(index+1),modules,disposableCopy:true,
   boot:hash('b'),config:hash('c'),saved:hash('s'),running:hash('r'),point:hash('p'),target:hash('t')};
  const script=attachmentProgram(ref);
  assert.equal(spawnSync(bash,['-n'],{input:script}).status,0);
  assert.match(attachmentFixture(),/^[a-f0-9]{64}$/);
  const op=extendedOperation('irules','Rule attachment');
  assert.ok(script.includes("attach='"+op.compile(op)+"'"));
  assert.ok(script.includes("detach='modify ltm virtual /Common/qa_vip rules none'"));
  assert.ok(script.includes('payload='+Buffer.from(rule107.merge).toString('base64')));
  assert.ok(script.includes('commit_attachment() ('));
  assert.ok(script.includes('guard_submission "$@" && send_line'));
  assert.ok(script.includes('batch "$detach" && same "$post" && attach_retained'));
  assert.ok(script.includes('sample DETACHED && same "$restored" && attach_baseline && retained_object'));
  assert.doesNotMatch(script,/save sys config|# MERGE_RULE|modify sys provision/);
  for(const patch of [{modules:'apm,asm,ltm'},{disposableCopy:false},{target:'x'},{forward:'other'}])
   assert.throws(()=>attachmentProgram({...ref,...patch}));
  assert.throws(()=>attachmentProgram(ref,'extra'));
 });
}
