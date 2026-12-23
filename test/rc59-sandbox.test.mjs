import {test} from 'node:test';
import assert from 'node:assert/strict';
import {requireReplayScope,controller} from '../sandbox.mjs';
import {fileURLToPath} from 'node:url';

test('legacy flags cannot send live configuration operations to an older controller',async()=>{
 const c=controller({REPLAY_CONTROLLER:'https://controller.invalid',TOKEN_FILE:'studio',
  REPLAY_TOKEN_FILE:'unavailable',REPLAY_CA_FILE:fileURLToPath(import.meta.url),
  ALLOW_GUIDED_REPLAY:'yes',ALLOW_SANDBOX_TEST:'yes',ALLOW_VE_PROVISIONING:'yes'});
 for(const op of ['test','guided-start','guided-run'])
  await assert.rejects(c.action(op,{},'admin',()=>true),/Live Replay changes are disabled/);
 for(const op of ['test','guided-start','guided-run','start','setup','create','ingest','finalize','future'])
  assert.throws(()=>requireReplayScope('/api/'+op,{}),/disabled/);
 for(const body of [null,{}, {state:'create'}, {state:'recover '}])
  assert.throws(()=>requireReplayScope('/api/ve-apply',body),/disabled/);
});
test('read and emergency scopes still reach existing authorization checks',()=>{
 requireReplayScope('/api/status');
 requireReplayScope('/api/snapshots');
 for(const op of ['guided-recover','guided-stop','guided-purge','guided-emergency','guided-cancel','guided-preflight','ve-preview'])
  requireReplayScope('/api/'+op,{});
 requireReplayScope('/api/ve-apply',{state:'recover'});
});
