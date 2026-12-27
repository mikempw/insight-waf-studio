import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {recoveryDigest} from '../lib/plan-mcp.mjs';
import {hash} from '../lib/live-verify.mjs';

test('recovery ignores only top-level virtual last-modified-time, preserving old receipt digests',()=>{
 const t='2026-01-01:00:00:00',later='2026-02-02:00:00:00';
 const baseline='ltm virtual Common/v {\n    last-modified-time '+t+'\n    creation-time '+t+'\n    pool Common/p\n}\n';
 const program=readFileSync(new URL('../lib/plan-times.sh',import.meta.url),'utf8').replaceAll('\r','');
 for(const v of [baseline,baseline.replace('virtual ','pool '),baseline.replace('    last','        last'),baseline.replace(t,t+'Z'),baseline.replace('last-modified','creation')]){
  const after=v.replace(t,later);
  assert.equal(recoveryDigest(v),hash(v));
  assert.equal(recoveryDigest(v,2)===recoveryDigest(after,2),v===baseline);
  const result=spawnSync(process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'bash',['-c',program+'\nstable_virtual_time'],{encoding:'utf8',input:v});
  assert.equal(result.status,0);
  assert.equal(recoveryDigest(v,2),hash(result.stdout));
 }
 assert.notEqual(recoveryDigest(baseline,2),recoveryDigest(baseline.replace('Common/p','Common/q'),2));
});
