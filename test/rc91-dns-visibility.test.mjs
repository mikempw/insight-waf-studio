import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {isInspection} from './rc57-authority.mjs';
import {request88} from '../scripts/rc88-recheck.mjs';
import {dnsAnswerScript} from './rc91-protocol-trial.mjs';
const hash=s=>createHash('sha256').update(s).digest('hex');

test('paired DNS preflight has no operator payload, commits or provisioning changes',()=>{
 assert.ok(isInspection('dnsanswer91'));
 assert.equal(isInspection('dnsanswer91-write'),false);
 assert.throws(()=>dnsAnswerScript('custom'));
 assert.deepEqual(JSON.parse(request88('dnsanswer-rc91').trimEnd().split('\n').at(-1)).params,
  {name:'bigip_lab_dnsanswer_rc91',arguments:{}});
 const script=dnsAnswerScript();
 assert.equal(hash(script),'9f3f5354ce5e920c5b16d490dc99ca9ef37e9d918b546eee4d712145d1f56740');
 if(process.platform==='linux')assert.equal(spawnSync('bash',['-n'],{input:script}).status,0);
 assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
 assert.ok(script.includes("send_line 'delete cli transaction'"));
 assert.doesNotMatch(script,/commit cli|save sys|load sys|modify sys provision/);
 assert.equal(script.split('\n').filter(line=>line.startsWith('trial ')).length,22);
});
