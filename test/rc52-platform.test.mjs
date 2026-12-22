import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {platformScript} from './rc52-platform.mjs';
import {interruptionScript} from './rc50-journal.mjs';
const stamp='17.5.1.6 0.0.25 nominal Standalone'+(' '+'a'.repeat(64)).repeat(3);
function shell(script){
 if(process.platform==='linux')assert.equal(spawnSync('bash',['-n'],{input:script}).status,0);
}
test('cut harness requires exact PTY stage and bounds both child lifetimes',()=>{
 assert.throws(()=>interruptionScript('other',stamp));
 assert.throws(()=>interruptionScript('staged',stamp+'x'));
 for(const phase of ['staged','submit']){
  const s=interruptionScript(phase,stamp);
  shell(s);
  assert.match(s,/timeout --foreground -k 1 8 tmsh -q/);
  assert.match(s,/timeout -k 2 12 \/bin\/script/);
  assert.match(s,/flock -n 8/);
  assert.ok(s.indexOf('Command added to the current transaction')<s.indexOf('echo STAGED'));
  assert.equal(s.includes("send_line 'submit cli transaction'"),phase==='submit');
  assert.ok(s.indexOf('echo CUT')>s.indexOf('echo STAGED'));
 }
});
test('platform tests pin the version and distinguish residual state from exact recovery',async()=>{
 await assert.rejects(platformScript('other'));
 for(const action of ['enable-sslo','disable-sslo','analytics','verify-current']){
  const s=await platformScript(action);
  shell(s);
  assert.match(s,/17\.5\.1\.6 0\.0\.25 nominal Standalone/);
  if(action==='analytics')assert.match(s,/echo RESIDUAL/);
  assert.doesNotMatch(s,/reboot volume/);
  if(action==='verify-current'){
   assert.equal(s.match(/^check /gm).length,6);
   assert.match(s,/submit cli transaction validate-only/);
   assert.doesNotMatch(s,/submit cli transaction'/);
  }
 }
});

test('current build cannot stage with a bad license, partial load or duplicate readiness fields',{skip:process.platform!=='linux'},async()=>{
 const s=await platformScript('verify-current');
 for(const [fields,status] of [
  ['config no\nlicense no\nprovision no','high-config-load-failed'],
  ['config yes\nlicense no\nprovision yes\nextra yes','full-config-load-succeed'],
  ['config yes\nconfig yes\nprovision yes','full-config-load-succeed'],
  ['config yes\nlicense yes\nprovision yes','high-config-load-failed']
 ]){
  const mock=`tmsh(){
   case "$*" in
    '-q show sys version') echo 'Version 17.5.1.6
Build 0.0.25';;
    '-q show sys ready') echo '${fields}';;
    '-q show sys mcp-state') echo 'Running Phase running
Last Configuration Load Status ${status}';;
    *) echo unexpected >&2; return 90;;
   esac
  }`;
  const r=spawnSync('bash',['-s'],{input:mock+'\n'+s,encoding:'utf8'});
  assert.equal(r.status,0);
  assert.equal(r.stdout.trim(),'NOT_READY');
  assert.equal(r.stderr,'');
 }
});

import current from './rc54-live.json' with {type:'json'};
test('current MCPD acceptance never substitutes for observed rollback',()=>{
 assert.deepEqual(current.map(r=>r.modules),['asm,ltm','apm,ltm']);
 for(const row of current){
  assert.equal(row.version,'17.5.1.6');
  assert.equal(row.build,'0.0.25');
  assert.equal(row.checks,6);
  assert.equal(row.outcome,'VALIDATED_ONLY');
  assert.equal(row.unchanged,true);
  assert.equal(row.rollbackVerified,false);
  assert.equal(row.deploymentEnabled,false);
 }
});
test('a mismatched build stops before inspecting or staging configuration',{skip:process.platform!=='linux'},async()=>{
 const script=await platformScript('verify-current');
 const mock=`tmsh(){
  [ "$*" = '-q show sys version' ] || { echo unexpected >&2; return 90; }
  echo 'Version 17.5.1.6
Build 0.0.24'
 }`;
 const r=spawnSync('bash',['-s'],{input:mock+'\n'+script,encoding:'utf8'});
 assert.notEqual(r.status,0);
 assert.equal(r.stdout,'');
 assert.equal(r.stderr,'');
});
