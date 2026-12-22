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
 for(const action of ['enable-sslo','disable-sslo','analytics','boot-v21','v21-probe']){
  const s=await platformScript(action);
  shell(s);
  assert.match(s,action==='v21-probe'?/21\.1\.0 0\.0\.38 nominal Standalone/:/17\.5\.1\.6 0\.0\.25 nominal Standalone/);
  if(action==='analytics')assert.match(s,/echo RESIDUAL/);
  if(action==='boot-v21')assert.match(s,/\$7=="yes"/);
  if(action==='v21-probe')assert.match(s,/interactive_check "\$add" "\$undo"/);
 }
});

test('alternate volume cannot stage with a bad license, partial load or duplicate readiness fields',{skip:process.platform!=='linux'},async()=>{
 const s=await platformScript('v21-probe');
 for(const [fields,status] of [
  ['config no\nlicense no\nprovision no','high-config-load-failed'],
  ['config yes\nlicense no\nprovision yes\nextra yes','full-config-load-succeed'],
  ['config yes\nconfig yes\nprovision yes','full-config-load-succeed'],
  ['config yes\nlicense yes\nprovision yes','high-config-load-failed']
 ]){
  const mock=`tmsh(){
   case "$*" in
    '-q show sys version') echo 'Version 21.1.0
Build 0.0.38';;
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
