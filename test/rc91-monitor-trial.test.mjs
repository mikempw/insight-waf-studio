import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';
import {monitorScript,checkMonitorReceipt} from './rc91-protocol-trial.mjs';
import {monitorVectors} from './rc91-monitor-vectors.mjs';

import {timedMonitorCleanup,timedMonitorDraft} from '../public/rc91-tmsh.mjs';

test('service comparisons require the observed parent, priority, protocol and reverse order',async()=>{
 const rows=await monitorVectors();
 for(const family of ['http','tcp']){
  const [draft,remove]=rows.filter(row=>row.commands[0].startsWith('create ltm monitor '+family+' '));
  const create=draft.commands.join('\n'),cleanup=remove.commands.join('\n');
  assert.equal(timedMonitorDraft(create),true);
  assert.equal(timedMonitorCleanup(cleanup),true);
  for(const invalid of [cleanup.replace('defaults-from /Common/'+family,'defaults-from /Common/custom'),
    cleanup.replace('priority-group 5','priority-group 4'),cleanup.replace('ip-protocol tcp','ip-protocol udp'),
    cleanup.replace('timeout 5','timeout 51'),cleanup+' extra',cleanup.split('\n').slice(1).join('\n')]){
   assert.notEqual(invalid,cleanup);
   assert.equal(timedMonitorCleanup(invalid),false);
  }
 }
});

const sha=s=>createHash('sha256').update(s).digest('hex');
const pins={monitorwarn:'30b641f40936b76108ea7473b325d14f7a9da0b6a8b03e2f83dc81a00966cec8',
 monitorfix:'39f093760a9a814e5320b77b4680cb28741daf426c8cfb5be59243ea1ec6a6bc'};

test('only fixed monitor services and their own inverse can reach the paired discard transport',async()=>{
 await assert.rejects(monitorVectors([]));
 await assert.rejects(monitorScript('monitorwarn',[]));
 await assert.rejects(monitorScript('monitor'));
 assert.throws(()=>request88('monitorwarn-rc91-commit'));
 const all=await monitorVectors();
 assert.equal(new Set(all.map(v=>JSON.stringify(v.commands))).size,62);
 for(const [key,pin] of Object.entries(pins)){
  const script=await monitorScript(key);
  assert.equal(sha(script),pin);
  if(process.platform==='linux')assert.equal(spawnSync('bash',['-n'],{input:script}).status,0);
  assert.equal(isInspection(key+'91'),true);
  assert.equal(isInspection(key+'91-commit'),false);
  const tool='bigip_lab_'+key+'_rc91';
  const scope=key+'-rc91';
  const lines=request88(scope).trim().split('\n');
  assert.deepEqual(JSON.parse(lines.at(-1)).params,{name:tool,arguments:{}});
  const rpc=spawnSync(process.execPath,['test/ve-protocol.mjs','root','192.0.2.1','/private/mock',scope+'@192.0.2.1'],
   {input:lines.slice(0,3).join('\n')+'\n',encoding:'utf8'});
  assert.equal(rpc.status,0);
  const tools=JSON.parse(rpc.stdout.trim().split('\n').at(-1)).result.tools;
  assert.equal(tools.length,1);
  assert.equal(tools[0].name,tool);
  assert.deepEqual(tools[0].inputSchema,{type:'object',properties:{},additionalProperties:false});
  assert.deepEqual(script.match(/submit cli transaction[^']*/g),['submit cli transaction validate-only']);
  assert.doesNotMatch(script,/save sys|load sys|commit cli/);
  assert.match(script,/send_line 'delete cli transaction'/);
  assert.ok(script.includes('/(qa|vx|shopwest|health91|inspect91)_/ { used=1 }'));
  const selected=all.filter(r=>r.id.includes('-corrected')===(key==='monitorfix'));
  assert.deepEqual(script.split('\n').filter(line=>line.startsWith('trial ')),
   selected.map(({id,commands})=>'trial '+id+' '+commands.map(c=>"'"+c+"'").join(' ')));
  for(let i=0;i<selected.length;i+=2){
   const create=selected[i].commands,remove=selected[i+1].commands;
   const undo=create.map(c=>{
    const m=/^create (ltm (?:node|pool|virtual|monitor (?:https?|tcp)) \/Common\/[a-z0-9_]+) [a-zA-Z0-9._:/{} -]+$/.exec(c);
    assert.ok(m);
    return 'delete '+m[1];
   }).reverse();
   assert.deepEqual(remove,[...create,...undo]);
  }
  await assert.rejects(checkMonitorReceipt(key,{reports:[]}));
 }
});
