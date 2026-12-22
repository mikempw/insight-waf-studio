import {test} from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {script} from './rc50-journal.mjs';
import {change,undo} from './rc49-service.mjs';

test('rehearsal shell limits target groups and verifies each command against the expected state',()=>{
 assert.throws(()=>script('arbitrary'));
 for(const site of ['s49','s50']){
  const s=script(site);
  if(process.platform==='linux')assert.equal(spawnSync('/bin/bash',['-n'],{input:s}).status,0);
  assert.ok(s.includes("change='"+change+"'"));
  assert.ok(s.includes("undo='"+undo+"'"));
  assert.ok(s.indexOf('batch "$change" && batch "$change" "$undo"')<s.indexOf('echo "PLAN '));
  assert.match(s,/APPLY\)\s+same "\$old" \|\| exit 93/);
  assert.match(s,/INVERSE\)\s+same "\$new" && batch "\$undo" && same "\$new"/);
  assert.match(s,/INSPECT\)\s+current=\$\(snapshot\) && same "\$current"/);
 }
});


import evidence from './rc50-live.json' with {type:'json'};
test('retained VE observations cover lost acknowledgement and recovery on both targets',()=>{
 const {single,pair}=evidence;
 assert.deepEqual(single.map(d=>d.scenario),['normal','failure','disconnect']);
 assert.deepEqual(pair.map(p=>p.fault),[false,true]);
 for(const p of pair){
  assert.deepEqual(p.order,['CANARY_HEALTHY','EXPAND','FOLLOWER_RESTORED','CANARY_RECHECKED','CANARY_RESTORED']);
  assert.equal(p.devices.length,2);
  assert.deepEqual(p.devices.map(d=>d.scenario),['normal',p.fault?'failure':'normal']);
  assert.equal(p.deploymentEnabled,false);
 }
 for(const [d,failure] of [...single.map(d=>[d,d.scenario!=='normal']),...pair.flatMap(p=>p.devices.map(d=>[d,p.fault]))]){
  assert.equal(d.version,'17.5.1.6');
  assert.equal(d.build,'0.0.25');
  assert.equal(d.approval,'fixture-only');
  assert.equal(d.deploymentEnabled,false);
  assert.equal(d.restored,true);
  assert.equal(d.samples.baseline,'A'.repeat(16));
  assert.equal(d.samples.restored,d.samples.baseline);
  assert.equal(d.samples.changed,d.scenario==='disconnect'?undefined:(d.scenario==='failure'?'X':'B').repeat(16));
  assert.deepEqual(d.events,['APPROVED','STARTED','APPLYING','APPLIED',...(d.scenario==='normal'?['PROBED']:[]),'RESTORING','RESTORED',failure?'RECOVERED_FAILURE':'VERIFIED']);
  assert.equal(d.result,failure?'RECOVERED_FAILURE':'REHEARSED');
 }
});
