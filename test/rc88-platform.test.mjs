import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {platformFollowups} from './rc88-platform.mjs';
import {platform} from './rc40-platform.mjs';
import {attachPlatform} from './rc47-evidence.mjs';
import observations from './rc46-recovery.json' with {type:'json'};

function setup(){
 const cases=new Map(),inputs=new Map();
 for(const [id,method,objects] of observations){
  const [version,build,modules,sha]=id.split('/');
  const fixture=platform.find(f=>f.sha256===sha);
  if(!fixture||!['analytics','ntp','sslo','schedule'].includes(fixture.module))continue;
  cases.set(id,{version,build,modules,status:'ACCEPTED',verdict:'REVIEW',rollback:0,
   reviewAction:'platform',nativeRecovery:{method,objects}});
  inputs.set(id,fixture.text);
 }
 attachPlatform(cases);
 const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),worker);
 return {worker,cases,inputs};
}

test('analytics uses explicit effective settings and nominal SSLO has no inverse',async()=>{
 const {cases,inputs,worker}=setup();
 await platformFollowups(cases,inputs,worker);
 let active=0,omitted=0;
 for(const [id,row] of cases){
  assert.equal(row.verdict,'REVIEW');
  assert.equal(row.rollback,0);
  if(row.effectiveControl){
   active++;
   assert.ok(inputs.get(id).startsWith('analytics global-settings '));
   assert.deepEqual(row.effectiveControl,{
    original:'analytics global-settings { offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0 }',
    undo:'modify analytics global-settings offbox-protocol none offbox-tcp-addresses none offbox-tcp-port 0'});
  }
  if(row.omissionControl){
   omitted++;
   assert.equal(row.nativeRecovery.method,'unchanged');
   assert.deepEqual(row.omissionControl,{original:'sys provision sslo { level nominal }'});
  }
  if(row.platformExercise.outcome==='residue'&&inputs.get(id).startsWith('sys provision')){
   assert.equal(row.effectiveControl,undefined);
   assert.equal(row.omissionControl,undefined);
  }
 }
 assert.deepEqual([active,omitted],[1,2]);
});

test('different inputs, conflicting records or unproven rollback cannot publish any control',async()=>{
 for(const cause of ['input','context','method','outcome','modified','native','replay','inverse','residue']){
  const {cases,inputs,worker}=setup();
  const [key,item]=[...cases].find(([,row])=>row.modules==='asm,ltm,sslo');
  if(cause==='input')inputs.set(key,inputs.get(key)+' ');
  if(cause==='context')item.modules='asm,ltm';
  if(cause==='method')item.nativeRecovery.method='transaction';
  if(cause==='outcome')item.platformExercise.outcome='residue';
  const execute=worker.onmessage;
  worker.onmessage=async request=>{
   await execute(request);
   const r=worker.result;
   if(cause==='native')r.native_verified=true;
   if(cause==='modified'&&r.changes[0]?.action==='unchanged')r.changes[0].action='update';
   if(cause==='replay'&&r.manual_rollback)r.manual_rollback.matches_baseline=false;
   if(cause==='inverse'&&r.generated_rollback.script)r.generated_rollback.script='modify sys provision sslo level none';
   if(cause==='residue'&&r.findings.some(f=>f.code==='FIRST_USE_RESIDUE'))r.rollback_gate.verified=true;
  };
  await assert.rejects(platformFollowups(cases,inputs,worker),undefined,cause);
  assert.ok([...cases.values()].every(r=>!r.omissionControl&&!r.effectiveControl));
 }
});
