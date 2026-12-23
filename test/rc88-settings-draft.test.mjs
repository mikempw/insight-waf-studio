import assert from 'node:assert/strict';
import test from 'node:test';
import {runInNewContext} from 'node:vm';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import data from '../public/qualification-data.mjs';
import {settingsRows,settingsDraft,settingsGuide} from '../public/rc88-settings-draft.mjs';

const rows=data.rows.filter(r=>r.reviewAction==='platform');
const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),worker);
const inspect=async input=>{
 worker.result=null;
 await worker.onmessage({data:input});
 return structuredClone(worker.result);
};
const hash=text=>createHash('sha256').update(text).digest('hex');
const baseFor=item=>rows.find(r=>r.sources[0][1]===item.id).platformExample.base;
function blocked(result){
 assert.equal(result.status,'BLOCKED');
 assert.equal(result.inverse,'');
 assert.equal(result.proposal,'');
 assert.equal(result.rollbackVerified,false);
 assert.equal(result.nativeVerified,false);
 assert.equal(result.deploymentEnabled,false);
 assert.equal(result.eligible,false);
}
test('seven VE setting reviews bind to the exact declarations, module sets and explicit before-values',async()=>{
 assert.equal(rows.length,7);
 assert.equal(settingsRows.length,7);
 const totals={PASS:0,OMIT:0,BLOCKED:0};
 for(const r of rows){
  const item=settingsRows.find(s=>s.id===r.sources[0][1]);
  const {change,base}=r.platformExample;
  assert.deepEqual([item.change,item.modules,item.version,item.build],[change,r.modules,r.version,r.build]);
  assert.equal(hash(change),r.platformExample.sha256);
  assert.match(settingsGuide(item.id),/stays in this tab/);
  const prior=r.baselineControl??r.effectiveControl??r.omissionControl;
  assert.equal(item.prior,prior?prior.original+'\n':null);
  const calls=[];
  const replay=async input=>{
   calls.push(input);
   return inspect(input);
  };
  blocked(await settingsDraft(item.id,base,replay));
  assert.deepEqual(calls,[]);
  const candidate=base+(item.prior??'sys provision sslo { level none }\n');
  const result=await settingsDraft(item.id,candidate,replay);
  totals[result.status]++;
  assert.equal(result.nativeVerified,false);
  assert.equal(result.eligible,false);
  assert.equal(result.deploymentEnabled,false);
  if(!prior){
   blocked(result);
   assert.deepEqual(calls,[]);
   assert.match(result.message,/interrupted/);
   continue;
  }
  const first={mode:1,strict:true,base:candidate,change,network:'',target:item.version};
  assert.equal(result.baseline,hash(candidate));
  if(r.omissionControl){
   assert.equal(result.status,'OMIT');
   assert.equal(result.proposal,'');
   assert.equal(result.inverse,'');
   assert.equal(result.rollbackVerified,false);
   assert.deepEqual(calls,[first]);
  }else{
   assert.equal(result.status,'PASS');
   assert.equal(result.proposal,change);
   assert.equal(result.inverse,prior.undo+'\n');
   assert.equal(result.rollbackVerified,true);
   assert.deepEqual(calls,[first,{...first,mode:9,target:item.version+'\n'+result.inverse}]);
  }
  const omit=await settingsDraft(item.id,base+change,inspect);
  assert.deepEqual([omit.status,omit.rollbackVerified,omit.proposal,omit.inverse],['OMIT',false,'','']);
 }
 assert.deepEqual(totals,{PASS:4,OMIT:2,BLOCKED:1});
});

test('offline NTP generator accepts a single hostname and retains exact baseline bytes',async()=>{
 const item=settingsRows.find(s=>s.kind==='ntp');
 const base='#TMSH-VERSION: 17.5.1.6\r\nsys provision ltm {\r\n    level nominal\r\n}\r\nsys provision asm { level nominal }\r\nsys ntp {\r\n    servers none\r\n}\r\n';
 const opts={server:'ntp-1.lab.invalid'};
 const result=await settingsDraft(item.id,base,inspect,opts);
 assert.equal(result.status,'PASS');
 assert.equal(result.proposal,'sys ntp { servers { ntp-1.lab.invalid } }\n');
 assert.equal(result.inverse,'modify sys ntp servers none\n');
 assert.equal(result.baseline,hash(base));
 assert.equal(result.nativeVerified,false);
 const omitted=await settingsDraft(item.id,baseFor(item)+result.proposal,inspect,opts);
 assert.equal(omitted.status,'OMIT');
 for(const server of ['bad','10.1.2.3','a..b','x.invalid\n','-a.invalid','a-.invalid','A.invalid',
  'a.invalid } }\nsys ntp { servers none','a'.repeat(64)+'.invalid',null,123]){
  blocked(await settingsDraft(item.id,base,inspect,{server}));
 }
});

test('ambiguous, duplicated, missing, unrelated and first-use settings cannot inherit the explicit transition',async()=>{
 const calls=[];
 const capture=data=>{calls.push(data);throw Error('unexpected replay')};
 for(const item of settingsRows){
  const base=baseFor(item),prior=item.prior??'',explicit=base+prior;
  for(const input of [null,'',base,explicit+prior,explicit.replace('asm','apm'),explicit.replace('nominal','none'),
   explicit+'sys provision asm { level nominal }\n',explicit+'ltm node /Common/other { address 192.0.2.1 }\n',
   explicit+'ltm empty { }\n',explicit+'# secret\n',explicit+' '.repeat(16385),
   '#TMSH-VERSION: 17.5.1.5\n'+explicit,base+item.name+' { }\n',base+item.name+' { hidden value }\n']){
   blocked(await settingsDraft(item.id,input,capture));
  }
  if(item.kind!=='ntp')blocked(await settingsDraft(item.id,explicit,capture,{server:'ntp.lab.invalid'}));
  if(!item.prior)blocked(await settingsDraft(item.id,base+item.change,capture));
 }
 blocked(await settingsDraft('unknown','',capture));
 assert.deepEqual(calls,[]);
});

test('generated, supplied and no-change checks reject altered worker evidence and stale input hashes',async()=>{
 const item=settingsRows.find(s=>s.kind==='ntp'),base=baseFor(item)+item.prior;
 for(const [mode,mutate] of [
  [1,r=>r.strict=false],[1,r=>r.target_version='17.5.1.5'],[1,r=>r.network_objects=1],
  [1,r=>r.native_verified=true],[1,r=>r.change_report.sha256.baseline=hash('changed')],
  [1,r=>r.change_report.sha256.proposal=hash('changed')],[1,r=>r.change_report.sha256.rollback=hash('changed')],
  [1,r=>r.changes[0].object='sys other'],[1,r=>r.generated_rollback.script+='modify sys ntp servers none\n'],
  [1,r=>r.change_report.decision='BLOCK'],[1,r=>r.rollback_gate.verified=false],
  [9,r=>r.manual_rollback.steps[0].status='SKIPPED'],[9,r=>r.manual_rollback.matches_baseline=false],
  [9,r=>r.manual_rollback.residual_objects.push('sys ntp')],[9,r=>r.change_report.rollback.gate.source='generated'],
  [9,r=>r.change_report.sha256.rollback=null],[9,r=>r.generated_rollback.status='FAIL']
 ]){
  blocked(await settingsDraft(item.id,base,async data=>{
   const tx=await inspect(data);
   if(data.mode===mode)mutate(tx);
   return tx;
  }));
 }
 for(const mutate of [r=>r.change_report.net_changes=1,r=>r.changes[0].action='update',
  r=>r.generated_rollback.script='unexpected',r=>r.rollback_gate.verified=true]){
  blocked(await settingsDraft(item.id,baseFor(item)+item.change,async data=>{
   const tx=await inspect(data);
   mutate(tx);
   return tx;
  }));
 }
 blocked(await settingsDraft(item.id,base,async()=>{throw Error('unavailable')}));
});
