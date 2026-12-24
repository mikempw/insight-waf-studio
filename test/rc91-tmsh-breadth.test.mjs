import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {runInNewContext} from 'node:vm';
import {generateIndex} from '../scripts/recorded-batches.mjs';
import {data,editorRows,profileRows,routeRows,recordedBatch} from '../public/recorded-batches.mjs';
import {labBase,pairedLtm,tmshDraft,tmshForecast} from '../public/rc91-tmsh.mjs';
import {compareTmsh} from './rc88-all-tmsh.mjs';
import {batches} from './rc60-prefix.mjs';
import {checkedEditorCases} from './rc80-editor.mjs';
import {profileCases} from './rc81-profiles.mjs';
import {networkCases82} from './rc82-network.mjs';
import {additionCases82} from './rc82-additions.mjs';

function engine(){
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 return async (change,native=false)=>{
  ctx.result=null;
  await ctx.onmessage({data:{mode:7,strict:true,target:'',network:'',base:labBase,change}});
  const tx=structuredClone(ctx.result);
  if(native&&process.platform==='linux'&&process.arch==='x64'){
   const input=JSON.stringify({operation:'verify',mode:'transaction',strict:true,base:labBase,change});
   const cli=spawnSync('offline/bin/linux-x86_64/bigip-offline',['review','-'],{env:{},timeout:5000,input});
   assert.equal(cli.status,{PASS:0,FAIL:1,REVIEW:2}[tx.status]);
   assert.deepEqual(JSON.parse(cli.stdout),tx);
  }
  return tx;
 };
}

const cert=routeRows.find(r=>r.id==='certificate'&&r.kind==='cleanup').commands.join('\n');
const self=editorRows.find(r=>r.id==='self'&&r.kind==='change').commands.join('\n');
const negative=data.negative.join('\n');

test('forecast reproduces paired network, IPv4/6, TLS, service, dependency prefixes and their VLAN control',async()=>{
 const reports=[0,1,2].map(i=>JSON.parse(readFileSync('test/rc88-transactions-live-'+i+'.json')));
 const paired=compareTmsh(reports);
 assert.equal(paired.validationOnly,true);
 assert.deepEqual(paired.profiles.map(r=>r.modules),['asm,ltm','apm,ltm']);
 assert.equal(paired.distinctNegativeControlsPerProfile,1);
 assert.deepEqual(data,generateIndex());
 const other=[...checkedEditorCases(),...profileCases(),...networkCases82(),...additionCases82()];
 assert.deepEqual([...editorRows,...profileRows,...routeRows],other.map(({commands,id,undo})=>
  ({commands,id,kind:undo?'change':'cleanup'})));
 const accepted=new Set([...data.groups.map(g=>g.indexes.map(i=>data.lines[i])),...other.map(r=>r.commands),
  ...batches()].map(lines=>lines.join('\n')));
 assert.equal(accepted.size,127);
 assert.equal([...accepted].filter(s=>recordedBatch(s)).length,120);
 assert.equal(accepted.has(negative),false);
 const run=engine();
 for(const text of [...accepted,negative]){
  assert.equal(pairedLtm(text),null);
  const tx=await run(text,true);
  const rejected=text===negative;
  assert.equal(await tmshForecast(tx,labBase,text),rejected?'REJECTION_RISK':'ACCEPTANCE_POSSIBLE',text);
  assert.equal(tx.native_verified,false);
  if(rejected){
   assert.equal(tx.status,'REVIEW');
   assert.equal(tx.rollback_gate.verified,false);
   assert.ok(tx.findings.some(f=>f.code==='VLAN_BATCH_RECOVERY'&&f.message.includes('01070061')));
  }else assert.equal(tx.status,'PASS');
 }
});

test('historical ASM-LTM failures and corrections remain distinct from paired controls',async()=>{
 const run=engine();
 // The original failures in RC80.md and HANDOFF-RC82.md are observations
 // from one VE. The corrections in the paired suites were accepted by both.
 for(const [original,corrected,code] of [
  [self.replaceAll('qa_client','vlan'),self,'01070088'],
  [cert.replace(' defaults-from /Common/clientssl',''),cert,'01070295']
 ]){
  const tx=await run(original,true);
  assert.ok(tmshDraft(original));
  assert.equal(recordedBatch(original),null);
  assert.equal(tx.rollback_gate.verified,false);
  assert.ok(tx.findings.some(f=>f.message.includes(code)));
  assert.equal(await tmshForecast(tx,labBase,original),'REJECTION_RISK');
  assert.equal(await tmshForecast(tx,labBase,corrected),'UNKNOWN');
  assert.ok(recordedBatch(corrected));
  assert.equal(await tmshForecast(await run(corrected),labBase,corrected),'ACCEPTANCE_POSSIBLE');
 }
});

test('edited batches receive model-only forecasts and no recorded acceptance',async()=>{
 const run=engine();
 for(const original of [negative,cert,profileRows.find(r=>r.id==='listener').commands.join('\n'),
   routeRows.find(r=>r.id==='route').commands.join('\n'),data.groups.at(-1).indexes.map(i=>data.lines[i]).join('\n')]){
  const text=original.replaceAll('qa_','changed_');
  assert.notEqual(text,original);
  assert.ok(tmshDraft(text));
  assert.equal(recordedBatch(text),null);
  const tx=await run(text);
  assert.equal(await tmshForecast(tx,labBase,text),original===negative?'REJECTION_RISK':'ACCEPTANCE_POSSIBLE');
  for(const mutate of [t=>t.steps[0].status='SKIPPED',t=>t.steps[0].object+='x',t=>t.network_objects=1,
    t=>t.target_version='17.5.1',t=>t.change_report.sha256.proposal='changed']){
   const bad=structuredClone(tx);mutate(bad);
   assert.equal(await tmshForecast(bad,labBase,text),'UNKNOWN');
  }
 }
 for(const text of [negative+';quit',negative+'\nsubmit cli transaction',negative+'\n# comment',
   'create net vlan /Common/v\nmodify net vlan /Common/other mtu 1500',
   'create net vlan /Common/v\ndelete net vlan /Common/v\ndelete net vlan /Common/v',
   'create net vlan /Common/v\ncreate sys user /Common/user',null]){
  assert.equal(tmshDraft(text),false);
 }
 for(const text of [negative.replace('tag 3290','field unknown'),cert.replace('default.key','missing.key')]){
  assert.equal(await tmshForecast(await run(text),labBase,text),'UNKNOWN');
 }
});

test('a missing VLAN in a fileless change forecasts risk without claiming a recorded verdict',async()=>{
 const text=self.replace('vlan /Common/qa_client allow-service','vlan /Common/missing allow-service');
 assert.equal(recordedBatch(text),null);
 const run=engine();
 assert.equal(await tmshForecast(await run(text),labBase,text),'REJECTION_RISK');
});

test('deleted objects cannot hide missing dependencies behind a clean final graph',async()=>{
 const run=engine();
 const cleanup=(rows,id)=>rows.find(r=>r.id===id&&r.kind==='cleanup').commands.join('\n');
 for(const [source,before,after] of [
  [cert,'default.key','missing.key'],
  [cleanup(profileRows,'self'),'vlan /Common/qa_edge allow-service','vlan /Common/missing allow-service'],
  [cleanup(profileRows,'listener'),'/Common/qa_tls { context','/Common/missing { context'],
  [cleanup(routeRows,'tls-attach'),'/Common/clientssl { context','/Common/missing { context'],
  [cleanup(editorRows,'create-pool'),'/Common/node:8080','/Common/missing:8080']
 ]){
  const edited=source.replace(before,after);
  assert.notEqual(edited,source);
  assert.equal(tmshDraft(edited),true);
  assert.equal(recordedBatch(edited),null);
  const tx=await run(edited,true);
  assert.equal(await tmshForecast(tx,labBase,edited),'UNKNOWN');
  assert.equal(tx.rollback_gate.verified,false);
 }
});
