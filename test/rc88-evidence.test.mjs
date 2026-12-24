import {spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync,writeFileSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import assert from 'node:assert/strict';
import {request88,response88} from '../scripts/rc88-recheck.mjs';
import {project88} from '../scripts/rc88-evidence.mjs';
import {namespaces88} from './rc88-readback.mjs';
import {singletonReference} from './rc88-singletons.mjs';
import services from './rc63-live.json' with {type:'json'};
import inverses from './rc70-live.json' with {type:'json'};

function sample(){
 const common={result:'OBSERVED',version:'17.5.1.6',build:'0.0.25',status:'HOLD',quarantines:2,unchanged:true,
  historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false,rollbackVerified:false,validationOnly:true};
 const profiles=[{modules:'asm,ltm',reason:'SOFTWARE_UPDATE_STATUS_ONLY'},{modules:'apm,ltm',reason:'RAW_MATCH'}];
 return [{...common,purpose:'prospective-validation',profiles,evidence:'a'.repeat(64),started:100,finished:200,
  suites:[services[0].suite,inverses[0].suite],batches:80,negativeControls:4,exclusiveWriterProven:false,
  serviceRecoveryVerified:false,historicalBaselineMatched:false,scopedBaselineMatched:true},
  {...common,purpose:'readback-and-discard',started:300,finished:400,evidence:'b'.repeat(64),
   listings:profiles.map(({modules})=>({modules,unchanged:true,namespaces:Object.fromEntries(namespaces88.map(k=>[k,'HIDDEN'])),
    settings:{ntp:'MATCH',schedule:'MATCH',sslo:'MATCH',analytics:'MATCH',analyticsStanza:'ABSENT'}})),report:singletonReference()}];
}

test('validate-only projection cannot count a discarded transaction as restoration',()=>{
 const data=project88(...sample(),410);
 assert.equal(data.batches,88);
 assert.equal(data.negativeControls,4);
 for(const key of ['reentryAuthorized','deploymentEnabled','historicalRecoveryVerified','serviceRecoveryVerified','rollbackVerified','exclusiveWriterProven'])
  assert.equal(data[key],false);
 for(const mutate of [
  (a,b)=>b.started=a.finished,(a,b)=>b.evidence=a.evidence,(a,b)=>b.finished=420,
  a=>a.batches--,a=>a.suites.reverse(),a=>a.profiles[0].reason='UNEXPLAINED_DRIFT',
  a=>a.historicalBaselineMatched=true,a=>a.scopedBaselineMatched=false,a=>a.reentryAuthorized=true,
  a=>a.quarantines=0,a=>a.deploymentEnabled=true,a=>a.serviceRecoveryVerified=true,
  (a,b)=>b.listings.reverse(),(a,b)=>b.listings[0].settings.analytics='DIFFERENT',
  (a,b)=>b.listings[0].settings.schedule='UNKNOWN',(a,b)=>b.listings[0].namespaces.extra='READABLE',
  (a,b)=>b.listings[1].namespaces[namespaces88[0]]='OTHER',(a,b)=>b.report=null,
  (a,b)=>b.report.accepted.pop(),(a,b)=>b.report.rollbackVerified=true,(a,b)=>b.report.outcome='APPLIED'
 ]){
  const s=sample();
  mutate(...s);
  assert.throws(()=>project88(...s,410));
 }
 assert.throws(()=>project88(...sample(),3600101));
});

test('attended client speaks only fixed empty-input tools and checks protocol and authority flags',()=>{
 assert.throws(()=>request88('modify'));
 for(const [i,op] of ['pair-rc88','settings-rc88'].entries()){
  const frames=request88(op).trimEnd().split('\n').map(r=>JSON.parse(r));
  assert.deepEqual(frames[3].params.arguments,{});
  const name=frames[3].params.name;
  const result=sample()[i];
  const make=()=>[{protocolVersion:'2025-11-25'},{tools:[{name,inputSchema:{type:'object',properties:{},additionalProperties:false}}]},
   {isError:false,content:[{type:'text',text:JSON.stringify(result)}]}];
  const encode=a=>a.map((r,n)=>JSON.stringify({jsonrpc:'2.0',id:[0,2,3][n],result:r})).join('\n')+'\n';
  assert.deepEqual(response88(op,encode(make())),result);
  for(const alter of [r=>r[2].isError=true,r=>r[1].tools[0].name='other',r=>r[1].tools[0].inputSchema.additionalProperties=true,
   r=>r[2].content[0].text=JSON.stringify({...result,deploymentEnabled:true}),r=>r.reverse()]){
   const fixture=make();alter(fixture);
   assert.throws(()=>response88(op,encode(fixture)));
  }
 }
});

test('published outcomes and all nineteen guides use the same current profile listings',async()=>{
 const {default:live}=await import('./rc88-live.json',{with:{type:'json'}});
 const {default:repeat}=await import('./rc88-repeat.json',{with:{type:'json'}});
 const {repeat88,review88}=await import('../public/readiness.mjs');
 const {default:snapshot}=await import('../public/qualification-data.mjs');
 assert.deepEqual(project88(live.pair,live.settings,Date.parse(live.recordedAt)),live);
 assert.equal(compare88(live,repeat).recordedAt,repeat88);
 assert.deepEqual(review88,{recordedAt:live.recordedAt,batches:live.batches,negativeControls:live.negativeControls,
  profiles:live.pair.profiles,serviceBatches:live.pair.batches,platformBatches:live.settings.report.accepted.length});
 const rows=snapshot.rows.filter(r=>r.readback88);
 assert.equal(rows.length,19);
 const [asm,apm]=live.settings.listings;
 for(const row of rows){
  const family=row.hiddenNamespace??'apm aaa ldap';
  assert.deepEqual(row.readback88,{family,asm:asm.namespaces[family],apm:apm.namespaces[family]});
  assert.equal(row.verdict,'REVIEW');
  assert.equal(row.rollback,0);
 }
 assert.equal(new Set(rows.map(r=>r.readback88.family)).size,14);
 assert.equal(snapshot.rows.filter(r=>r.effectiveControl).length,1);
 assert.equal(snapshot.rows.filter(r=>r.omissionControl).length,2);
 assert.equal(snapshot.rows.filter(r=>r.reviewAction).length,74);
});

test('a malformed private receipt cannot leak raw fields via collector errors',t=>{
 const root=mkdtempSync(join(tmpdir(),'rc88-private-'));
 t.after(()=>rmSync(root,{recursive:true,force:true}));
 writeFileSync(join(root,'result.json'),'private-marker-88',{mode:0o600});
 const result=spawnSync(process.execPath,['scripts/rc88-evidence.mjs',root],{encoding:'utf8'});
 assert.equal(result.status,1);
 assert.equal(result.stdout,'');
 assert.match(result.stderr,/Preserve both holds/);
 assert.doesNotMatch(result.stderr,/private-marker-88/);
});

import {compare88,projectAccess88} from '../scripts/rc88-evidence.mjs';
import {accessReference,accessExtrasReference} from './rc88-access.mjs';

test('repeat evidence requires four distinct observations and the same readback and drift scope',()=>{
 const a=project88(...sample(),410),[pair,settings]=sample();
 for(const r of [pair,settings]){r.started+=500;r.finished+=500}
 pair.evidence='c'.repeat(64);settings.evidence='d'.repeat(64);
 const next=()=>project88(pair,settings,910);
 assert.equal(compare88(a,next()).batchesPerRun,88);
 assert.throws(()=>compare88(a,a));
 assert.throws(()=>compare88(next(),a));
 settings.evidence=a.pair.evidence;
 assert.throws(()=>compare88(a,next()));
 settings.evidence='d'.repeat(64);
 settings.listings[0].settings.analyticsStanza='NONEMPTY';
 assert.throws(()=>compare88(a,next()));
});

test('access collection requires the exact APM suites and positive listings, without recovery credit',()=>{
 const {listings,report,...sampleRecord}=sample()[1];
 const listing=listings[1];
 for(const name of ['apm profile access','apm resource webtop','apm url-filter'])listing.namespaces[name]='READABLE';
 const r={...sampleRecord,purpose:'access-discard',listing,reports:[accessReference(),accessExtrasReference()]};
 assert.equal(projectAccess88(r,405).batches,6);
 assert.equal(projectAccess88(r,405).negativeControls,2);
 for(const change of [v=>v.reports.reverse(),v=>v.reports[0].accepted.pop(),v=>v.quarantines=0,
  v=>v.listing.namespaces['apm url-filter']='UNKNOWN',v=>v.rollbackVerified=true,v=>v.extra=true]){
  const copy=structuredClone(r);change(copy);
  assert.throws(()=>projectAccess88(copy,405));
 }
});

test('the APM receipt distinguishes accepted setup from two default profile errors',async()=>{
 const {default:access}=await import('./rc88-access-live.json',{with:{type:'json'}});
 const {default:repeat}=await import('./rc88-repeat.json',{with:{type:'json'}});
 const {recordedAt,batches,negativeControls,serviceRecoveryVerified,exclusiveWriterProven,...receipt}=access;
 assert.deepEqual(access,projectAccess88(receipt,Date.parse(recordedAt)));
 assert.ok(receipt.started>repeat.settings.finished);
 assert.deepEqual(receipt.listing,repeat.settings.listings[1]);
 assert.deepEqual([batches,negativeControls],[6,2]);
 assert.deepEqual(receipt.reports[1].rejected.map(v=>v.code),['01070295:3','01070295:3']);
});
