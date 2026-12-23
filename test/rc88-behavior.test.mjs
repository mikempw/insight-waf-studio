import test from 'node:test';
import assert from 'node:assert/strict';
import {assessBehavior,recordedRemoval} from './rc88-behavior.mjs';
import {cases86} from './rc86-cases.mjs';
import receipts from './rc46-recovery.json' with {type:'json'};

test('the 47 warning pairs retain their exact historical context and separate configuration recovery from traffic',async()=>{
 const {cases,pairs,trafficArchives,deploymentEnabled}=await assessBehavior();
 assert.equal(deploymentEnabled,false);
 assert.equal(trafficArchives.length,10);
 assert.equal(cases.length,69);
 assert.equal(new Set(cases.map(x=>x.sha256)).size,69);
 assert.equal(cases.filter(x=>x.modules!==x.mergeProfile).length,32);
 assert.equal(pairs.length,47);
 assert.ok(cases.every(x=>x.traffic==='NO_EXACT_RECEIPT'));
 assert.deepEqual(cases.filter(x=>!x.recordedRemoval).map(x=>x.index),[0,3,5,14,24]);
 assert.equal(pairs.filter(p=>cases[p.alternative].recordedRemoval).length,18);
 const totals={};
 for(const {original,alternative,task,requiredTest} of pairs){
  const warning=cases[original],fix=cases[alternative];
  assert.equal(warning.recordedRemoval.modules,warning.modules);
  assert.equal(warning.offline.flowStatus,'REVIEW');
  assert.equal(fix.offline.port,warning.offline.port);
  assert.equal(fix.offline.virtual,warning.offline.virtual);
  assert.equal(fix.offline.outcome,warning.offline.outcome);
  assert.ok(requiredTest.length>0);
  if(task==='asm/Policy attachment'){
   assert.equal(fix.offline.outcome,'UNRESOLVED_POLICY');
   assert.equal(fix.offline.enforcement,'UNTESTED');
   assert.equal(fix.offline.flowStatus,'REVIEW');
   assert.equal(fix.offline.outage,null);
  }else{
   assert.equal(fix.offline.outcome,'POOL');
   const rate=task==='ltm/Create virtual server';
   assert.equal(fix.offline.admission,rate?'LIVE_COUNTERS_REQUIRED':'UNTESTED');
   assert.equal(fix.offline.flowStatus,rate?'REVIEW':'PASS');
   for(const x of [warning,fix]){
    assert.deepEqual(x.offline.outage.map(s=>s.eligible.length),[2,1,1,0,2]);
    assert.deepEqual(x.offline.outage[0],x.offline.outage.at(-1));
   }
  }
  totals[task]=(totals[task]??0)+1;
 }
 assert.deepEqual(totals,{'ltm/Pool monitor':2,'ltm/Create pool':9,'ltm/Create virtual server':18,'asm/Policy attachment':18});
});

test('different provisioning, build, declaration, object count or recovery method cannot inherit removal evidence',()=>{
 const inputs=cases86();
 for(const i of [1,35,53]){
  const input=inputs[i];
  const row=receipts.find(([key])=>key.endsWith('/'+input.sha256));
  const [key,method,objects]=row;
  const modules=key.split('/')[2];
  assert.equal(recordedRemoval(input,modules,receipts).objects,objects);
  assert.equal(recordedRemoval(input,modules==='asm,ltm'?'asm,gtm,ltm':'asm,ltm',receipts),null);
  assert.equal(recordedRemoval(input,modules,[[key.replace('0.0.25','0.0.26'),method,objects]]),null);
  assert.throws(()=>recordedRemoval({...input,text:input.text+' '},modules,receipts));
  assert.throws(()=>recordedRemoval(input,modules,[[key,method,objects+1]]));
  assert.throws(()=>recordedRemoval(input,modules,[[key,'transaction',objects]]));
  assert.throws(()=>recordedRemoval(input,modules,[row,row]));
 }
});
