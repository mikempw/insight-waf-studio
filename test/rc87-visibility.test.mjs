import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {visibilityControls} from './rc87-visibility.mjs';
import {selectCases} from './ve-corpus.mjs';
import {attachRecovery} from './rc46-evidence.mjs';
import hidden from './rc46-hidden.json' with {type:'json'};
import observations from './rc46-recovery.json' with {type:'json'};

function setup(){
 const cases=new Map(),inputs=new Map();
 const fixtures=[...selectCases(false),...selectCases('rc41-primary'),...selectCases('access')];
 const receipts=[];
 function add(id,text,pass,objects){
  const [version,build,modules]=id.split('/');
  inputs.set(id,text);
  cases.set(id,{version,build,modules,status:'ACCEPTED',verdict:pass?'PASS':'REVIEW',rollback:Number(pass),
   sources:[['test','sample #'+cases.size]],guidance:[],checkpoint:{prefixes:objects}});
 }
 for(const [id,kind] of hidden){
  const digest=id.split('/')[3];
  const {text}=fixtures.find(f=>f.sha256===digest);
  const receipt=observations.find(([key,method])=>method==='live'&&key.endsWith('/'+digest));
  add(id,text,false,receipt?.[2]??1);
  if(receipt){
   receipts.push(receipt);
   add(receipt[0],text,kind!=='apm aaa ldap',receipt[2]);
  }
 }
 attachRecovery(cases,inputs,receipts,hidden);
 const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),worker);
 return {cases,inputs,worker};
}

test('17 unreadable cases stay held while 16 non-template provisioned controls replay',async()=>{
 const {cases,inputs,worker}=setup();
 await visibilityControls(cases,inputs,worker);
 const controls=new Set();
 for(const [id,kind] of hidden){
  const item=cases.get(id);
  assert.equal(item.verdict,'REVIEW');
  assert.equal(item.rollback,0);
  assert.equal(item.nativeRecovery,undefined);
  const control=item.recoveryControl;
  assert.notEqual(control.modules,item.modules);
  if(kind==='apm aaa ldap'){
   assert.equal(control.modeledRollback,undefined);
   assert.equal(control.undo,undefined);
   continue;
  }
  assert.equal(control.modeledRollback,true);
  assert.match(control.undo,/^delete /);
  assert.doesNotMatch(control.undo,/password|@EPHEMERAL@/i);
  controls.add(control.reference);
  if(kind==='apm url-filter'){
   assert.equal(control.modules,'apm,asm,ltm,swg');
   assert.equal(control.undo,'delete apm url-filter /Common/qa_filter\n');
  }
 }
 assert.equal(controls.size,15);
});

test('mismatched input, provisioning or recovery evidence prevents publication',async()=>{
 const {cases,inputs,worker}=setup();
 const id=hidden[0][0];
 for(const mutate of [
  item=>item.recoveryControl.modules=item.modules,
  item=>item.recoveryControl.reference='other',
  item=>item.nativeRecovery={method:'live',objects:1},
  item=>item.rollback=1,
  item=>item.build='different'
 ]){
  const changed=structuredClone(cases);
  mutate(changed.get(id));
  await assert.rejects(visibilityControls(changed,inputs,worker));
  assert.ok([...changed.values()].every(c=>!c.recoveryControl?.modeledRollback));
 }
 const altered=new Map(inputs);
 altered.set(id,inputs.get(id)+'\n');
 await assert.rejects(visibilityControls(cases,altered,worker));
});

test('a contradictory provisioning header cannot be ignored as an unrelated namespace',async()=>{
 const {inputs,worker}=setup();
 const [id]=hidden.find(([,kind])=>kind==='apm url-filter');
 const base=['apm','asm','ltm','swg'].map(m=>'sys provision '+m+' { level nominal }\n').join('');
 for(const suffix of ['sys provision apm extra { level none }','sys provision "apm" { level none }']){
  await worker.onmessage({data:{mode:1,strict:true,base:base+suffix,network:'',change:inputs.get(id),target:'17.5.1.6'}});
  assert.notEqual(worker.result.status,'PASS');
  assert.notEqual(worker.result.rollback_gate?.verified,true);
 }
});
