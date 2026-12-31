// In-memory journals only. These fixtures do not represent appliance evidence.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import test from 'node:test';
import {vectors} from './module106-survey.mjs';
import {accessVectors} from './access107.mjs';
import {detachedLifecycleScope} from './detached107-lifecycle.mjs';
import {combinedScope} from './module106-grant.mjs';
import {matchesDetachedReceipts,verifyDetachedReceipt} from './detached107-receipt.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const bytes=v=>Buffer.from(JSON.stringify(v));
const trial=hash('synthetic trial');
const slots=['1','2'],families=['app','dos','linked'];
function sample(side='1',family='app',start=10000){
 const step=family+'-lifecycle',key=step+side,scope=detachedLifecycleScope(family);
 const binding={inventory:hash('lab'),pair:[[hash('ve1')],[hash('ve2')]]};
 const references=binding.pair.map(([target],i)=>({target,name:'F5BIGIP'+(i+1),modules:['asm,ltm','apm,ltm'][i],
  boot:hash('boot'+i),config:hash('config'+i),saved:hash('saved'+i),running:hash('running'+i),point:hash('point'+i)}));
 const ref={...references[+side-1],boot:hash('copy boot'+side),point:hash('copy point'+side),
  config:hash('copy config'+side),modules:'apm,asm,ltm',disposableCopy:true};
 const grant={scope:'workflow94',schema:1,issued:start-1,expires:start+900000,disposableCopies:false,
  code:trial,service:'qa_origin/priority/5-15-5',deploymentEnabled:false,binding,references,moduleTrial:ref,
  wizardFixture:combinedScope(side,step,ref,scope)};
 const [,forward,inverse]=family==='linked'?accessVectors().find(([id])=>id==='access-pair'):vectors().find(([id])=>id===family);
 const create=forward.join('\n'),remove=family==='app'?'delete sys application service /Common/qa_app.app/qa_app':inverse.join('\n');
 const result={result:'OBSERVED',status:'RESTORED',family,scope,version:'17.5.1.6',build:'0.0.25',
  modules:'apm,asm,ltm',disposableCopy:true,proposal:hash(create),inverse:hash(remove),
  events:['READY CREATE','READBACK','INVERSE_VALIDATED','READY DELETE','RESTORED'],
  missingDelete:'REJECTED 01020036:3',combined:family==='app'?'REJECTED 01020036:3':'REJECTED 01070295:3',postStateInverse:'CLEAN',cleanup:true,trafficVerified:false,
  productionApproved:false,deploymentEnabled:false};
 const files={
  [key+'-intent']:bytes({at:start,value:{step,side,fixture:grant.wizardFixture,disposableCopy:true}}),
  ...Object.fromEntries([1,2,3,4].map(i=>[key+'-guard-'+i,bytes({at:start+i,value:{family,fixture:scope}})])),
  [key+'-result']:bytes({at:start+5,value:result})
 };
 return {grant,key,files,result,side,family,start};
}
const verify=({grant,side,family,files})=>verifyDetachedReceipt(bytes(grant),side,family,files);
const rejects=fn=>assert.throws(fn,{message:'DETACHED_RECEIPT_UNCONFIRMED'});
function edit(s,suffix,change){
 const name=s.key+'-'+suffix,record=JSON.parse(s.files[name]);
 change(record);
 s.files[name]=bytes(record);
}

test('all six synthetic journals bind exact raw grants and omit original reference details',()=>{
 for(const side of slots)for(const family of families){
  const s=sample(side,family),snapshot=JSON.stringify(s.files);
  assert.deepEqual(verify(s),{slot:+side,disposableCopy:true,grant:hash(bytes(s.grant)),trial,
   started:s.start,finished:s.start+5,managementRestored:true,baselineMatched:true,result:s.result});
  assert.equal(JSON.stringify(s.files),snapshot);
  rejects(()=>verify({...s,side:side==='1'?'2':'1'}));
  rejects(()=>verify({...s,side:+side}));
  rejects(()=>verify({...s,family:family==='app'?'dos':'app'}));
  rejects(()=>verify({...s,family:'other'}));
 }
});

test('the complete transaction and explicit evidence limits are mandatory',()=>{
 for(const family of families){
  const s=sample('2',family),{result:r}=s;
  for(const patch of [
   {result:'VERIFIED'},{status:'FAILED'},{scope:hash('foreign')},{family:'other'},{version:'17.5.1.7'},
   {build:'other'},{modules:'asm,ltm'},{disposableCopy:false},{proposal:r.inverse},{inverse:r.proposal},
   {events:r.events.slice(0,-1)},{events:r.events.toReversed()},{combined:'CLEAN'},{postStateInverse:'FAILED'},
   ...['CLEAN','STAGE','REJECTED 01020036:2','REJECTED 01020036:3 details','REJECTED 01020036:3\n',null]
    .map(missingDelete=>({missingDelete})),
   {combined:family==='app'?'REJECTED 01070295:3':'REJECTED 01020036:3'},
   {cleanup:false},{trafficVerified:true},{productionApproved:true},{deploymentEnabled:true},{extra:true}
  ]){
   const changed={...r,...patch};
   edit(s,'result',o=>{o.value=changed});
   rejects(()=>verify(s));
  }
  for(const key of Object.keys(r)){
   const partial={...r};
   delete partial[key];
   edit(s,'result',o=>{o.value=partial});
   rejects(()=>verify(s));
  }
 }
 rejects(()=>verify({...sample(),family:'constructor'}));
});

test('grant identity and profile, timing and isolation must hold even if the fixture is recomputed',()=>{
 for(const change of [
  g=>g.scope='ha94',g=>g.code='invalid',g=>g.issued+=2,g=>g.expires-=240000,g=>g.expires+=2700000,
  g=>g.binding.pair.pop(),g=>g.deploymentEnabled=true,g=>g.disposableCopies=true,g=>g.cleanup=true,
  g=>g.moduleWorker={},g=>g.platformTrial={},g=>g.moduleTrial.target=g.references[1].target,
  g=>g.moduleTrial.disposableCopy=false,g=>g.moduleTrial.modules='asm,ltm',
  ...['boot','point','config'].map(k=>g=>g.moduleTrial[k]=g.references[0][k])
 ]){
  const s=sample(),g=s.grant;
  change(g);
  g.wizardFixture=combinedScope(s.side,'app-lifecycle',g.moduleTrial,s.result.scope);
  edit(s,'intent',o=>{o.value.fixture=g.wizardFixture});
  rejects(()=>verify(s));
 }
 const s=sample();
 s.grant.moduleTrial.saved=hash('other');
 rejects(()=>verify(s));
});

test('every guard, the intent and a final post-release result are required in order',()=>{
 const base=sample();
 for(const name of Object.keys(base.files)){
  const files={...base.files};
  delete files[name];
  rejects(()=>verify({...base,files}));
 }
 for(const [suffix,change] of [
  ['intent',o=>o.value.side='2'],['intent',o=>o.value.step='dos-lifecycle'],
  ['intent',o=>o.value.fixture=hash('other')],['intent',o=>o.value.disposableCopy=false],
  ['guard-1',o=>o.value.fixture=hash('other')],['guard-2',o=>o.value.family='dos'],
  ['guard-3',o=>o.at--],['guard-4',o=>o.at-=3],['guard-4',o=>o.at+=0.5],
  ['result',o=>o.at=base.grant.expires],['result',o=>o.at=0],['result',o=>o.extra=true]
 ]){
  const s=sample();
  edit(s,suffix,change);
  rejects(()=>verify(s));
 }
 const extra=base.key+'-guard-5';
 base.files[extra]=base.files[base.key+'-guard-4'];
 rejects(()=>verify(base));
});

test('only canonical journal and grant bytes pass and malformed bytes never leak through errors',()=>{
 const s=sample(),name=s.key+'-intent';
 for(const change of [b=>b.toString(),b=>new Uint8Array(b),b=>Buffer.from(b+'\n'),
  b=>Buffer.from(' '+b),b=>Buffer.from('{"secret":"private input"'),b=>Buffer.alloc(70000),
  b=>Buffer.from('{"'+Object.keys(JSON.parse(b))[0]+'":0,'+b.toString().slice(1))]){
  rejects(()=>verifyDetachedReceipt(change(bytes(s.grant)),s.side,s.family,s.files));
  rejects(()=>verify({...s,files:{...s.files,[name]:change(s.files[name])}}));
 }
 const {at,value}=JSON.parse(s.files[name]);
 s.files[name]=bytes({value,at});
 rejects(()=>verify(s));
});

test('linked policy must precede the profile and be removed last',()=>{
 const s=sample('2','linked');
 const [,forward,inverse]=accessVectors().find(([id])=>id==='access-pair');
 for(const [key,commands] of [['proposal',forward],['inverse',inverse]]){
  for(const data of [commands[0],commands.toReversed().join('\n'),commands.join('; '),commands.join('\n')+'\n']){
   edit(s,'result',o=>{o.value={...s.result,[key]:hash(data)}});
   rejects(()=>verify(s));
  }
 }
});

function report(subset=families){
 const trials=slots.flatMap(side=>subset.map(family=>[side,family])).map(([side,family],i)=>{
  const s=sample(side,family,10000+i*100);
  s.grant.code=hash('trial '+side);
  return {...verify(s),source:hash('source '+side).slice(0,40)};
 });
 return {version:'1.07',trials};
}

test('accept any nonempty subset of complete pairs across different controller revisions',()=>{
 for(const subset of [['app'],['dos'],['linked'],['dos','app'],['app','linked'],['linked','dos'],families]){
  const set=report(subset);
  assert.equal(matchesDetachedReceipts(set),true);
  for(const row of set.trials){
   row.source=set.trials[0].source;
   row.trial=set.trials[0].trial;
  }
  assert.equal(matchesDetachedReceipts(set),true);
 }
});

test('reject unmatched families, duplicate slots, mixed grants, altered claims and overlapping time ranges',()=>{
 const set=report();
 for(const change of [
  r=>r.version='1.06',r=>r.source=r.trials[0].source,r=>r.trial=trial,r=>r.productionApproved=true,
  r=>r.trials=[],r=>r.trials.pop(),r=>r.trials.push(r.trials[0]),r=>r.trials.reverse(),r=>r.trials[0].slot=2,
  r=>r.trials.splice(1,2),r=>r.trials.splice(2,4),r=>r.trials[2].source='other',r=>r.trials[3].trial='other',
  r=>r.trials[0].grant=r.trials[5].trial,r=>r.trials[1].grant=r.trials[0].grant,
  r=>r.trials[0].result=r.trials[1].result,r=>r.trials[1].result.trafficVerified=true,
  r=>r.trials[2].result.deploymentEnabled=true,r=>r.trials[4].result.productionApproved=true,
  r=>r.trials[2].managementRestored=false,r=>r.trials[3].baselineMatched=false,r=>r.trials[2].disposableCopy=false,
  r=>r.trials[1].started=r.trials[0].finished,r=>r.trials[2].finished=r.trials[2].started,
  r=>r.trials[5].finished+=2700000,r=>r.trials[1].references=[],r=>r.trials[1].result.missingDelete='CLEAN',
  r=>r.trials[3].result.status='DISCARDED',r=>r.trials[1].result.scope=hash('other')
 ]){
  const changed=structuredClone(set);
  change(changed);
  assert.equal(matchesDetachedReceipts(changed),false,String(change));
 }
 assert.equal(matchesDetachedReceipts(null),false);
});
