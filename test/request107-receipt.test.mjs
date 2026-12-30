// All journal inputs, timestamps and capture identities are synthetic.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {verifyRequestReceipt,matchesRequestReceipts} from './request107-receipt.mjs';
import {requestCopyScope} from './module106-grant.mjs';
import {detachedLifecycleScope} from './detached107-lifecycle.mjs';
import {requestCases} from './request107.mjs';

const hash=v=>createHash('sha256').update(v).digest('hex');
const bytes=v=>Buffer.from(JSON.stringify(v));
const source=hash('test source').slice(0,40),code=hash('synthetic controller');
const declarations=Object.fromEntries(requestCases());
const family='request';
function sample(side='1',started=10000){
 const slot=Number(side),step=family+'-lifecycle',key=step+side,scope=detachedLifecycleScope(family);
 const references=['asm,ltm','apm,ltm'].map((modules,i)=>({
  name:'F5BIGIP'+(i+1),modules,target:hash('target'+i),boot:hash('boot'+i),saved:hash('saved'+i),
  running:hash('running'+i),config:hash('config'+i),point:hash('point'+i)
 }));
 const pair=references.map((r,i)=>[r.target,hash('scope'+i)]).reverse();
 const binding={pair,inventory:hash('inventory'),journalDigest:hash('journal')};
 const moduleTrial={...references[slot-1],modules:'apm,ltm',saved:slot===2?references[1].saved:hash('copy saved'+side),disposableCopy:true,config:hash('copy config'+side),
  boot:hash('copy boot'+side),point:hash('copy point'+side),running:hash('copy running'+side)};
 const grant={scope:'workflow94',schema:1,issued:started-100,expires:started+1200000,disposableCopies:false,
  service:'qa_origin/priority/5-15-5',deploymentEnabled:false,code,binding,references,moduleTrial,
  wizardFixture:requestCopyScope(side,step,moduleTrial,scope)};
 const result={result:'OBSERVED',status:'RESTORED',family,scope,version:'17.5.1.6',build:'0.0.25',
  modules:moduleTrial.modules,disposableCopy:true,proposal:hash(declarations['request-reject']),inverse:hash('delete apm policy access-policy /Common/qa_request\ndelete apm policy policy-item /Common/qa_request_start\ndelete apm policy policy-item /Common/qa_request_reject\ndelete apm policy agent ending-reject /Common/qa_request_reject_ag'),
  events:['READY CREATE','READBACK','INVERSE_VALIDATED','READY DELETE','RESTORED'],
  missingDelete:'REJECTED 01020036:3',missingObjects:Array(4).fill('REJECTED 01020036:3'),missingAgent:'REJECTED 01020036:3',sessionVerified:false,attached:false,
  combined:'MERGE_ONLY',postStateInverse:'CLEAN',cleanup:true,
  trafficVerified:false,productionApproved:false,deploymentEnabled:false};
 const guards=[1,2,3,4].map(i=>started+i*5000),finished=started+25000;
 const proof={source,closure:bytes(grant),before:{...moduleTrial},after:{...moduleTrial}};
 const files={
  [key+'-intent']:bytes({at:started,value:{step,side,fixture:grant.wizardFixture,disposableCopy:true}}),
  ...Object.fromEntries(guards.map((at,i)=>[key+'-guard-'+(i+1),bytes({at,value:{family,fixture:scope}})])),
  [key+'-result']:bytes({at:finished,value:result})
 };
 return {grant,side,family,files,proof,result,key,started,guards,finished};
}
const verify=s=>verifyRequestReceipt(bytes(s.grant),s.side,s.family,s.files,s.proof);
const rejects=s=>assert.throws(()=>verify(s),{message:'REQUEST_RECEIPT_UNCONFIRMED'});
function edit(s,suffix,mutate){
 const key=s.key+'-'+suffix,entry=JSON.parse(s.files[key]);
 mutate(entry);
 s.files[key]=bytes(entry);
}
for(const side of ['1','2']){
 test(family+' on slot '+side+' exports only the pinned declaration and recovery evidence',()=>{
  const s=sample(side);
  const {started,guards,finished,result}=s;
  const row=verify(s);
  assert.deepEqual(row,{source,slot:Number(side),disposableCopy:true,grant:hash(bytes(s.grant)),trial:code,
   started,guards,finished,grantClosed:true,managementRestored:true,baselineMatched:true,result});
  assert.equal(s.grant.moduleTrial.saved===s.grant.references[Number(side)-1].saved,side==='2');
  for(const field of ['target','boot','point','running','saved','config'])
   assert.ok(!JSON.stringify(row).includes(s.grant.moduleTrial[field]));
  rejects({...s,side:Number(side)});
  rejects({...s,family:'constructor'});
  rejects({...s,side:side==='1'?'2':'1'});
  rejects({...s,family:'lsn'});
  for(const patch of [{scope:hash('other')},{modules:'apm,asm,ltm'},{proposal:hash(declarations['request-type'])},
   {proposal:hash(declarations['request-reject'].trimEnd())},{inverse:hash('delete apm policy access-policy all')},
   {inverse:hash('delete apm policy policy-item /Common/qa_request_start\ndelete apm policy access-policy /Common/qa_request')},
   {events:result.events.toReversed()},{events:result.events.filter(e=>e!=='READBACK')},
   {combined:'CLEAN'},{postStateInverse:'INCONCLUSIVE'},{status:'DISCARDED'},{missingDelete:'STAGE'},{missingObjects:['REJECTED 01020036:3']},{missingObjects:Array(4).fill('CLEAN')},
   {missingAgent:'INCONCLUSIVE'},{sessionVerified:true},{attached:true},
   {missingDelete:'REJECTED 01020036:3 text'},{missingDelete:'CLEAN'},{cleanup:false},
   {trafficVerified:true},{productionApproved:true},{deploymentEnabled:true},{extra:true}]){
   edit(s,'result',entry=>{entry.value={...result,...patch}});
   rejects(s);
  }
 });
}

test('closure must match compact grant bytes, and both independent captures must match the copy',()=>{
 for(const change of [
  p=>delete p.closure,p=>p.closure=Buffer.alloc(0),p=>p.closure=Buffer.concat([p.closure,Buffer.from('\n')]),
  p=>p.closure=p.closure.toString(),p=>p.before=p.after,p=>p.extra=true,p=>p.source=code,
  ...['before','after'].flatMap(k=>['target','modules','name','running','saved','boot','point','config','disposableCopy']
    .map(field=>p=>{p[k][field]=hash('drift')}))
 ]){
  const s=sample();
  change(s.proof);
  rejects(s);
 }
 const s=sample(),raw=bytes(s.grant);
 assert.throws(()=>verifyRequestReceipt(raw,s.side,s.family,s.files,{...s.proof,closure:raw}));
 for(const bad of [Buffer.from(raw+'\n'),Buffer.from('{"extra":1,'+raw.toString().slice(1)),
  Buffer.from('{"secret":"do not include in error text"'),Buffer.alloc(65536)]){
  assert.throws(()=>verifyRequestReceipt(bad,s.side,s.family,s.files,{...s.proof,closure:Buffer.from(bad)}),
   {message:'REQUEST_RECEIPT_UNCONFIRMED'});
 }
});

test('recomputing the fixture cannot authorize an altered grant or a non-copy target',()=>{
 for(const mutate of [
  g=>g.scope='other',g=>g.issued+=200,g=>g.expires-=540000,g=>g.expires+=2000000,
  g=>g.binding.pair.pop(),g=>g.binding.journalDigest='other',g=>g.binding.pair[1][1]=g.binding.pair[0][1],
  g=>g.code='other',g=>g.moduleWorker={},g=>g.deploymentEnabled=true,g=>g.disposableCopies=true,
  g=>g.moduleTrial.target=g.references[0].target,g=>g.moduleTrial.modules='asm,ltm',g=>g.moduleTrial.modules='gtm,lc,ltm,pem',g=>g.moduleTrial.disposableCopy=false,
  ...['boot','config','point'].map(key=>g=>g.moduleTrial[key]=g.references[1][key])
 ]){
  const s=sample('2'),g=s.grant;
  mutate(g);
  if(g.moduleTrial.disposableCopy===false||g.moduleTrial.modules!=='apm,ltm'){
   assert.throws(()=>requestCopyScope(s.side,'request-lifecycle',g.moduleTrial,s.result.scope));
  }else g.wizardFixture=requestCopyScope(s.side,'request-lifecycle',g.moduleTrial,s.result.scope);
  edit(s,'intent',e=>e.value.fixture=g.wizardFixture);
  s.proof={source,closure:bytes(g),before:{...g.moduleTrial},after:{...g.moduleTrial}};
  rejects(s);
 }
});

test('require intent, four ordered guards and a final post-release result with no extra frames',()=>{
 const s=sample();
 for(const name of Object.keys(s.files)){
  const files={...s.files};
  delete files[name];
  rejects({...s,files});
  rejects({...s,files:{...s.files,[name]:Buffer.from(s.files[name]+'\n')}});
 }
 rejects({...s,files:{...s.files,extra:bytes({})}});
 for(const [suffix,fn] of [
  ['intent',e=>e.value.fixture=code],['intent',e=>e.value.step='routing-provision'],
  ['guard-1',e=>e.value.fixture=code],['guard-2',e=>e.value.family='napt'],
  ['guard-3',e=>e.at=s.guards[1]],['guard-4',e=>e.at=s.finished-1],
  ['result',e=>e.at=s.grant.expires],['result',e=>e.at=s.guards[3]]
 ]){
  const changed=sample();
  edit(changed,suffix,fn);
  rejects(changed);
 }
});

test('a survey or another lifecycle cannot authorize a detached request graph',()=>{
 for(const step of ['request-survey','linked-lifecycle']){
  const s=sample('2'),g=s.grant;
  assert.throws(()=>requestCopyScope(s.side,step,g.moduleTrial,s.result.scope));
  g.wizardFixture=hash(step);
  edit(s,'intent',e=>e.value.fixture=g.wizardFixture);
  s.proof.closure=bytes(g);
  rejects(s);
 }
 const s=sample();
 const original=s.grant.references[0];
 rejects({...s,proof:{...s.proof,before:original,after:{...original}}});
});

test('two matching snapshots cannot certify drift from the assigned copy or borrow the other slot',()=>{
 const first=sample(),second=sample('2');
 for(const ref of [second.proof.before,{...first.proof.before,modules:'asm,gtm,lc,ltm'},
  {...first.proof.before,saved:hash('changed')},{...first.proof.before,running:hash('changed')}]){
  rejects({...first,proof:{...first.proof,before:{...ref},after:{...ref}}});
 }
 rejects({...first,proof:{...first.proof,closure:second.proof.closure}});
 rejects({...first,proof:{...first.proof,after:second.proof.after}});
 const files={...first.files,[first.key+'-intent']:second.files[second.key+'-intent']};
 rejects({...first,files});
});

test('published summaries require independent, complete and chronological APM request copy trials',()=>{
 const report={version:'1.07',trials:[verify(sample('1')),verify(sample('2',40000))]};
 assert.equal(matchesRequestReceipts(report),true);
 assert.equal(matchesRequestReceipts(null),false);
 for(const mutate of [
  r=>r.version='1.08',r=>r.extra=true,r=>r.trials.pop(),r=>r.trials.reverse(),r=>r.trials.push(...r.trials),
  r=>r.trials[0].source='other',r=>r.trials[0].grant=r.trials[1].grant,r=>r.trials[0].trial=r.trials[1].grant,
  r=>r.trials[0].started=0,r=>r.trials[1].started=r.trials[0].finished,r=>r.trials[0].guards.pop(),
  r=>r.trials[0].guards.reverse(),r=>r.trials[1].grantClosed=false,r=>r.trials[0].baselineMatched=false,
  r=>r.trials[1].managementRestored=false,r=>r.trials[0].result.deploymentEnabled=true,
  r=>r.trials[1].result.proposal=hash(declarations['request-type']),r=>r.trials[0].private='unexpected',
  r=>r.trials[1].slot=1,r=>r.trials[0].result.modules='asm,ltm',r=>r.trials[0].result.family='lsn',
  r=>r.trials[1].result.scope=code,r=>r.trials[1].result.trafficVerified=true
 ]){
  const changed=structuredClone(report);
  mutate(changed);
  assert.equal(matchesRequestReceipts(changed),false,String(mutate));
 }
});
