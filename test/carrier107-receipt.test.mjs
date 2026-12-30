// All journal inputs, timestamps and capture identities are synthetic.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {verifyCarrierReceipt,matchesCarrierReceipts} from './carrier107-receipt.mjs';
import {carrierScope} from './module106-grant.mjs';
import {detachedLifecycleScope} from './detached107-lifecycle.mjs';
import {remedyCases} from './remedy107.mjs';

const hash=v=>createHash('sha256').update(v).digest('hex');
const bytes=v=>Buffer.from(JSON.stringify(v));
const source=hash('test source').slice(0,40),code=hash('synthetic controller');
const declarations=Object.fromEntries(remedyCases().declarations);
const pairs=[['lsn','lsn-merge'],['napt','napt-original']];
function sample(side='1',family='lsn',started=10000){
 const slot=Number(side),step=family+'-lifecycle',key=step+side,scope=detachedLifecycleScope(family);
 const [,id]=pairs.find(([name])=>name===family);
 const references=['asm,ltm','apm,ltm'].map((modules,i)=>({
  name:'F5BIGIP'+(i+1),modules,target:hash('target'+i),boot:hash('boot'+i),saved:hash('saved'+i),
  running:hash('running'+i),config:hash('config'+i),point:hash('point'+i)
 }));
 const pair=references.map((r,i)=>[r.target,hash('scope'+i)]).reverse();
 const binding={pair,inventory:hash('inventory'),journalDigest:hash('journal')};
 const moduleTrial={...references[slot-1],modules:'cgnat,ltm',saved:hash('copy saved'+side),disposableCopy:true,config:hash('copy config'+side),
  boot:hash('copy boot'+side),point:hash('copy point'+side),running:hash('copy running'+side)};
 const grant={scope:'workflow94',schema:1,issued:started-100,expires:started+1200000,disposableCopies:false,
  service:'qa_origin/priority/5-15-5',deploymentEnabled:false,code,binding,references,moduleTrial,
  wizardFixture:carrierScope(side,step,moduleTrial,scope)};
 const result={result:'OBSERVED',status:'RESTORED',family,scope,version:'17.5.1.6',build:'0.0.25',
  modules:moduleTrial.modules,disposableCopy:true,proposal:hash(declarations[id]),inverse:hash('delete ltm lsn-pool /Common/qa_lsn'),
  events:['READY CREATE','READBACK','INVERSE_VALIDATED','READY DELETE','RESTORED'],
  missingDelete:'REJECTED 01020036:3',combined:'MERGE_ONLY',postStateInverse:'CLEAN',cleanup:true,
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
const verify=s=>verifyCarrierReceipt(bytes(s.grant),s.side,s.family,s.files,s.proof);
const rejects=s=>assert.throws(()=>verify(s),{message:'CARRIER_RECEIPT_UNCONFIRMED'});
function edit(s,suffix,mutate){
 const key=s.key+'-'+suffix,entry=JSON.parse(s.files[key]);
 mutate(entry);
 s.files[key]=bytes(entry);
}
for(const side of ['1','2'])for(const [family] of pairs){
 test(family+' on slot '+side+' exports only the pinned declaration and recovery evidence',()=>{
  const s=sample(side,family);
  const {started,guards,finished,result}=s;
  const row=verify(s);
  assert.deepEqual(row,{source,slot:Number(side),disposableCopy:true,grant:hash(bytes(s.grant)),trial:code,
   started,guards,finished,grantClosed:true,managementRestored:true,baselineMatched:true,result});
  assert.notEqual(s.grant.moduleTrial.saved,s.grant.references[Number(side)-1].saved);
  for(const field of ['target','boot','point','running','saved','config'])
   assert.ok(!JSON.stringify(row).includes(s.grant.moduleTrial[field]));
  rejects({...s,side:Number(side)});
  rejects({...s,family:'constructor'});
  rejects({...s,side:side==='1'?'2':'1'});
  rejects({...s,family:family==='lsn'?'napt':'lsn'});
  for(const patch of [{scope:hash('other')},{modules:'apm,asm,ltm'},{proposal:hash(declarations[family==='lsn'?'napt-original':'lsn-merge'])},
   {proposal:hash(declarations['napt-range'])},{inverse:hash('delete ltm lsn-pool all')},
   {events:result.events.toReversed()},{events:result.events.filter(e=>e!=='READBACK')},
   {combined:'CLEAN'},{postStateInverse:'INCONCLUSIVE'},{status:'DISCARDED'},{missingDelete:'STAGE'},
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
 assert.throws(()=>verifyCarrierReceipt(raw,s.side,s.family,s.files,{...s.proof,closure:raw}));
 for(const bad of [Buffer.from(raw+'\n'),Buffer.from('{"extra":1,'+raw.toString().slice(1)),
  Buffer.from('{"secret":"do not include in error text"'),Buffer.alloc(65536)]){
  assert.throws(()=>verifyCarrierReceipt(bad,s.side,s.family,s.files,{...s.proof,closure:Buffer.from(bad)}),
   {message:'CARRIER_RECEIPT_UNCONFIRMED'});
 }
});

test('recomputing the fixture cannot authorize an altered grant or a non-copy target',()=>{
 for(const mutate of [
  g=>g.scope='other',g=>g.issued+=200,g=>g.expires-=540000,g=>g.expires+=2000000,
  g=>g.binding.pair.pop(),g=>g.binding.journalDigest='other',g=>g.binding.pair[1][1]=g.binding.pair[0][1],
  g=>g.code='other',g=>g.moduleWorker={},g=>g.deploymentEnabled=true,g=>g.disposableCopies=true,
  g=>g.moduleTrial.target=g.references[0].target,g=>g.moduleTrial.modules='apm,ltm',g=>g.moduleTrial.modules='cgnat,ltm,pem',g=>g.moduleTrial.disposableCopy=false,
  ...['boot','config','point'].map(key=>g=>g.moduleTrial[key]=g.references[1][key])
 ]){
  const s=sample('2','napt'),g=s.grant;
  mutate(g);
  g.wizardFixture=carrierScope(s.side,'napt-lifecycle',g.moduleTrial,s.result.scope);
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
  ['intent',e=>e.value.fixture=code],['intent',e=>e.value.step='carrier-provision'],
  ['guard-1',e=>e.value.fixture=code],['guard-2',e=>e.value.family='napt'],
  ['guard-3',e=>e.at=s.guards[1]],['guard-4',e=>e.at=s.finished-1],
  ['result',e=>e.at=s.grant.expires],['result',e=>e.at=s.guards[3]]
 ]){
  const changed=sample();
  edit(changed,suffix,fn);
  rejects(changed);
 }
});

test('only complete, distinct, chronological slot pairs may be published',()=>{
 const trials=['1','2'].flatMap((side,i)=>pairs.map(([family],j)=>verify(sample(side,family,10000+60000*i+30000*j))));
 const report={version:'1.07',trials};
 assert.equal(matchesCarrierReceipts(report),true);
 for(const [family] of pairs)assert.equal(matchesCarrierReceipts({version:'1.07',trials:trials.filter(r=>r.result.family===family)}),true);
 for(const mutate of [
  r=>r.version='1.08',r=>r.extra=true,r=>r.trials.pop(),r=>r.trials.reverse(),r=>r.trials.splice(0,2),
  r=>r.trials[0].source='other',r=>r.trials[0].grant=r.trials[1].grant,r=>r.trials[0].trial=r.trials[1].grant,
  r=>r.trials[0].started=0,r=>r.trials[1].started=r.trials[0].finished,r=>r.trials[0].guards.pop(),
  r=>r.trials[0].guards.reverse(),r=>r.trials[1].grantClosed=false,r=>r.trials[2].baselineMatched=false,
  r=>r.trials[3].managementRestored=false,r=>r.trials[0].result.deploymentEnabled=true,
  r=>r.trials[1].result.proposal=code,r=>r.trials[0].private='unexpected',
  r=>r.trials[2].slot=1,r=>r.trials[0].result.modules='asm,ltm',
  r=>r.trials[1].result.proposal=r.trials[0].result.proposal,
  r=>r.trials[1].result.scope=r.trials[0].result.scope
 ]){
  const changed=structuredClone(report);
  mutate(changed);
  assert.equal(matchesCarrierReceipts(changed),false,String(mutate));
 }
 assert.equal(matchesCarrierReceipts(null),false);
});

test('carrier lifecycle grants cannot substitute the other pool, original profile, or provision/restore steps',()=>{
 for(const step of ['carrier-provision','carrier-restore','napt-lifecycle']){
  const s=sample('2','lsn'),g=s.grant;
  g.wizardFixture=carrierScope(s.side,step,g.moduleTrial,s.result.scope);
  edit(s,'intent',e=>e.value.fixture=g.wizardFixture);
  s.proof.closure=bytes(g);
  rejects(s);
 }
 const s=sample('1','lsn'),other=sample('1','napt');
 for(const suffix of ['intent','guard-1','guard-2','guard-3','guard-4','result']){
  const files={...s.files,[s.key+'-'+suffix]:other.files[other.key+'-'+suffix]};
  rejects({...s,files});
 }
 const proof={...s.proof,before:s.grant.references[0],after:{...s.grant.references[0]}};
 rejects({...s,proof});
});
