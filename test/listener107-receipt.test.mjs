// All journal inputs, timestamps and capture identities are synthetic.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {verifyListenerReceipt,matchesListenerReceipts} from './listener107-receipt.mjs';
import {routingScope} from './module106-grant.mjs';
import {listenerLifecycleFixture,listenerGuards} from './listener107-lifecycle.mjs';
import {listenerVectors} from './listener107-survey.mjs';

const hash=v=>createHash('sha256').update(v).digest('hex');
const bytes=v=>Buffer.from(JSON.stringify(v));
const source=hash('test source').slice(0,40),code=hash('synthetic controller');
const {commands,undo}=listenerVectors().at(-1);
const family='listener';
function sample(side='1',started=10000){
 const slot=Number(side),step=family+'-lifecycle',key=step+side,scope=listenerLifecycleFixture();
 const references=['asm,ltm','apm,ltm'].map((modules,i)=>({
  name:'F5BIGIP'+(i+1),modules,target:hash('target'+i),boot:hash('boot'+i),saved:hash('saved'+i),
  running:hash('running'+i),config:hash('config'+i),point:hash('point'+i)
 }));
 const pair=references.map((r,i)=>[r.target,hash('scope'+i)]).reverse();
 const binding={pair,inventory:hash('inventory'),journalDigest:hash('journal')};
 const moduleTrial={...references[slot-1],modules:'gtm,ltm',saved:hash('copy saved'+side),disposableCopy:true,config:hash('copy config'+side),
  boot:hash('copy boot'+side),point:hash('copy point'+side),running:hash('copy running'+side)};
 const grant={scope:'workflow94',schema:1,issued:started-100,expires:started+1200000,disposableCopies:false,
  service:'qa_origin/priority/5-15-5',deploymentEnabled:false,code,binding,references,moduleTrial,
  wizardFixture:routingScope(side,step,moduleTrial,scope)};
 const result={result:'OBSERVED',status:'RESTORED',version:'17.5.1.6',build:'0.0.25',modules:moduleTrial.modules,
  family,scope,proposal:hash(commands.join('\n')),inverse:hash(undo.join('\n')),
  samples:['SILENT','A'.repeat(16),'SILENT'],postStateInverse:'CLEAN',gtmSavedRestored:true,
  cleanup:true,disposableCopy:true,trafficVerified:true,rollbackVerified:true,productionApproved:false,deploymentEnabled:false};
 const guards=[1,19,30,31,40,41,44,49,52,56,60,78,89,90].map(n=>started+n*1000);
 const finished=started+95000;
 const proof={source,closure:bytes(grant),before:{...moduleTrial},after:{...moduleTrial}};
 const files={
  [key+'-intent']:bytes({at:started,value:{side,step,fixture:grant.wizardFixture}}),
  ...Object.fromEntries(guards.map((at,i)=>[key+'-guard-'+(i+1),bytes({at,value:{action:listenerGuards[i],fixture:scope}})])),
  [key+'-result']:bytes({at:finished,value:result})
 };
 return {grant,side,family,files,proof,result,key,started,guards,finished};
}
const verify=s=>verifyListenerReceipt(bytes(s.grant),s.side,s.family,s.files,s.proof);
const rejects=s=>assert.throws(()=>verify(s),{message:'LISTENER_RECEIPT_UNCONFIRMED'});
function edit(s,suffix,mutate){
 const key=s.key+'-'+suffix,entry=JSON.parse(s.files[key]);
 mutate(entry);
 s.files[key]=bytes(entry);
}
for(const side of ['1','2']){
 test(family+' on slot '+side+' exports only the pinned dual-protocol DNS and recovery evidence',()=>{
  const s=sample(side);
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
  rejects({...s,family:'lsn'});
  for(const patch of [
   {scope:hash('other')},{modules:'gtm,lc,ltm'},{proposal:hash(commands.slice(0,-1).join('\n'))},
   {proposal:hash(listenerVectors().find(r=>r.id==='wizard').commands.join('\n'))},
   ...undo.map((_,index)=>({inverse:hash(undo.filter((_,i)=>i!==index).join('\n'))})),
   {inverse:hash(undo.toReversed().join('\n'))},{inverse:hash(undo.slice(0,2).join('\n'))},
   {inverse:hash([undo[1],undo[0],...undo.slice(2)].join('\n'))},
   ...[null,[],['SILENT','A'.repeat(16)],['A','A'.repeat(16),'SILENT'],['SILENT','A'.repeat(16),'A'],
    ...[null,'SILENT','A'.repeat(8),'A'.repeat(15),'A'.repeat(17),'A'.repeat(15)+'B','A'.repeat(16)+'\n']
     .map(v=>['SILENT',v,'SILENT'])].map(samples=>({samples})),
   {postStateInverse:'INCONCLUSIVE'},{status:'DISCARDED'},{gtmSavedRestored:false},{cleanup:false},
   {trafficVerified:false},{rollbackVerified:false},{productionApproved:true},{deploymentEnabled:true},{extra:true}]){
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
 assert.throws(()=>verifyListenerReceipt(raw,s.side,s.family,s.files,{...s.proof,closure:raw}));
 for(const bad of [Buffer.from(raw+'\n'),Buffer.from('{"extra":1,'+raw.toString().slice(1)),
  Buffer.from('{"secret":"do not include in error text"'),Buffer.alloc(65536)]){
  assert.throws(()=>verifyListenerReceipt(bad,s.side,s.family,s.files,{...s.proof,closure:Buffer.from(bad)}),
   {message:'LISTENER_RECEIPT_UNCONFIRMED'});
 }
});

test('recomputing the fixture cannot authorize an altered grant or a non-copy target',()=>{
 for(const mutate of [
  g=>g.scope='other',g=>g.issued+=200,g=>g.expires-=150000,g=>g.expires+=2000000,
  g=>g.binding.pair.pop(),g=>g.binding.journalDigest='other',g=>g.binding.pair[1][1]=g.binding.pair[0][1],
  g=>g.code='other',g=>g.moduleWorker={},g=>g.deploymentEnabled=true,g=>g.disposableCopies=true,
  g=>g.moduleTrial.target=g.references[0].target,g=>g.moduleTrial.modules='apm,ltm',g=>g.moduleTrial.modules='gtm,lc,ltm,pem',g=>g.moduleTrial.disposableCopy=false,
  ...['boot','config','point'].map(key=>g=>g.moduleTrial[key]=g.references[1][key])
 ]){
  const s=sample('2'),g=s.grant;
  mutate(g);
  if(g.moduleTrial.disposableCopy===false){
   assert.throws(()=>routingScope(s.side,'listener-lifecycle',g.moduleTrial,s.result.scope));
  }else g.wizardFixture=routingScope(s.side,'listener-lifecycle',g.moduleTrial,s.result.scope);
  edit(s,'intent',e=>e.value.fixture=g.wizardFixture);
  s.proof={source,closure:bytes(g),before:{...g.moduleTrial},after:{...g.moduleTrial}};
  rejects(s);
 }
});

test('require intent, fourteen ordered guards and a final post-release result with no extra frames',()=>{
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
  ['guard-3',e=>e.at=s.guards[1]],['guard-14',e=>e.at=s.finished-1],
  ['guard-2',e=>e.at=s.guards[0]+14999],['guard-5',e=>e.at=s.guards[3]+4999],
  ['guard-12',e=>e.at=s.guards[10]+14999],
  ...listenerGuards.map((_,i)=>['guard-'+(i+1),e=>e.value.action=listenerGuards[(i+1)%14]]),
  ['result',e=>e.at=s.grant.expires],['result',e=>e.at=s.guards[13]]
 ]){
  const changed=sample();
  edit(changed,suffix,fn);
  rejects(changed);
 }
});

test('each probe confirmation must arrive within the guest deadline even when all later guards remain ordered',()=>{
 for(const number of [2,7,12]){
  const s=sample();
  const late=95001-(s.guards[number]-s.guards[number-1]);
  for(let i=number+1;i<=14;i++)edit(s,'guard-'+i,e=>e.at+=late);
  edit(s,'result',e=>e.at+=late);
  rejects(s);
 }
});

test('provision, link and discarded survey grants cannot be used for listener deployment',()=>{
 for(const step of ['routing-provision','routing-restore','listener-survey','link-lifecycle']){
  const s=sample('2'),g=s.grant;
  g.wizardFixture=routingScope(s.side,step,g.moduleTrial,s.result.scope);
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

test('published summaries require independent, complete and chronological listener copy trials',()=>{
 const report={version:'1.07',trials:[verify(sample('1')),verify(sample('2',140000))]};
 assert.equal(matchesListenerReceipts(report),true);
 assert.equal(matchesListenerReceipts(null),false);
 for(const mutate of [
  r=>r.version='1.08',r=>r.extra=true,r=>r.trials.pop(),r=>r.trials.reverse(),r=>r.trials.push(...r.trials),
  r=>r.trials[0].source='other',r=>r.trials[0].grant=r.trials[1].grant,r=>r.trials[0].trial=r.trials[1].grant,
  r=>r.trials[0].started=0,r=>r.trials[1].started=r.trials[0].finished,r=>r.trials[0].guards.pop(),
  r=>r.trials[0].guards.reverse(),r=>r.trials[1].grantClosed=false,r=>r.trials[0].baselineMatched=false,
  r=>r.trials[1].managementRestored=false,r=>r.trials[0].result.deploymentEnabled=true,
  r=>r.trials[1].result.proposal=hash(commands.at(-1)),r=>r.trials[0].private='unexpected',
  r=>r.trials[1].slot=1,r=>r.trials[0].result.modules='asm,ltm',r=>r.trials[0].result.family='lsn',
  r=>r.trials[1].result.scope=code,r=>r.trials[1].result.trafficVerified=false,
  r=>r.trials[1].result.samples[1]='A'.repeat(8),r=>r.trials[0].result.gtmSavedRestored=false,
  r=>r.trials[0].result.rollbackVerified=false,r=>r.trials[0].result.postStateInverse='SKIPPED',
  r=>r.trials[0].result.inverse=hash(undo.slice(1).join('\n'))
 ]){
  const changed=structuredClone(report);
  mutate(changed);
  assert.equal(matchesListenerReceipts(changed),false,String(mutate));
 }
});
