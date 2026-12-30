// Synthetic compact journal records only. Never start a guest or open a socket.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {verifyAttachmentReceipt,matchesAttachmentReceipts} from './attachment107-receipt.mjs';
import {attachmentScope} from './attachment107-grant.mjs';
import {attachmentFixture} from './attachment107-lifecycle.mjs';
import {rule107} from '../lib/rule107-inventory.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const bytes=v=>Buffer.from(JSON.stringify(v));
const source=hash('synthetic source').slice(0,40),code=hash('synthetic supervisor');
const step='attachment-lifecycle',scope=attachmentFixture();
const guardsList=['BEGIN','RULE','SETUP0','SETUP1','SETUP2','SETUP3','SETUP4','SETUP5','SETUP6','SETUP7',
 'HTTP BEFORE','CONFIRMED HTTP BEFORE','ATTACH','HTTP ATTACHED','CONFIRMED HTTP ATTACHED','DETACH',
 'HTTP DETACHED','CONFIRMED HTTP DETACHED','CLEANUP0','CLEANUP1','CLEANUP2','CLEANUP3','CLEANUP4','CLEANUP5',
 'CLEANUP6','CLEANUP7','REMOVE','RESTORED'];
function sample(side='1',started=10000){
 const key=step+side;
 const references=['asm,ltm','apm,ltm'].map((modules,i)=>({
  name:'F5BIGIP'+(i+1),modules,target:hash('target'+i),boot:hash('boot'+i),saved:hash('saved'+i),
  running:hash('running'+i),config:hash('config'+i),point:hash('point'+i)
 }));
 const pair=references.map((r,i)=>[r.target,hash('scope'+i)]).reverse();
 const binding={pair,inventory:hash('inventory'),journalDigest:hash('journal')};
 const moduleTrial={...references[Number(side)-1],disposableCopy:true,config:hash('copy config'+side),
  boot:hash('copy boot'+side),point:hash('copy point'+side),running:hash('copy running'+side)};
 const grant={scope:'workflow94',schema:1,issued:started-100,expires:started+1200000,disposableCopies:false,
  service:'qa_origin/priority/5-15-5',deploymentEnabled:false,code,binding,references,moduleTrial,
  wizardFixture:attachmentScope(side,step,moduleTrial,scope)};
 const result={result:'OBSERVED',status:'RESTORED',version:'17.5.1.6',build:'0.0.25',modules:moduleTrial.modules,
  scope,forward:hash('modify ltm virtual /Common/qa_vip rules { /Common/qa_rule }'),
  inverse:hash('modify ltm virtual /Common/qa_vip rules none'),rule:hash(rule107.merge),
  events:guardsList.slice(1,-1).filter(a=>!a.startsWith('CONFIRMED ')),samples:Array(3).fill('A'.repeat(16)),
  postStateInverse:'CLEAN',ruleRetained:true,cleanup:true,disposableCopy:true,productionApproved:false,deploymentEnabled:false};
 const guards=guardsList.map((_,i)=>started+(i+1)*5000+(i>=10?12000:0)),finished=guards.at(-1)+5000;
 const proof={source,closure:bytes(grant),before:{...moduleTrial},after:{...moduleTrial}};
 const files={
  [key+'-intent']:bytes({at:started,value:{side,step,fixture:grant.wizardFixture}}),
  ...Object.fromEntries(guards.map((at,i)=>[key+'-guard-'+(i+1),bytes({at,value:{action:guardsList[i],fixture:scope}})])),
  [key+'-result']:bytes({at:finished,value:result})
 };
 return {grant,side,files,proof,result,key,started,guards,finished};
}
const verify=s=>verifyAttachmentReceipt(bytes(s.grant),s.side,s.files,s.proof);
const failure={message:'ATTACHMENT_RECEIPT_UNCONFIRMED'};
const reject=s=>assert.throws(()=>verify(s),failure);
function edit(s,suffix,mutate){
 const key=s.key+'-'+suffix,entry=JSON.parse(s.files[key]);
 mutate(entry);
 s.files[key]=bytes(entry);
}

for(const side of ['1','2']){
 test('attachment slot '+side+' binds the precise declaration, change, service and inverse',()=>{
  const s=sample(side);
  const {started,guards,finished,result}=s;
  const row=verify(s);
  assert.deepEqual(row,{source,slot:Number(side),disposableCopy:true,grant:hash(bytes(s.grant)),trial:code,
   started,guards,finished,grantClosed:true,managementRestored:true,baselineMatched:true,result});
  for(const field of ['target','boot','point','running','saved','config'])
   assert.ok(!JSON.stringify(row).includes(s.grant.moduleTrial[field]));
  reject({...s,side:Number(side)});
  reject({...s,side:side==='1'?'2':'1'});
  for(const patch of [{scope:code},{modules:'fps,ltm'},{forward:result.inverse},{inverse:hash(rule107.undo)},
   {rule:hash(rule107.merge.trim())},{version:'21.1'},{build:'other'},{postStateInverse:'UNCONFIRMED'},
   {events:result.events.toReversed()},{events:result.events.filter(a=>a!=='DETACH')},
   {samples:result.samples.slice(1)},{samples:[...result.samples,'A'.repeat(16)]},{result:'INSPECTED'},
   {status:'DISCARDED'},{ruleRetained:false},{cleanup:false},{disposableCopy:false},{productionApproved:true},
   {deploymentEnabled:true},{extra:true}]){
   edit(s,'result',e=>{e.value={...result,...patch}});
   reject(s);
  }
  for(const i of [0,1,2])for(const invalid of ['A'.repeat(15),'B'+'A'.repeat(15),'A'.repeat(16)+'\n',null]){
   const samples=[...result.samples];samples[i]=invalid;
   edit(s,'result',e=>{e.value={...result,samples}});
   reject(s);
  }
 });
}

test('all 28 distinct actions and their scope are required in order between the exact intent and result',()=>{
 const s=sample();
 assert.equal(Object.keys(s.files).length,30);
 for(const key of Object.keys(s.files)){
  const files={...s.files};
  delete files[key];
  reject({...s,files});
  reject({...s,files:{...s.files,[key]:Buffer.from(s.files[key]+'\n')}});
 }
 reject({...s,files:{...s.files,extra:bytes({})}});
 for(let i=0;i<guardsList.length;i++){
  for(const fault of [e=>e.value.action=guardsList[(i+1)%28],e=>e.value.fixture=code,
   e=>e.at=i?s.guards[i-1]:s.started]){
   const changed=sample();
   edit(changed,'guard-'+(i+1),fault);
   reject(changed);
  }
 }
 for(const [suffix,mutate] of [
  ['intent',e=>e.value.side='2'],['intent',e=>e.value.fixture=scope],['intent',e=>e.value.step='rule-lifecycle'],
  ['guard-28',e=>e.at=s.finished-2999],['result',e=>e.at=s.grant.expires],['result',e=>e.at=s.guards.at(-1)]
 ]){
  const changed=sample();
  edit(changed,suffix,mutate);
  reject(changed);
 }
});

test('retired grant and two independent copy captures must agree with the enrolled reference',()=>{
 for(const mutate of [
  p=>delete p.closure,p=>p.closure=Buffer.from(p.closure+'\n'),p=>p.before=p.after,p=>p.source=code,p=>p.extra=true,
  ...['before','after'].flatMap(k=>['target','modules','name','running','saved','boot','point','config','disposableCopy']
   .map(field=>p=>{p[k][field]=hash('drift')}))
 ]){
  const s=sample();mutate(s.proof);reject(s);
 }
 const s=sample(),raw=bytes(s.grant);
 assert.throws(()=>verifyAttachmentReceipt(raw,s.side,s.files,{...s.proof,closure:raw}),failure);
 for(const bad of [Buffer.from(raw+'\n'),Buffer.from('{"secret":"no disclosure"'),Buffer.alloc(65536)])
  assert.throws(()=>verifyAttachmentReceipt(bad,s.side,s.files,{...s.proof,closure:Buffer.from(bad)}),failure);
 for(const mutate of [
  g=>g.scope='other',g=>g.issued+=200,g=>g.expires=s.started+1050000,g=>g.expires+=2000000,
  g=>g.binding.pair.pop(),g=>g.binding.journalDigest='invalid',g=>g.binding.pair[1][1]=g.binding.pair[0][1],
  g=>g.code='invalid',g=>g.moduleWorker={},g=>g.deploymentEnabled=true,g=>g.disposableCopies=true,
  g=>g.moduleTrial.target=g.references[0].target,g=>g.moduleTrial.saved=hash('changed'),
  ...['boot','config','point'].map(key=>g=>g.moduleTrial[key]=g.references[1][key])
 ]){
  const changed=sample('2'),g=changed.grant;
  mutate(g);
  g.wizardFixture=attachmentScope('2',step,g.moduleTrial,scope);
  edit(changed,'intent',e=>e.value.fixture=g.wizardFixture);
  changed.proof={source,closure:bytes(g),before:{...g.moduleTrial},after:{...g.moduleTrial}};
  reject(changed);
 }
});

test('paired publication requires two distinct chronological trials and no additional claims',()=>{
 const report={version:'1.07',trials:[verify(sample()),verify(sample('2',200000))]};
 assert.equal(matchesAttachmentReceipts(report),true);
 assert.equal(matchesAttachmentReceipts(null),false);
 for(const mutate of [
  r=>r.version='1.08',r=>r.extra=true,r=>r.trials.pop(),r=>r.trials.reverse(),r=>r.trials.push(...r.trials),
  r=>r.trials[0].source='other',r=>r.trials[0].grant=r.trials[1].grant,r=>r.trials[0].trial=r.trials[1].grant,
  r=>r.trials[0].started=0,r=>r.trials[1].started=r.trials[0].finished,r=>r.trials[0].guards.pop(),
  r=>r.trials[0].guards.reverse(),r=>r.trials[1].grantClosed=false,r=>r.trials[0].baselineMatched=false,
  r=>r.trials[1].managementRestored=false,r=>r.trials[0].result.deploymentEnabled=true,
  r=>r.trials[1].result.samples[1]='B'.repeat(16),r=>r.trials[0].result.ruleRetained=false,
  r=>r.trials[1].result.inverse=code,r=>r.trials[0].result.events.pop(),r=>r.trials[0].private='unexpected',
  r=>r.trials[1].slot=1,r=>r.trials[0].result.modules='apm,ltm',r=>r.trials[1].result.scope=code
 ]){
  const changed=structuredClone(report);
  mutate(changed);
  assert.equal(matchesAttachmentReceipts(changed),false,String(mutate));
 }
});
