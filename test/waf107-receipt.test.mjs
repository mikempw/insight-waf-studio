// All second-slot grants, file frames, times and inventory here are synthetic.
// The immutable first-slot receipts are read-only regression inputs.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {existsSync,readFileSync} from 'node:fs';
import {verifyWafReceipt,assembleWafPair,matchesWafReceipts} from './waf107-receipt.mjs';
import {wafPolicyScope} from './waf107-policy.mjs';
import {wafBindScope} from './waf107-bind.mjs';

const hash=v=>createHash('sha256').update(v).digest('hex');
const bytes=v=>Buffer.from(JSON.stringify(v));
const source='3c4a595d5d992acaf607283f3632cdab238eec48';
const code='6b44b28a156bf088f8e6f22c0ab6171347af0d80363fc80b38b204792db4d12d';
const first=family=>JSON.parse(readFileSync(new URL('../evidence/waf-107-'+family+'-1.json',import.meta.url)));
function sample(family,started=1800000000000){
 const direct=family==='direct',side='2',step=direct?'waf-policy':'waf-split',key=step+side;
 const references=['asm,ltm','apm,ltm'].map((modules,i)=>({
  name:'F5BIGIP'+(i+1),modules,target:hash('target'+i),boot:hash('boot'+i),saved:hash('saved'+i),
  running:hash('running'+i),config:hash('config'+i),point:hash('point'+i)
 }));
 const pair=references.map((r,i)=>[r.target,hash('scope'+i)]).reverse();
 const binding={pair,inventory:hash('inventory'),journalDigest:hash('journal')};
 const moduleTrial={...references[1],modules:'asm,ltm',saved:hash('copy saved'),disposableCopy:true,config:hash('copy config'),
  boot:hash('copy boot'),point:hash('copy point'),running:hash('copy running')};
 const scope=direct?wafPolicyScope:wafBindScope;
 const grant={scope:'workflow94',schema:1,issued:started-100,expires:started+1200000,disposableCopies:false,
  service:'qa_origin/priority/5-15-5',deploymentEnabled:false,code,binding,references,moduleTrial,
  wizardFixture:scope(side,step,moduleTrial)};
 const result=first(family).result;
 const actions=direct?['BEGIN','CREATE','MODE disabled transparent','REMOVE','RESTORED no']:
  ['BEGIN','CREATE','ATTACH','DETACH','REMOVE','RESTORED no'];
 const guards=actions.map((_,i)=>started+(i+1)*5000),finished=guards.at(-1)+5000;
 const proof={source,closure:bytes(grant),before:{...moduleTrial},after:{...moduleTrial}};
 const files={
  [key+'-intent']:bytes({at:started,value:{side,step,fixture:grant.wizardFixture}}),
  ...Object.fromEntries(guards.map((at,i)=>[key+'-guard-'+(i+1),bytes({at,value:{action:actions[i],fixture:result.scope}})])),
  [key+'-result']:bytes({at:finished,value:result})
 };
 return {family,grant,files,proof,side,scope,step,key,result,started,guards,finished};
}
const args=s=>[bytes(s.grant),s.side,s.family,s.files,s.proof];
const error={message:'WAF_RECEIPT_UNCONFIRMED'};
const rejects=s=>assert.throws(()=>verifyWafReceipt(...args(s)),error);
function edit(s,suffix,mutate){
 const key=s.key+'-'+suffix,frame=JSON.parse(s.files[key]);
 mutate(frame);
 s.files[key]=bytes(frame);
}
for(const family of ['direct','split']){
 const file=new URL('../evidence/waf-107-'+family+'-2.json',import.meta.url);
 if(existsSync(file))test(family+' archived pair requires exact slot order, identity, closure and results',()=>{
  const pair={version:'1.07',trials:[first(family),JSON.parse(readFileSync(file))]};
  assert.equal(matchesWafReceipts(pair,family),true);
  assert.equal(matchesWafReceipts(pair,family==='direct'?'split':'direct'),false);
  for(const mutate of [
   p=>p.version='1.08',p=>p.approved=true,p=>p.trials.reverse(),p=>p.trials.pop(),
   p=>p.trials[0]={...p.trials[1],slot:1},p=>p.trials[1]={...p.trials[0],slot:2}
  ]){
   const p=structuredClone(pair);
   mutate(p);assert.equal(matchesWafReceipts(p,family),false);
  }
  for(const i of [0,1]){
   for(const key of Object.keys(pair.trials[i])){
    const p=structuredClone(pair);
    delete p.trials[i][key];
    assert.equal(matchesWafReceipts(p,family),false);
   }
   const p=structuredClone(pair);
   p.trials[i].result.deploymentEnabled=true;
   assert.equal(matchesWafReceipts(p,family),false);
  }
 });
 test(family+' reduces only the exact second copy and keeps historical slot 1 unchanged',()=>{
  const s=sample(family);
  const row=verifyWafReceipt(...args(s));
  assert.deepEqual(row,{version:'1.07',source,slot:2,grant:hash(bytes(s.grant)),trial:code,started:s.started,guards:s.guards,
   finished:s.finished,grantClosed:true,managementRestored:true,baselineMatched:true,result:s.result});
  const pair=assembleWafPair(...args(s));
  assert.deepEqual(pair,{version:'1.07',trials:[first(family),row]});
  assert.equal(row.result.offlineRollbackVerified,family==='direct');
  if(family==='split')assert.equal(row.result.strictService,'REVIEW');
  // No caller may pin the synthetic candidate or submit it for archived admission.
  assert.equal(matchesWafReceipts(pair,family),false);
  assert.equal(matchesWafReceipts(pair,family,hash(bytes(row))),false);
  assert.equal(matchesWafReceipts({...pair,trials:[row,row]},family),false);
  assert.equal(matchesWafReceipts({...pair,trials:[row,first(family)]},family),false);
  assert.throws(()=>assembleWafPair(...args(s),row),error);
  assert.throws(()=>verifyWafReceipt(...args(s),code),error);
  rejects(sample(family,first(family).finished));
 });
 test(family+' rejects substituted trial, target, expiry, reference and approval claims even with matching closure',()=>{
  for(const mutate of [
   g=>g.code=hash('another supervisor'),g=>g.code=first(family).trial,g=>g.scope='wafcopy94',g=>g.deploymentEnabled=true,
   g=>g.issued+=101,g=>g.expires-=150000,g=>g.expires=g.issued+2700001,g=>g.disposableCopies=true,
   g=>g.extra=true,g=>g.binding.extra=true,g=>g.binding.pair[0][0]=g.binding.pair[1][0],
   g=>g.binding.pair[0][1]=g.binding.pair[1][1],g=>g.references.reverse(),g=>g.references[1].modules='asm,ltm',
   g=>g.wizardFixture=hash('another scope')
  ]){
   const s=sample(family);
   mutate(s.grant);s.proof.closure=bytes(s.grant);
   rejects(s);
  }
  for(const key of ['target','config','boot','point','running']){
   const s=sample(family),g=s.grant;
   g.moduleTrial[key]=g.references[key==='target'?0:1][key];
   g.wizardFixture=s.scope(s.side,s.step,g.moduleTrial);
   s.proof={source,closure:bytes(g),before:{...g.moduleTrial},after:{...g.moduleTrial}};
   edit(s,'intent',f=>f.value.fixture=g.wizardFixture);
   rejects(s);
  }
 });
 test(family+' requires separate closure, before and after captures and exact journal identity',()=>{
  const s=sample(family),a=args(s);
  assert.throws(()=>verifyWafReceipt(...a.slice(0,4),{...s.proof,closure:a[0]}),error);
  for(const mutate of [
   x=>x.proof.source=first(family).source,x=>x.proof.extra=true,x=>delete x.proof.closure,
   x=>x.proof.closure=bytes({...x.grant,issued:x.grant.issued+1}),x=>x.proof.after=x.proof.before,
   x=>x.proof.before.saved=hash('before drift'),x=>x.proof.after.running=hash('after drift'),
   x=>x.side='1',x=>x.side=2,x=>x.family=family==='split'?'direct':'split',x=>x.family='waf',
   x=>x.files.extra=bytes({}),x=>delete x.files[x.key+'-guard-2'],x=>x.files[x.key+'-intent']=Buffer.from('{} '),
   x=>x.files[x.key+'-result']=Buffer.alloc(16385),x=>x.files[x.key+'-guard-1']=Buffer.from('{'),
   x=>edit(x,'intent',f=>f.value.side='1'),x=>edit(x,'intent',f=>f.value.disposableCopy=true),
   x=>edit(x,'guard-1',f=>f.value.fixture=x.grant.wizardFixture),x=>edit(x,'guard-3',f=>f.value.action='MODE enabled blocking'),
   x=>edit(x,'guard-'+x.guards.length,f=>f.value.action='RESTORED yes'),
   x=>edit(x,'guard-2',f=>f.at=x.guards[0]),x=>edit(x,'guard-1',f=>f.at+=0.5),
   x=>edit(x,'result',f=>f.at=x.guards.at(-1)+2999),x=>edit(x,'result',f=>f.at=x.grant.expires)
  ]){
   const x=sample(family);
   mutate(x);rejects(x);
  }
 });
 test(family+' every result field and guard action is required and cannot be upgraded',()=>{
  const s=sample(family);
  for(const name of Object.keys(s.result)){
   const x=sample(family);
   edit(x,'result',f=>{
    const old=f.value[name];
    f.value[name]=typeof old==='boolean'?!old:Array.isArray(old)?old.slice(1):'OTHER';
   });
   rejects(x);
  }
  for(const [i] of s.guards.entries()){
   const x=sample(family);
   edit(x,'guard-'+(i+1),f=>f.value.action='RETRY '+f.value.action);
   rejects(x);
  }
  edit(s,'result',f=>f.value.approved=true);rejects(s);
 });
}
