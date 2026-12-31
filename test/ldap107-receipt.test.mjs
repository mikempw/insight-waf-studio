// Synthetic buffers only, never published as observations.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {verifyLdapReceipt} from './ldap107-receipt.mjs';

import {ldapScope107,ldapFixture107} from './ldap107-live.mjs';

const hash=v=>createHash('sha256').update(v).digest('hex');
const bytes=v=>Buffer.from(JSON.stringify(v));
const source='a2bd867d359967b317cff501d85378e55969c220';
const code='7310760ff8f427d13d6d020b7ce429a37cf4de6c2d41ce1ca26dd5809afe84b9';
function sample(side,started=1800000000000){
 const step='ldap-copy',key=step+side;
 const references=['asm,ltm','apm,ltm'].map((modules,i)=>({
  name:'F5BIGIP'+(i+1),modules,target:hash('target'+i),boot:hash('boot'+i),saved:hash('saved'+i),
  running:hash('running'+i),config:hash('config'+i),point:hash('point'+i)
 }));
 const pair=references.map((r,i)=>[r.target,hash('scope'+i)]).reverse();
 const binding={pair,inventory:hash('inventory'),journalDigest:hash('journal')};
 const moduleTrial={...references[+side-1],modules:'apm,ltm',saved:side==='2'?references[1].saved:hash('copy saved'),disposableCopy:true,config:hash('copy config'),
  boot:hash('copy boot'),point:hash('copy point'),running:hash('copy running')};
 const scope=ldapScope107;
 const grant={scope:'workflow94',schema:1,issued:started-100,expires:started+1200000,disposableCopies:false,
  service:'qa_origin/priority/5-15-5',deploymentEnabled:false,code,binding,references,moduleTrial,
  wizardFixture:scope(side,step,moduleTrial)};
 const template='apm aaa ldap /Common/qa_ldap { address 192.0.2.22 admin-dn cn=reader,dc=example,dc=invalid'+
  ' admin-encrypted-password @EPHEMERAL@ use-pool disabled }\n';
 const result={result:'OBSERVED',status:'RESTORED',scope:ldapFixture107(),version:'17.5.1.6',build:'0.0.25',modules:'apm,ltm',
  family:step,method:'tmsh-merge',template:hash(template),inverse:hash('delete apm aaa ldap /Common/qa_ldap'),
  postStateInverse:'CLEAN',missingBind:'REJECTED 01071176:3',encryptedMarkerObserved:true,cleanup:true,disposableCopy:true,
  applianceLoggingVerified:false,authenticationVerified:false,offlineRollbackVerified:false,
  serviceAttached:false,trafficVerified:false,productionApproved:false,deploymentEnabled:false};
 const actions=['BEGIN','CREATE','REMOVE','RESTORED'];
 const guards=[5000,10000,12000,27000].map(t=>started+t),finished=guards.at(-1)+3000;
 const proof={source,closure:bytes(grant),before:{...moduleTrial},after:{...moduleTrial}};
 const files={
  [key+'-intent']:bytes({at:started,value:{side,step,fixture:grant.wizardFixture}}),
  ...Object.fromEntries(guards.map((at,i)=>[key+'-guard-'+(i+1),bytes({at,value:{action:actions[i],fixture:result.scope}})])),
  [key+'-result']:bytes({at:finished,value:result})
 };
 return {grant,files,proof,side,scope,step,key,result,started,guards,finished};
}
const args=s=>[bytes(s.grant),s.side,s.files,s.proof];
const error={message:'LDAP_COPY_RECEIPT_UNCONFIRMED'};
const rejects=s=>assert.throws(()=>verifyLdapReceipt(...args(s)),error);
function edit(s,suffix,mutate){
 const key=s.key+'-'+suffix,frame=JSON.parse(s.files[key]);
 mutate(frame);
 s.files[key]=bytes(frame);
}
for(const side of ['1','2']){
 test('slot '+side+' reduces only four complete guards, a closed trial and matching copy inventories',()=>{
  const s=sample(side);
  assert.deepEqual(verifyLdapReceipt(...args(s)),{version:'1.07',source,slot:+side,grant:hash(bytes(s.grant)),trial:code,
   started:s.started,guards:s.guards,finished:s.finished,grantClosed:true,managementRestored:true,baselineMatched:true,result:s.result});
  for(const mutate of [
   s=>s.side=side==='1'?'2':'1',s=>s.grant.code=hash('other'),s=>s.proof.source=hash('other').slice(0,40),
   s=>s.grant.wizardFixture=hash('other'),s=>s.grant.deploymentEnabled=true,
   s=>s.grant.expires=s.started+100000,s=>s.proof.before=s.proof.after,s=>s.proof.after.running=hash('drift'),
   s=>s.grant.moduleTrial.disposableCopy=false,s=>s.grant.binding.pair.reverse().pop(),
   s=>s.files.extra=bytes({}),s=>edit(s,'result',f=>f.value.extra='forged'),
   s=>edit(s,'result',f=>f.at=s.guards.at(-1)+2999),s=>edit(s,'guard-3',f=>f.at=s.guards[1]+1999),
   s=>edit(s,'guard-4',f=>f.at=s.guards[2]+14999),s=>edit(s,'guard-1',f=>f.at=s.started),
   s=>edit(s,'guard-2',f=>f.at=s.guards[0]),s=>edit(s,'result',f=>f.at=s.grant.expires),
   s=>edit(s,'intent',f=>f.value.side='9'),s=>edit(s,'guard-2',f=>f.value.fixture=hash('other')),
   s=>s.files[s.key+'-result']=Buffer.concat([s.files[s.key+'-result'],Buffer.from(' ')]),
   s=>s.grant.binding.pair[1][1]=s.grant.binding.pair[0][1],s=>s.grant.extra='unknown',
   s=>s.grant.references.reverse(),s=>s.grant.scope='ha94',s=>s.grant.disposableCopies=true,
   s=>s.grant.issued=s.started+1,s=>s.grant.expires=s.grant.issued+2700001,
   s=>s.proof.extra='not public',s=>s.files[s.key+'-guard-3']=Buffer.alloc(16385),
   ...Object.keys(s.grant.moduleTrial).map(k=>s=>s.proof.before[k]='changed'),
   ...Object.keys(s.grant.moduleTrial).map(k=>s=>s.proof.after[k]='changed'),
   ...Object.entries({template:hash('wrong'),inverse:hash('wrong'),missingBind:'ACCEPTED',applianceLoggingVerified:true,
    authenticationVerified:true,offlineRollbackVerified:true,trafficVerified:true,serviceAttached:true,
    productionApproved:true,deploymentEnabled:true,cleanup:false,disposableCopy:false,postStateInverse:'REVIEW',
    encryptedMarkerObserved:false,method:'tmsh-json-load',version:'21.1',family:'other',scope:hash('older helper'),
    status:'DISCARDED',result:'VERIFIED',modules:'asm,ltm'}).map(([k,v])=>s=>edit(s,'result',f=>f.value[k]=v))
  ]){
   const r=sample(side);
   mutate(r);r.proof.closure=bytes(r.grant);
   rejects(r);
  }
  for(const k of Object.keys(s.result)){
   const r=sample(side);edit(r,'result',f=>delete f.value[k]);rejects(r);
  }
  for(let i=1;i<=4;i++){
   const r=sample(side);edit(r,'guard-'+i,f=>f.value.action='other');rejects(r);
  }
 });

 test('slot '+side+' refuses incomplete closure, crossing copy identities and private data',()=>{
  const s=sample(side),other=sample(side==='1'?'2':'1');
  const [raw]=args(s);
  assert.throws(()=>verifyLdapReceipt(...args(s),'extra'),error);
  assert.throws(()=>verifyLdapReceipt(raw,side,s.files,{...s.proof,closure:raw}),error);
  for(const closure of [undefined,other.proof.closure,Buffer.alloc(0),Buffer.concat([raw,Buffer.from(' ')])]){
   assert.throws(()=>verifyLdapReceipt(raw,side,s.files,{...s.proof,closure}),error);
  }
  for(const name of Object.keys(s.files)){
   const r=sample(side);
   delete r.files[name];rejects(r);
   r.files[name]=Buffer.from('{"at":1,"at":2,"value":"private-diagnostic"}');
   rejects(r);
  }
  const clean=verifyLdapReceipt(...args(s)),out=JSON.stringify(clean);
  for(const item of [s.grant.wizardFixture,s.grant.binding.inventory,s.grant.binding.journalDigest,
    ...Object.values(s.grant.moduleTrial).filter(v=>typeof v==='string'&&v.length===64)])
   assert.equal(out.includes(item),false);
  assert.doesNotMatch(out,/qa_ldap|cn=reader|password|@EPHEMERAL@|\$M\$|private-diagnostic/);
  for(const field of ['boot','config','point','target','running','saved']){
   const r=sample(side),ref=r.grant.moduleTrial;
   if((field==='running'&&side==='2')||(field==='saved'&&side==='1'))continue;
   ref[field]=(field==='saved'||field==='target')?hash('mismatch'):r.grant.references[+side-1][field];
   r.grant.wizardFixture=r.scope(side,r.step,ref);
   edit(r,'intent',f=>f.value.fixture=r.grant.wizardFixture);
   Object.assign(r.proof,{before:{...ref},after:{...ref},closure:bytes(r.grant)});
   rejects(r);
  }
 });
}
