import test from 'node:test';
import assert from 'node:assert/strict';
import {fixture,reviewFixture,hash} from './rc75-approval-fixture.mjs';
import {validateEvidence} from '../lib/provider-evidence.mjs';

test('the original signed disposition binds all retirement provider requests',t=>{
 const {receipt,sample,decide,attest,check,signature}=fixture(t);
 const {policy,request}=receipt;
 const record={kind:'retirement',request};
 const run=(action,data,input=record,at=750)=>validateEvidence(action,data,policy,input,at);
 const granted=run('attest',sample);
 assert.deepEqual(granted,attest);
 granted.attestation.epoch=hash('modified');
 assert.equal(run('decide',decide),signature);
 assert.deepEqual(run('check',check),{epoch:check.epoch,exclusive:true,ownersFenced:true,independentCustody:true});
 for(const [action,data] of [['attest',sample],['check',check],['decide',decide]]){
  for(const key of Object.keys(data))assert.throws(()=>run(action,{...data,[key]:hash('other')}));
  assert.throws(()=>run(action,{...data,admin:true}));
  assert.throws(()=>run(action,data,{...record,allow:true}));
  assert.throws(()=>run(action,data,{...record,request:{...request,signature:'0'.repeat(128)}}));
  assert.throws(()=>run(action,data,{...record,kind:'review'}));
  for(const at of [699,1200,NaN])assert.throws(()=>run(action,data,record,at));
 }
 assert.throws(()=>run('preflight',sample));
 assert.throws(()=>run('decide',{...decide,request:{...decide.request,decidedAt:701}}));
 assert.throws(()=>run('attest',{...sample,observation:{...sample.observation,challenge:crypto.randomUUID()}}));
});

test('both review requests require the same receipt, binding, interval and complete proof',t=>{
 const {receipt,binding,window,message,proof}=reviewFixture(t);
 const {policy}=receipt;
 const record={kind:'review',receipt,binding,window,message,proof};
 const run=(action,data,input=record,at=1550)=>validateEvidence(action,data,policy,input,at);
 assert.deepEqual(run('review',{message}),proof);
 const grant=run('window',binding);
 assert.deepEqual(grant,window);
 grant.exclusive=false;
 assert.deepEqual(run('window',binding),window);
 for(const [action,data] of [['review',{message}],['window',binding]]){
  for(const key of Object.keys(data))assert.throws(()=>run(action,{...data,[key]:hash('other')}));
  for(const key of Object.keys(binding))assert.throws(()=>run(action,data,{...record,binding:{...binding,[key]:hash('other')}}));
  for(const key of ['grant','witness','review'])assert.throws(()=>run(action,data,{...record,proof:{...proof,[key]:'0'.repeat(128)}}));
  for(const change of [{epoch:hash('other')},{since:1301},{expires:1899},{formerOwnersFenced:false}]){
   assert.throws(()=>run(action,data,{...record,window:{...window,...change}}));
  }
  assert.throws(()=>run(action,data,{...record,receipt:{...receipt,recordedAt:751}}));
  assert.throws(()=>run(action,data,{...record,message:message.replace('ltm.pool.modify','ltm.pool.create')}));
  for(const at of [1539,1900])assert.throws(()=>run(action,data,record,at));
 }
});
