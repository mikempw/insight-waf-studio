// Demonstrate why even an authenticated coordinator response cannot prove
// exclusive access. The provider and all keys are disposable test fixtures.
import {test as nodeTest} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {fixture,hash} from './rc75-approval-fixture.mjs';
import {enrollProvider,openProvider} from '../lib/approval-provider.mjs';
import {assessManagementAccess} from '../lib/rc88-management-access.mjs';

// Production enrollment requires Linux directory fsync and POSIX permissions.
const test=(name,body)=>nodeTest(name,{skip:process.platform!=='linux'&&'Linux provider required'},body);
const encode=value=>Buffer.from(JSON.stringify(value));
function setup(t){
 const {receipt:{policy,request},coordinator,run,sample,check,decide}=fixture(t);
 const {inventory,journalDigest,pair}=policy;
 const binding={inventory,journalDigest,pair};
 const {epoch,since,expires}=request.attestation;
 const state={owner:'owner',samples:0,fence:{policy:hash(policy),epoch,since,expires,
  exclusive:true,ownersFenced:true,independentCustody:true}};
 const dir=mkdtempSync(join(tmpdir(),'studio-synthetic-management-'));
 const options={path:join(dir,'actions.sqlite'),bindings:binding,policyBytes:encode(policy),
  key:coordinator.privateKey,clock:()=>750,publish:()=>{},
  readDecision:()=>encode({kind:'retirement',request}),readFence(){
   state.samples++;
   if(!state.owner)throw Error('Custody missing');
   return {identity:state.owner,bytes:encode(state.fence)};
  }};
 let provider;
 t.after(()=>{provider?.close();rmSync(dir,{recursive:true,force:true})});
 enrollProvider(options);
 provider=openProvider(options);
 const ask=(action,data,nonce)=>JSON.parse(provider.answer(encode(['rc75/provider',action,nonce,hash(policy),data])));
 async function preflight(){
  const before=state.samples;
  const reply=await run('preflight',binding,ask);
  assert.equal(reply,'BOUND');
  assert.equal(state.samples,before);
  const result=assessManagementAccess(()=>({binding,path:'synthetic',ids:[1n,2n,3n].map(i=>[0n,i,1n,2n,3n]),
   summary:{watermark:500,controllerHolds:0,dispositions:0,quarantined:2}}),
   ()=>({policy,installed:true,exchange(action,data){
    assert.equal(action,'preflight');
    assert.deepEqual(data,binding);
    return reply;
   }}),()=>750);
  assert.equal(result.preflightBound,true);
  assert.equal(result.status,'HOLD');
  assert.equal(result.exclusiveWriterProven,false);
  assert.equal(result.reentryAuthorized,false);
  assert.equal(result.deploymentEnabled,false);
 }
 return {state,preflight,prepare:()=>ask('prepare',sample,null),attest:()=>run('attest',sample,ask),
  check:()=>run('check',check,ask),decide:()=>run('decide',decide,ask),
  restart(){provider.close();provider=null;provider=openProvider(options)}};
}

test('coordinator can confirm binding without an owner while preparation is denied',async t=>{
 const x=setup(t);
 x.state.owner=null;
 await x.preflight();
 assert.throws(x.prepare);
 assert.ok(x.state.samples>0);
});

for(const flag of ['exclusive','ownersFenced','independentCustody']){
 test('signed preflight cannot restore a revoked management window after loss of '+flag,async t=>{
  const x=setup(t);
  assert.equal(x.prepare(),'READY');
  await x.attest();
  assert.equal((await x.check())[flag],true);
  x.state.fence[flag]=false;
  await x.preflight();
  await assert.rejects(x.check());
  x.state.fence[flag]=true;
  x.restart();
  await x.preflight();
  await assert.rejects(x.check());
  await assert.rejects(x.decide());
 });
}
