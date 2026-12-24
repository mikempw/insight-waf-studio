// Disposable evidence and in-process exchanges only.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash,generateKeyPairSync,randomUUID,sign} from 'node:crypto';
import {reviewAuthority} from '../lib/disposition-broker.mjs';
import {assessRequalification} from '../lib/requalification.mjs';
import {setup} from './rc64-disposition-fixture.mjs';

const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const signature=(key,text)=>sign(null,Buffer.from(text),key.privateKey).toString('hex');

function fixture(t){
 const {db,path,archive,save,syntheticSigners}=setup(t);
 const {trust,recordedAt,request}=archive;
 const {observer,reviewer}=syntheticSigners;
 const coordinator=generateKeyPairSync('ed25519');
 const keys={...trust,coordinator:coordinator.publicKey};
 const anchor=hash('inventory'),incident=trust.journalDigest;
 const policy={inventory:anchor,journalDigest:incident,pair:trust.pair};
 const controller=hash('process'),adapter=hash('build');
 const observations=[hash('sample one'),hash('sample two')];
 function sample(started,finished){
  const challenge=randomUUID();
  return {...request.observation,challenge,started,finished,
   evidence:hash([challenge,anchor,incident,observations,started,finished])};
 }
 const previous=sample(300,400),observation=sample(1500,1600);
 const context={anchor,incident,observations,observation,previous};
 const binding={controller,adapter,inventory:anchor,journalDigest:incident,
  previousEvidence:previous.evidence,challenge:observation.challenge,evidence:observation.evidence};
 const calls=[];
 const f={now:1700,context,policy,save,db,calls,ready:()=>'READY'};
 const unlocked=()=>db.exec('BEGIN EXCLUSIVE; ROLLBACK');
 const exchange=(action,data)=>{
  calls.push(action);
  unlocked();
  if(action==='retrieve')return {request,recordedAt,policy};
  if(action==='prepareReview'){
   assert.deepEqual(data,{binding,samples:observations,started:1500,finished:1600});
   return f.ready();
  }
  if(action==='window'){
   assert.deepEqual(data,binding);
   return {epoch:hash('prospective'),since:1200,expires:80000,exclusive:true,
    formerOwnersFenced:true,independentCustody:true};
  }
  assert.equal(action,'review');
  const grant=signature(coordinator,data.message);
  const body=JSON.stringify(['rc64/observe',hash(data.message),grant]);
  const witness=signature(observer,body);
  const review=signature(reviewer,JSON.stringify(['rc64/review',hash(body),witness,f.now,'REVIEW_ONLY']));
  return {grant,witness,reviewedAt:f.now,review};
 };
 f.authority=()=>reviewAuthority({installed:true,policy,keys,exchange},context,controller,adapter);
 f.assess=()=>assessRequalification(path,context,{...f.authority(),clock:()=>f.now});
 return f;
}

test('installed review waits outside journal transactions and still verifies the proof under fresh leases',t=>{
 const f=fixture(t);
 t.mock.method(Date,'now',()=>f.now);
 t.mock.method(Atomics,'wait',(_view,index,expected,delay)=>{
  assert.deepEqual([index,expected,delay],[0,0,500]);
  f.db.exec('BEGIN EXCLUSIVE; ROLLBACK');
  f.now+=delay;
  return 'timed-out';
 });
 f.ready=()=>f.now===1700?'WAITING':'READY';
 assert.equal(f.assess().reason,'MISSING_SIGNED_DISPOSITION');
 assert.deepEqual(f.calls,['retrieve']);
 f.calls.length=0;
 f.save();
 const r=f.assess();
 assert.equal(r.status,'READY_FOR_INDEPENDENT_REVIEW');
 assert.equal(r.reentryAuthorized,false);
 assert.equal(r.deploymentEnabled,false);
 assert.equal(r.historicalRecoveryVerified,false);
 assert.equal(r.quarantines,2);
 assert.deepEqual(f.calls,['retrieve','prepareReview','prepareReview','window','review','window','window','window']);
});

test('no retry after bad replies, late READY, changed context, or transport failure',t=>{
 let current;
 t.mock.method(Date,'now',()=>current.now);
 for(const reply of [
  ()=>undefined,()=>({body:'READY'}),()=>'BOUND',()=>{throw Error('lost reply')},
  f=>{f.now--;return 'READY'},f=>{f.now=51500;return 'READY'},
  f=>{f.context.observations.reverse();return 'READY'},
  f=>{f.policy.inventory=hash('changed');return 'READY'}
 ]){
  current=fixture(t);
  current.ready=()=>reply(current);
  const authority=current.authority();
  assert.throws(()=>authority.collectProof('unprepared'));
  assert.throws(()=>authority.readTrust());
  assert.throws(()=>authority.readTrust());
  assert.deepEqual(current.calls,['retrieve','prepareReview']);
 }
});

test('an invalid or stale sample never reaches the provider',t=>{
 let current;
 t.mock.method(Date,'now',()=>current.now);
 for(const change of [
  f=>f.context.observations.reverse(),
  f=>f.context.observations[1]=f.context.observations[0],
  f=>f.context.observations.push(hash('extra')),
  f=>f.context.observation.reentryAuthorized=true,
  f=>f.context.previous.evidence=hash('unrelated'),
  f=>f.context.other=true,
  f=>f.now=1599,f=>f.now=51500
 ]){
  current=fixture(t);
  change(current);
  assert.throws(()=>current.authority().readTrust());
  assert.deepEqual(current.calls,['retrieve']);
 }
});

test('the final ten seconds cannot be consumed by polling',t=>{
 const f=fixture(t);
 f.now=50500;
 f.ready=()=>'WAITING';
 t.mock.method(Date,'now',()=>f.now);
 t.mock.method(Atomics,'wait',(_view,_index,_expected,delay)=>{f.now+=delay;return 'timed-out'});
 assert.throws(()=>f.authority().readTrust());
 assert.deepEqual(f.calls,['retrieve','prepareReview','prepareReview']);
});
