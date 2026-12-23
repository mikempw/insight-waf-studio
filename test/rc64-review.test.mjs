import {reviewAuthority} from '../lib/disposition-broker.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync,createHash,sign,randomUUID} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {setup} from './rc64-disposition-fixture.mjs';
import {assessRequalification,reviewMessage} from '../lib/requalification.mjs';
import {guardedOperation} from './rc59-controller.mjs';
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
const signature=(key,text)=>sign(null,Buffer.from(text),key.privateKey).toString('hex');

function trial(t,reviewedAt=1540,reusePins=false){
 const {db,path,archive,save,syntheticSigners}=setup(t);
 const anchor=hash('inventory'),incident=archive.trust.journalDigest,observations=[hash('a'),hash('b')];
 const sample=(started,finished)=>{
  const challenge=randomUUID();
  const evidence=hash([challenge,anchor,incident,observations,started,finished]);
  return {...archive.request.observation,challenge,started,finished,evidence};
 };
 const previous=sample(300,400),observation=sample(1400,1500);
 const context={anchor,incident,previous,observation,observations};
 const coordinator=generateKeyPairSync('ed25519');
 const {observer,reviewer}=reusePins?syntheticSigners:{
  observer:generateKeyPairSync('ed25519'),reviewer:generateKeyPairSync('ed25519')};
 const trust={epoch:hash('new epoch'),controller:hash('process'),adapter:hash('build'),
  since:1300,expires:1900,challenge:observation.challenge,evidence:observation.evidence,
  inventory:anchor,journalDigest:incident,previousEvidence:previous.evidence,
  exclusive:true,formerOwnersFenced:true,independentCustody:true,
  observer:observer.publicKey,reviewer:reviewer.publicKey,coordinator:coordinator.publicKey};
 const msg=reviewMessage(context,archive,trust,1550);
 const grant=signature(coordinator,msg);
 const body=JSON.stringify(['rc64/observe',hash(msg),grant]);
 const witness=signature(observer,body);
 const review=signature(reviewer,JSON.stringify(['rc64/review',hash(body),witness,reviewedAt,'REVIEW_ONLY']));
 const proof={grant,witness,reviewedAt,review};
 const assess=(overrides={})=>assessRequalification(path,context,{
  archive,proof,readTrust:()=>trust,clock:()=>1550,...overrides});
 return {db,path,save,assess,trust,proof,context,msg,archive};
}

test('historical disposition and fresh approval are independent and retain both locks',async t=>{
 const {path,assess,save}=trial(t);
 assert.equal(assess().reason,'MISSING_SIGNED_DISPOSITION');
 save();
 const before=readFileSync(path);
 assert.equal(assess({archive:null}).reason,'INVALID_ARCHIVE');
 assert.equal(assess({proof:null}).reason,'MISSING_CURRENT_AUTHORITY');
 assert.deepEqual(assess(),{status:'READY_FOR_INDEPENDENT_REVIEW',reason:null,
  quarantines:2,dispositions:1,historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false});
 assert.deepEqual(readFileSync(path),before);
 let invoked=false;
 await assert.rejects(guardedOperation(path,'journal50',()=>{invoked=true}),/Pending lab incident/);
 assert.equal(invoked,false);
});

test('approval never survives revocation, expired lease or signer and scope changes',t=>{
 const {assess,save,trust,proof}=trial(t);
 save();
 for(const field of ['epoch','controller','adapter','evidence','inventory','previousEvidence','journalDigest','challenge'])
  assert.equal(assess({readTrust:()=>({...trust,[field]:hash('other')})}).status,'HOLD');
 for(const field of ['exclusive','independentCustody','formerOwnersFenced'])
  assert.equal(assess({readTrust:()=>({...trust,[field]:false})}).status,'HOLD');
 for(const field of ['grant','review','witness'])
  assert.equal(assess({proof:{...proof,[field]:'0'.repeat(128)}}).status,'HOLD');
 for(const patch of [{revoked:true},{observer:trust.reviewer},{coordinator:trust.observer},{expires:1550},{since:1401}]){
  let reads=0;
  assert.equal(assess({readTrust:()=>++reads===1?trust:{...trust,...patch}}).status,'HOLD');
  assert.equal(reads,2);
 }
 assert.equal(assess({proof:{...proof,deploymentEnabled:true}}).status,'HOLD');
 for(const times of [[1550,1549],[1550,1551,1900],[1550,1551,1550]])
  assert.equal(assess({clock:()=>times.shift()}).status,'HOLD');
});

test('changed inventory and contradictory observations cannot pass by reusing proof',t=>{
 const {assess,save,context}=trial(t);
 save();
 for(const key of ['previous','observation']){
  const original=context[key];
  for(const patch of [{result:'FAILED'},{runtimeObjects:1},{evidence:hash('other')},{approved:true}]){
   context[key]={...original,...patch};
   assert.equal(assess().status,'HOLD');
  }
  context[key]=original;
 }
 context.observations.reverse();
 assert.equal(assess().status,'HOLD');
});

test('a late revocation or conflicting authority field cannot survive the archive check',t=>{
 const {assess,save,trust}=trial(t);
 save();
 let reads=0;
 assert.equal(assess({readTrust:()=>++reads===3?{...trust,exclusive:false}:trust}).status,'HOLD');
 assert.equal(reads,3);
 for(const candidate of [Object.create(trust),{...trust,revoked:true},{...trust,allowWrites:true}]){
  assert.equal(assess({readTrust:()=>candidate}).status,'HOLD');
 }
});

test('the authority broker only receives the fixed message under an active verified window',t=>{
 const {assess,save,trust,proof,msg}=trial(t);
 const messages=[];
 const broker={proof:undefined,collectProof:message=>{messages.push(message);return proof}};
 assert.equal(assess(broker).reason,'MISSING_SIGNED_DISPOSITION');
 save();
 assert.equal(assess({...broker,archive:null}).reason,'INVALID_ARCHIVE');
 assert.equal(assess({...broker,readTrust:()=>({...trust,exclusive:false})}).status,'HOLD');
 assert.equal(messages.length,0);
 assert.equal(assess(broker).status,'READY_FOR_INDEPENDENT_REVIEW');
 assert.deepEqual(messages,[msg]);
 assert.equal(assess({...broker,clock:(()=>{const times=[1550,2000];return ()=>times.shift()})()}).status,'HOLD');
 assert.equal(assess({...broker,collectProof:()=>{throw Error('disconnected')}}).status,'HOLD');
});

test('broker review may finish after the request only under unchanged current authority',t=>{
 const {assess,save,trust,proof,msg}=trial(t,1600);
 save();
 function collect(times,patch={}){
  let message,reads=0;
  const result=assess({proof:undefined,clock:()=>times.shift(),
   readTrust:()=>++reads===2?{...trust,...patch}:trust,
   collectProof:input=>{message=input;return proof}});
  return {result,message};
 }
 const success=collect([1550,1555,1610,1611,1612]);
 assert.equal(success.message,msg);
 assert.equal(success.result.status,'READY_FOR_INDEPENDENT_REVIEW');
 assert.equal(success.result.deploymentEnabled,false);
 assert.equal(success.result.reentryAuthorized,false);
 for(const times of [[1550,1555,1599,1611,1612],[1550,1555,1900,1901,1902],
  [1550,1620,1610,1621,1622],[1550,1555,1610,1609,1612]]){
  assert.equal(collect(times).result.status,'HOLD');
 }
 for(const patch of [{exclusive:false},{epoch:hash('replaced')},{adapter:hash('other')}]){
  assert.equal(collect([1550,1555,1610,1611,1612],patch).result.status,'HOLD');
 }
 const stale=collect([1550,1900]);
 assert.equal(stale.message,undefined);
 assert.equal(stale.result.status,'HOLD');
});

test('review broker binds a retrieved receipt to the current process and adapter',t=>{
 const {path,save,context,proof,trust,msg,archive}=trial(t,1540,true);
 save();
 const {controller,adapter,epoch,since,expires,exclusive,formerOwnersFenced,independentCustody}=trust;
 const policy={pair:archive.trust.pair,inventory:context.anchor,journalDigest:context.incident};
 const keys={...archive.trust,coordinator:trust.coordinator};
 const {request,recordedAt}=archive;
 // The archived keys and prospective keys must be consistent with the trusted inventory.
 const exchange=(action,data)=>{
  if(action==='retrieve')return {policy,request,recordedAt};
  if(action==='window')return {epoch,since,expires,exclusive,formerOwnersFenced,independentCustody};
  if(action==='review'&&data.message===msg)return proof;
  throw Error('unexpected authority call');
 };
 const authority=reviewAuthority({policy,keys,exchange},context,controller,adapter);
 assert.deepEqual(authority.archive.request,request);
 assert.equal(authority.readTrust().controller,controller);
 assert.equal(authority.readTrust().adapter,adapter);
 assert.throws(()=>reviewAuthority({policy,keys,exchange:()=>({request,recordedAt,policy:{...policy,inventory:'new'}})},context,controller,adapter));
 assert.throws(()=>reviewAuthority({policy,keys,exchange},context,controller,'unknown'));
 assert.equal(assessRequalification(path,context,{...authority,clock:()=>1550}).status,'READY_FOR_INDEPENDENT_REVIEW');
 const changed=reviewAuthority({policy,keys,exchange},context,controller,hash('changed'));
 assert.equal(assessRequalification(path,context,{...changed,clock:()=>1550}).status,'HOLD');
});
