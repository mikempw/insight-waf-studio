import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {fork} from 'node:child_process';
import {once} from 'node:events';
import {dirname,join} from 'node:path';
import {setup} from './rc64-disposition-fixture.mjs';
import {broker,disposition} from '../lib/disposition-broker.mjs';
import {auditDisposition} from '../lib/incident-audit.mjs';
import {isInspection} from './rc57-authority.mjs';
import {guardedOperation} from './rc59-controller.mjs';

const inventory='b'.repeat(64);
const encode=key=>key.export({format:'der',type:'spki'}).toString('base64');
for(const scenario of ['valid','archive-loss','revoked','replay',
 'missing','different-time','different-policy','different-request','replay-read']){
 test('independent disposition exchange '+scenario,{skip:process.platform!=='linux'},async t=>{
  const {db,path,archive}=setup(t);
  const {trust,request}=archive;
  const socket=join(dirname(path),'broker');
  const child=fork(new URL('./rc65-authority-fixture.mjs',import.meta.url),[],{env:{},execArgv:[]});
  t.after(()=>child.kill());
  const next=()=>once(child,'message',{signal:AbortSignal.timeout(10000)});
  const ready=next();
  child.send({socket,request,scenario});
  const [{key}]=await ready;
  const policy={inventory,journalDigest:trust.journalDigest,pair:trust.pair,broker:key,coordinator:encode(generateKeyPairSync("ed25519").publicKey),
   observer:encode(trust.observer),reviewer:encode(trust.reviewer),disposition:encode(trust.disposition)};
  assert.throws(()=>broker({...policy,observer:key},socket));
  const channel=broker(policy,socket);
  const run=()=>disposition(path,request.observation,inventory,channel,()=>750);
  await guardedOperation(path,'review64',()=>({result:'OBSERVED'}));
  if(scenario==='valid'){
   const copy=next();
   assert.deepEqual(run(),{status:'RETIRED_UNVERIFIED',historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false});
   const [{stored}]=await copy;
   assert.deepEqual(stored,{policy,recordedAt:750,request});
   assert.equal(auditDisposition(path,{...stored,trust},751).disposition,'VERIFIED_ARCHIVE');
   assert.throws(run);
  }else{
   assert.throws(run);
   assert.equal(db.prepare("SELECT count(*) n FROM sqlite_schema WHERE name='incident_retirements'").get().n,0);
  }
  assert.equal(db.prepare("SELECT count(*) n FROM rehearsals WHERE state='QUARANTINED'").get().n,2);
  let dispatched=false;
  await assert.rejects(guardedOperation(path,'journal50',()=>{dispatched=true}),/Pending lab incident/);
  assert.equal(dispatched,false);
 });
}

test('only the fixed review path can run as a controller inspection',()=>{
 assert.equal(isInspection('review65'),true);
 assert.equal(isInspection('disposition65'),false);
 assert.equal(isInspection('review65-write'),false);
});

test('a stale observation or substituted inventory cannot reach an independent signatory',t=>{
 const {path,archive}=setup(t);
 let calls=0;
 const channel={policy:{inventory},exchange:()=>{calls++}};
 assert.throws(()=>disposition(path,archive.request.observation,'c'.repeat(64),channel,()=>750));
 assert.throws(()=>disposition(path,archive.request.observation,inventory,channel,()=>60750));
 assert.equal(calls,0);
});

test('disposition checks original pair, trace and fresh observation before attestation',t=>{
 const {path,archive:{request:{observation},trust:{pair,journalDigest}}}=setup(t);
 const policy={inventory,pair,journalDigest};
 let calls=0;
 const run=(sample,pins)=>disposition(path,sample,inventory,{policy:pins,exchange:()=>calls++},()=>750);
 assert.throws(()=>run(observation,{...policy,journalDigest:'0'.repeat(64)}));
 assert.throws(()=>run(observation,{...policy,pair:[...pair].reverse()}));
 const decision={status:'HOLD',reason:'INDEPENDENT_FENCE_AND_REVIEW_REQUIRED',
  historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false};
 assert.throws(()=>run({...observation,decision},policy));
 assert.equal(calls,0);
});
