// Disposable fixture journals only. No device, user journal or broker socket.
import {guardedReview} from './rc65-ceremony.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {copyFileSync,renameSync} from 'node:fs';
import {setup} from './rc64-disposition-fixture.mjs';
import {prepareDisposition} from '../lib/retirement-handoff.mjs';
import {controllerSchema} from '../lib/journal-extensions.mjs';

const inventory='b'.repeat(64);
function fixture(t){
 const {db,path,archive,save}=setup(t);
 const {pair,journalDigest}=archive.trust;
 const observation=archive.request.observation;
 const calls=[];
 const channel={
  policy:{pair,journalDigest,inventory},
  exchange(action,data){
   calls.push(action);
   assert.equal(action,'prepare');
   assert.deepEqual(data,{observation,inventory});
   return 'READY';
  }
 };
 const clock={now:750};
 const options={clock:()=>clock.now,sleep:async ms=>{clock.now+=ms}};
 const run=()=>prepareDisposition(path,observation,inventory,channel,options);
 return {db,path,channel,calls,clock,options,run,observation,save};
}

test('only explicit WAITING permits polling and READY never records a decision',async t=>{
 const f=fixture(t);
 const check=f.channel.exchange;
 const available=()=>f.db.exec('BEGIN EXCLUSIVE; ROLLBACK');
 f.channel.exchange=(action,data)=>{
  available();
  check(action,data);
  return f.calls.length===3?'READY':'WAITING';
 };
 f.options.sleep=async ms=>{available();f.clock.now+=ms};
 assert.equal(await f.run(),'READY');
 assert.deepEqual(f.calls,['prepare','prepare','prepare']);
 assert.equal(f.db.prepare("SELECT count(*) AS n FROM rehearsals WHERE state='QUARANTINED'").get().n,2);
 assert.equal(f.db.prepare("SELECT count(*) AS n FROM sqlite_schema WHERE name='incident_retirements'").get().n,0);
});

test('a transport error or malformed reply stops the handoff immediately',async t=>{
 const f=fixture(t);
 for(const reply of [undefined,'BOUND','DENIED',true,{body:'READY'},new Error('timeout')]){
  let calls=0;
  f.channel.exchange=()=>{
   calls++;
   if(reply instanceof Error)throw reply;
   return reply;
  };
  await assert.rejects(f.run());
  assert.equal(calls,1);
 }
});

test('freshness runs from inspection start and reserves ten seconds even after a slow reply',async t=>{
 const f=fixture(t);
 const limit=f.observation.started+50000;
 for(const now of [limit,limit+1,NaN,f.observation.finished-1]){
  f.clock.now=now;
  await assert.rejects(f.run());
 }
 assert.equal(f.calls.length,0);
 f.clock.now=limit-1;
 const exchange=f.channel.exchange;
 f.channel.exchange=(...args)=>{f.clock.now=limit;return exchange(...args)};
 await assert.rejects(f.run());
 assert.equal(f.calls.length,1);
});

test('polling stops on a stalled clock, regression, or a waiting authority running out of time',async t=>{
 const f=fixture(t);
 const exchange=f.channel.exchange;
 f.channel.exchange=(...args)=>{exchange(...args);return 'WAITING'};
 for(const delta of [-1,0,60000]){
  f.options.sleep=async()=>{f.clock.now+=delta};
  f.clock.now=750;
  f.calls.length=0;
  await assert.rejects(f.run());
  assert.equal(f.calls.length,1);
 }
 f.clock.now=f.observation.started+49000;
 f.options.sleep=async ms=>{f.clock.now+=ms};
 f.calls.length=0;
 await assert.rejects(f.run());
 assert.equal(f.calls.length,2);
});

test('unmatched pair, inventory, history and invalid observations cannot be handed off',async t=>{
 for(const change of [
  f=>f.channel.policy.pair.reverse(),
  f=>f.channel.policy.inventory='c'.repeat(64),
  f=>f.channel.policy.journalDigest='d'.repeat(64),
  f=>f.observation.unchanged=false,
  f=>f.observation.historicalRecoveryVerified=true,
  f=>f.observation.extra=true,
  f=>f.db.exec(controllerSchema+"; INSERT INTO lab_controller VALUES(1,'owner','review',100)"),
  f=>f.save()
 ]){
  const f=fixture(t);
  change(f);
  await assert.rejects(f.run());
  assert.equal(f.calls.length,0);
 }
});

test('replacement, state changes, or altered bindings invalidate an in-flight READY',async t=>{
 for(const mutate of [
  f=>{renameSync(f.path,f.path+'.old');copyFileSync(f.path+'.old',f.path)},
  f=>f.db.exec('UPDATE rehearsal_clock SET watermark=18'),
  f=>f.db.exec(controllerSchema+"; INSERT INTO lab_controller VALUES(1,'owner','review',100)"),
  f=>f.observation.evidence='a'.repeat(64),
  f=>f.channel.policy.pair.reverse(),
  f=>f.clock.now--
 ]){
  const f=fixture(t);
  const exchange=f.channel.exchange;
  f.channel.exchange=(...args)=>{const result=exchange(...args);mutate(f);return result};
  await assert.rejects(f.run());
  assert.deepEqual(f.calls,['prepare']);
 }
});

test('prospective inspection holds the writer slot only during inspection and refuses subsequent drift',async t=>{
 const {db,path}=setup(t);
 db.exec('PRAGMA busy_timeout=0');
 const report={assessment:{quarantines:2,reentryAuthorized:false,deploymentEnabled:false}};
 const inspect=()=>{
  assert.throws(()=>db.exec('BEGIN IMMEDIATE'),/locked/);
  return report;
 };
 assert.equal(await guardedReview(path,inspect,sample=>{
  db.exec('BEGIN IMMEDIATE; ROLLBACK');
  return sample;
 }),report);
 await assert.rejects(guardedReview(path,inspect,()=>({assessment:{...report.assessment,reentryAuthorized:true}})));
 await assert.rejects(guardedReview(path,inspect,sample=>{
  db.exec('UPDATE rehearsal_clock SET watermark=watermark+1');
  return sample;
 }),/Reinspection/);
});
