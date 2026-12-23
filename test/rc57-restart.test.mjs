import test from 'node:test';
import assert from 'node:assert/strict';
import {randomBytes,generateKeyPairSync} from 'node:crypto';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {once} from 'node:events';
import {spawn} from 'node:child_process';
import {openJournal} from '../lib/execution-journal.mjs';
import {DatabaseSync} from 'node:sqlite';
import {labAuthority,assertLabClear,requireLabClear} from './rc57-authority.mjs';
import {confirmRecovery,syntheticFence} from './rc56-recovery.mjs';

const plan={author:'operator',target:'sandbox',requestId:'restart',ha:'Standalone',
 version:'17.5.1.6',build:'0.0.25',operation:'ltm.pool.modify',probeCount:16,
 ...Object.fromEntries(['baseline','expected','profile','postProfile','proposal','inverse','servicePlan','adapter']
  .map((key,i)=>[key,String(i+1).repeat(64)]))};

test('recover from the persisted plan and encrypted signers after abrupt controller death',
 {skip:process.platform!=='linux'},async t=>{
 const dir=mkdtempSync(join(tmpdir(),'restart-')),db=dir+'/journal.sqlite';
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const a=randomBytes(32),b=randomBytes(32);
 const child=spawn(process.execPath,['--input-type=module','-e',`
 import {readFileSync} from 'node:fs';
 import {createSigners} from './lib/recovery-custody.mjs';
 import {openJournal,claimDispatch} from './lib/execution-journal.mjs';
 import {labAuthority} from './test/rc57-authority.mjs';
 const dir=process.argv[1],p=JSON.parse(process.argv[2]);
 const a=readFileSync(3),b=readFileSync(4);
 createSigners(dir+'/observer.key',a,dir+'/reviewer.key',b);
 const j=openJournal(dir+'/journal.sqlite',labAuthority(dir,a,b));
 const scope=j.approve(p,'fixture-reviewer',Date.now()+60000);
 j.begin(p);
 j.record(scope,'APPLYING');
 claimDispatch(j,scope,'apply');
 process.kill(process.pid,'SIGKILL');
 `,dir,JSON.stringify(plan)],{stdio:['ignore','ignore','inherit','pipe','pipe'],timeout:10000});
 const closed=once(child,'close');
 child.stdio[3].end(a);
 child.stdio[4].end(b);
 assert.equal((await closed)[1],'SIGKILL');
 const j=openJournal(db);
 t.after(()=>j.close());
 const [{scope,state}]=j.pending();
 assert.equal(state,'APPLYING');
 assert.throws(()=>j.record(scope,'APPLIED'));
 j.record(scope,'QUARANTINED');
 const restored=j.recoveryPlan(scope);
 assert.deepEqual(restored,plan);
 assert.throws(()=>labAuthority(dir,b,a));
 const view={version:restored.version,build:restored.build,ha:restored.ha,active:true,ready:true,
  settled:true,running:restored.baseline,profile:restored.profile};
 await assert.rejects(confirmRecovery(restored,db,labAuthority(dir,a,b),()=>view,()=>{}),/coordinator/);
 assert.equal(j.pending().length,1);
 const outcome=await confirmRecovery(restored,db,{...labAuthority(dir,a,b),...syntheticFence()},()=>view,async()=>{
  await new Promise(r=>setTimeout(r,5));
  return {status:'PASS',servicePlan:restored.servicePlan,required:16,passed:16,failedAttempts:0};
 });
 assert.equal(outcome.status,'RECOVERED_FAILURE');
 assert.equal(outcome.deploymentEnabled,false);
 assert.equal(j.recoveryPlan(scope),null);
 assert.deepEqual(j.pending(),[]);
});

test('damaged persisted plan cannot recover by substituting an in-memory copy',t=>{
 const dir=mkdtempSync(join(tmpdir(),'damaged-')),db=dir+'/journal.sqlite';
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const {publicKey:observer}=generateKeyPairSync('ed25519');
 const {publicKey:reviewer}=generateKeyPairSync('ed25519');
 const j=openJournal(db,{recoveryKeys:{observer,reviewer}});
 t.after(()=>j.close());
 const scope=j.approve(plan,'reviewer',Date.now()+60000);
 j.begin(plan);
 j.record(scope,'QUARANTINED');
 const fault=new DatabaseSync(db);
 fault.prepare('UPDATE recovery_plans SET plan=?').run(JSON.stringify({...plan,target:'other'}));
 fault.close();
 assert.throws(()=>j.recoveryPlan(scope),/Invalid recovery plan/);
 assert.throws(()=>j.reconcile(plan,{}),/Invalid recovery plan/);
 assert.equal(j.pending()[0].state,'QUARANTINED');
});

test('the two-VE lab refuses alternate write tools while a controller owns or lost a lease',()=>{
 const db=new DatabaseSync(':memory:');
 try{
  assert.throws(()=>assertLabClear(db));
  db.exec("CREATE TABLE rehearsals(state TEXT); INSERT INTO rehearsals VALUES('VERIFIED')");
  assertLabClear(db);
  for(const state of ['APPLYING','STARTED','RESTORING','QUARANTINED','UNKNOWN',null]){
   db.prepare('UPDATE rehearsals SET state=?').run(state);
   assert.throws(()=>assertLabClear(db),/No device change attempted/);
  }
  requireLabClear('current54');
 }finally{db.close()}
});
