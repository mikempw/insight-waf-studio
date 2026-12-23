import test from 'node:test';
import assert from 'node:assert/strict';
import {generateKeyPairSync} from 'node:crypto';
import {DatabaseSync} from 'node:sqlite';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openJournal,claimDispatch} from '../lib/execution-journal.mjs';

const plan={requestId:'rc88-pinned',author:'maker',target:'fixture-ve',operation:'ltm.pool.modify',
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:2,
 ...Object.fromEntries(['baseline','expected','profile','postProfile','proposal','inverse','servicePlan','adapter']
  .map((field,i)=>[field,String(i+1).repeat(64)]))};
const keys=()=>({observer:generateKeyPairSync('ed25519').publicKey,reviewer:generateKeyPairSync('ed25519').publicKey});
const original=keys();
function setup(t,pinned=true){
 const dir=mkdtempSync(join(tmpdir(),'studio-rc88-pins-')),path=join(dir,'test.sqlite');
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const open=recoveryKeys=>{
  const j=openJournal(path,{clock:()=>500,recoveryKeys});
  t.after(()=>j.close());
  return j;
 };
 const j=open(pinned?original:undefined);
 const scope=j.approve(plan,'reviewer',900);
 const db=new DatabaseSync(path);
 t.after(()=>db.close());
 return {j,scope,open,db};
}

test('starting a pinned approval requires both original signers and a saved plan',t=>{
 const {j,scope,open}=setup(t);
 for(const candidate of [undefined,keys(),{observer:original.reviewer,reviewer:original.observer}]){
  assert.throws(()=>open(candidate).begin(plan),/Recovery authority/);
  assert.equal(j.approval(scope).consumed,false);
 }
 assert.equal(open(original).begin({...plan}),scope);
 const other=setup(t,false);
 assert.throws(()=>other.open(original).begin(plan),/Recovery authority/);
});

for(const stage of ['begin','dispatch']){
 test(stage+' stops on lost or substituted plan, signer or challenge',t=>{
  const {j,scope,db}=setup(t);
  if(stage==='dispatch'){
   j.begin(plan);
   j.record(scope,'APPLYING');
  }
  const attempt=()=>stage==='begin'?j.begin(plan):claimDispatch(j,scope,'apply');
  const before=j.history(scope);
  const saved=db.prepare('SELECT * FROM recovery_authorities').get();
  for(const sql of [
   'DELETE FROM recovery_plans',
   "UPDATE recovery_plans SET plan='bad json'",
   "UPDATE recovery_plans SET plan=json_set(plan,'$.target','other')",
   "UPDATE recovery_plans SET plan=json_set(plan,'$.inverse','invalid')",
   "UPDATE recovery_plans SET plan=plan||' '",
   'UPDATE recovery_authorities SET observer=reviewerKey',
   'UPDATE recovery_authorities SET reviewerKey=observer',
   "UPDATE recovery_authorities SET challenge='unexpected'",
   'DELETE FROM recovery_plans; DELETE FROM recovery_authorities'
  ]){
   db.exec(sql);
   assert.throws(attempt,/Recovery (authority|plan)/,sql);
   assert.deepEqual(j.history(scope),before);
   db.exec('DELETE FROM recovery_plans; DELETE FROM recovery_authorities');
   db.prepare('INSERT INTO recovery_authorities(scope,observer,reviewerKey) VALUES(?,?,?)')
    .run(scope,saved.observer,saved.reviewerKey);
   db.prepare('INSERT INTO recovery_plans VALUES(?,?)').run(scope,JSON.stringify(plan));
  }
 });
}

test('loss after dispatch does not stop the one-shot inverse or allow a clean terminal state',t=>{
 const {j,scope,db}=setup(t);
 j.begin(plan);
 j.record(scope,'APPLYING');
 claimDispatch(j,scope,'apply');
 db.exec('DELETE FROM recovery_plans');
 j.record(scope,'APPLIED');
 j.record(scope,'RESTORING');
 claimDispatch(j,scope,'inverse');
 assert.throws(()=>claimDispatch(j,scope,'inverse'));
 j.record(scope,'RESTORED');
 for(const end of ['VERIFIED','RECOVERED_FAILURE'])assert.throws(()=>j.record(scope,end),/Recovery plan/);
 j.record(scope,'QUARANTINED');
 assert.deepEqual(j.pending(),[{target:plan.target,scope,state:'QUARANTINED'}]);
});
