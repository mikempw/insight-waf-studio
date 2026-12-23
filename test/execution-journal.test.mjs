import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {openJournal} from '../lib/execution-journal.mjs';

const plan={
 requestId:'case1',author:'maker',target:'ve-a',operation:'ltm.pool.modify',probeCount:1,postProfile:'9'.repeat(64),expected:'7'.repeat(64),
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',profile:'1'.repeat(64),
 baseline:'2'.repeat(64),proposal:'3'.repeat(64),inverse:'4'.repeat(64),
 servicePlan:'5'.repeat(64),adapter:'6'.repeat(64)
};
function setup(t){
 const dir=mkdtempSync(join(tmpdir(),'studio-journal-'));
 t.after(()=>rmSync(dir,{recursive:true,force:true}));
 const path=join(dir,'journal.sqlite');
 let now=100;
 const open=()=>openJournal(path,{clock:()=>now});
 return {open,set:n=>{now=n}};
}

test('approval requires an independent reviewer and binds the entire plan',t=>{
 const {open}=setup(t), j=open();
 try{
  for(const reviewer of ['MAKER','','fake id',null])assert.throws(()=>j.approve(plan,reviewer,200));
  for(const end of [100,600101,NaN])assert.throws(()=>j.approve(plan,'peer',end));
  const scope=j.approve(plan,'peer',200);
  for(const field of Object.keys(plan))assert.throws(()=>j.begin({...plan,[field]:'f'.repeat(64)}));
  assert.deepEqual(j.approval(scope),{scope,at:100,reviewer:'peer',expires:200,consumed:false,purpose:'rehearsal'});
  assert.equal(j.begin(plan),scope);
  assert.equal(j.approval(scope).consumed,true);
  assert.throws(()=>j.begin(plan));
  assert.throws(()=>j.approve(plan,'peer',201));
  assert.throws(()=>j.record(scope,'VERIFIED'));
  assert.throws(()=>j.record(scope,'secret payload'));
  j.record(scope,'CANCELLED');
  assert.deepEqual(j.history(scope).map(e=>e.event),['APPROVED','STARTED','CANCELLED']);
  assert.throws(()=>j.begin(plan));
 }finally{j.close()}
});

test('lock conflict rolls back approval consumption and holds until verification',t=>{
 const {open,set}=setup(t), a=open(), b=open();
 try{
  const scope=a.approve(plan,'peer',200);
  const next={...plan,target:'VE-A',requestId:'case2'};
  const other=b.approve(next,'peer',500);
  a.begin(plan);
  a.record(scope,'APPLYING');
  set(300);
  for(const event of ['APPLIED','PROBED','RESTORING','RESTORED','VERIFIED']){
   assert.throws(()=>b.begin(next));
   assert.equal(b.approval(other).consumed,false);
   assert.throws(()=>b.record(scope,event));
   a.record(scope,event);
  }
  assert.deepEqual(b.pending(),[]);
  assert.equal(b.begin(next),other);
 }finally{a.close();b.close()}
});

test('interruption survives reopen and ambiguous outcomes retain quarantine',t=>{
 const {open}=setup(t), a=open();
 const scope=a.approve(plan,'peer',200);
 a.begin(plan);
 a.record(scope,'APPLYING');
 a.close();
 const b=open();
 try{
  assert.deepEqual(b.pending(),[{scope,target:plan.target,state:'APPLYING'}]);
  assert.throws(()=>b.record(scope,'APPLIED'));
  b.record(scope,'QUARANTINED');
  for(const e of ['VERIFIED','CANCELLED','RESTORING'])assert.throws(()=>b.record(scope,e));
  const next={...plan,requestId:'case2'};
  b.approve(next,'peer',200);
  assert.throws(()=>b.begin(next));
 }finally{b.close()}
 const c=open();
 try{assert.equal(c.pending()[0].state,'QUARANTINED')}finally{c.close()}
});

test('clock rollback and expired approvals block forward use',t=>{
 const {open,set}=setup(t), j=open();
 try{
  const scope=j.approve(plan,'peer',200);
  set(99);
  assert.throws(()=>j.begin(plan));
  set(200);
  assert.throws(()=>j.begin(plan));
  set(150);
  assert.throws(()=>j.begin(plan));
  assert.equal(j.approval(scope).consumed,false);
  set(201);
  const next={...plan,requestId:'case2'};
  const second=j.approve(next,'peer',250);
  j.begin(next);
  set(250);
  assert.throws(()=>j.record(second,'APPLYING'));
  j.record(second,'CANCELLED');
 }finally{j.close()}
});

test('proof expiring while waiting for a target prevents the apply event',t=>{
 const {open,set}=setup(t), j=open();
 try{
  const scope=j.approve(plan,'peer',300);
  j.begin(plan);
  set(200);
  assert.throws(()=>j.record(scope,'APPLYING',200));
  assert.equal(j.history(scope).at(-1).event,'STARTED');
  j.record(scope,'CANCELLED');
 }finally{j.close()}
});
