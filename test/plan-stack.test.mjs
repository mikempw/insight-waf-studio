// Local journal and MCP status/rejection paths only. No transport is available.
import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {hash} from '../lib/live-verify.mjs';
import {planJournal} from '../lib/plan-journal.mjs';
import {callPlan} from '../lib/plan-mcp.mjs';
import {serviceBatch,editBatch} from './wizard-ltm-qualification.mjs';
import {attachBatch} from './wizard-profile-qualification.mjs';

const target=hash('standalone'),actor=hash('operator');
const plans=[serviceBatch,editBatch,attachBatch].map((change,i)=>({
 kind:'wizard-v1',format:2,target,actor,boot:hash('boot'),change,undo:'synthetic inverse '+i,
 original:hash('state '+i),changed:hash('state '+(i+1))
}));
function host(db,user=actor){
 return {db,target,actor:user,confirm(){},get guest(){assert.fail('Unexpected device transport')}};
}
function retain(j,id){
 j.move(id,'REVIEWED','DISPATCHING');
 j.move(id,'DISPATCHING','RETAINED');
}
function restore(j,id){
 j.move(id,'RETAINED','RESTORING');
 j.move(id,'RESTORING','RESTORED');
}

test('three receipts expose only the top change and restore each parent exactly once',async t=>{
 const db=new DatabaseSync(':memory:');
 t.after(()=>db.close());
 const j=planJournal(db),ids=[],operator=host(db);
 const status=()=>callPlan('status',{},operator);
 for(const plan of plans){
   const id=j.issue(plan),stale=j.issue(plan);
   assert.equal(j.current(target)?.id,ids.at(-1));
   retain(j,id);
   if(ids.length)assert.equal(j.read(ids.at(-1)).stage,'COVERED');
   ids.push(id);
   assert.equal(j.read(stale).stage,'SUPERSEDED');
   for(const receipt of [stale,id])await assert.rejects(callPlan('deploy',{receipt},operator),/CONSUMED/);
   assert.deepEqual(await status(),{status:'RETAINED',receipt:id,change:plan.change,undo:plan.undo});
 }
 const [first,second,third]=ids;
 for(const receipt of [first,second]){
   await assert.rejects(callPlan('rollback',{receipt},operator),/CONSUMED/);
   assert.throws(()=>j.move(receipt,'COVERED','RESTORING'),/INVALID_TRANSITION/);
 }
 await assert.rejects(callPlan('status',{},host(db,hash('other'))),/PENDING/);
 assert.equal((await status()).receipt,third);
 for(let i=2;i>=0;i--){
   const receipt=ids[i];
   restore(j,receipt);
   await assert.rejects(callPlan('rollback',{receipt},operator),/CONSUMED/);
   const parent=plans[i-1];
   assert.deepEqual(await status(),parent?
    {status:'RETAINED',receipt:ids[i-1],change:parent.change,undo:parent.undo}:{status:'AVAILABLE'});
   const stages=db.prepare('SELECT stage FROM history WHERE id=? ORDER BY rowid').all(receipt).map(r=>r.stage);
   assert.deepEqual(stages,['REVIEWED','DISPATCHING','RETAINED',...(i<2?['COVERED','RETAINED']:[]),'RESTORING','RESTORED']);
 }
});

test('a changed parent, stale review or failed child cannot bypass the retained stack',()=>{
 const db=new DatabaseSync(':memory:');
 try{
   const j=planJournal(db),first=j.issue(plans[0]);
   retain(j,first);
   const second=j.issue(plans[1]);
   retain(j,second);
   for(const key of ['actor','boot','original','kind']){
     assert.throws(()=>j.issue({...plans[2],[key]:hash('different')}),/PENDING/);
   }
   const third=j.issue(plans[2]);
   j.move(third,'REVIEWED','DISPATCHING');
   assert.throws(()=>j.move(third,'DISPATCHING','RESTORED'),/INVALID_TRANSITION/);
   j.move(third,'DISPATCHING','RESTORING');
   assert.equal(j.read(second).stage,'COVERED');
   j.move(third,'RESTORING','RESTORED');
   assert.equal(j.current(target).id,second);
   const pending=j.issue(plans[2]);
   restore(j,second);
   assert.throws(()=>retain(j,pending),/PENDING|DRIFT/);
   assert.equal(j.current(target).id,first);
   restore(j,first);
   assert.throws(()=>retain(j,pending),/DRIFT/);
   assert.equal(j.current(target),undefined);
 }finally{db.close()}
});

for(const stage of ['DISPATCHING','RESTORING']){
 test('process exit during '+stage+' leaves the third receipt unresolved and both parents covered',async t=>{
   const dir=mkdtempSync(join(tmpdir(),'studio-plan-stack-')),file=join(dir,'journal.sqlite');
   t.after(()=>rmSync(dir,{recursive:true,force:true}));
   const db=new DatabaseSync(file);
   let ids;
   try{
     const j=planJournal(db);
     ids=plans.map((plan,i)=>{
       const id=j.issue(plan);
       if(i<2||stage==='RESTORING')retain(j,id);
       return id;
     });
   }finally{db.close()}
   const receipt=ids[2],from=stage==='DISPATCHING'?'REVIEWED':'RETAINED';
   const child=spawnSync(process.execPath,['--input-type=module','--eval',`
     import {DatabaseSync} from 'node:sqlite';
     import {planJournal} from ${JSON.stringify(new URL('../lib/plan-journal.mjs',import.meta.url).href)};
     const j=planJournal(new DatabaseSync(process.argv[1]));
     j.move(process.argv[2],process.argv[3],process.argv[4]);
     process.exit(43);
   `,file,receipt,from,stage],{encoding:'utf8',timeout:15000,windowsHide:true});
   assert.equal(child.status,43,child.stderr);
   const reopened=new DatabaseSync(file);
   try{
     const j=planJournal(reopened),operator=host(reopened);
     assert.deepEqual(await callPlan('status',{},operator),{status:stage,receipt,change:plans[2].change,undo:plans[2].undo});
     assert.throws(()=>j.issue({...plans[2],original:plans[2].changed}),/PENDING/);
     for(const id of ids){
       for(const action of ['deploy','rollback'])await assert.rejects(callPlan(action,{receipt:id},operator),/CONSUMED/);
       assert.equal(j.read(id).stage,id===receipt?stage:'COVERED');
     }
     assert.equal(j.current(target).id,receipt);
   }finally{reopened.close()}
 });
}
