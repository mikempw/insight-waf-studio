import {test} from 'node:test';
import assert from 'node:assert/strict';
import {mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {openJournal} from '../lib/execution-journal.mjs';
import {guardedOperation} from './rc59-controller.mjs';

function setup(t){
 const folder=mkdtempSync(join(tmpdir(),'rc59-'));
 const path=join(folder,'db');
 openJournal(path).close();
 t.after(()=>rmSync(folder,{recursive:true,force:true}));
 return path;
}
const ok=()=>({result:'OBSERVED'});
test('competing controllers cannot dispatch during inspection, setup, work or teardown',async t=>{
 const path=setup(t);
 for(const action of ['review58','journal50']){
  let attempted=false;
  await guardedOperation(path,action,async()=>{
   for(const name of ['review58','journal50','new-operation']){
    await assert.rejects(guardedOperation(path,name,()=>{attempted=true}),/busy or interrupted/);
   }
   return ok();
  });
  assert.equal(attempted,false);
  assert.deepEqual(await guardedOperation(path,'journal50',ok),ok());
 }
});
for(const fault of ['throw','unconfirmed','exit']){
 test('lost writer remains held after '+fault,async t=>{
  const path=setup(t);
  if(fault==='exit'){
   const program=`import {guardedOperation} from './test/rc59-controller.mjs';
    await guardedOperation(process.argv[1],'journal50',()=>process.exit(19))`;
   const r=spawnSync(process.execPath,['--input-type=module','-e',program,path],{timeout:5000});
   assert.equal(r.status,19);
  }else if(fault==='throw'){
   await assert.rejects(guardedOperation(path,'journal50',()=>{throw Error('lost channel')}),/lost channel/);
  }else await guardedOperation(path,'journal50',()=>({result:'HOLD'}));
  await assert.rejects(guardedOperation(path,'journal50',ok),/busy or interrupted/);
 });
}
test('read-only inspection failure rolls back the controller transaction',async t=>{
 const path=setup(t);
 await assert.rejects(guardedOperation(path,'review58',()=>{throw Error('inspection unavailable')}));
 assert.deepEqual(await guardedOperation(path,'review58',ok),ok());
});
