// Requires the packaged Temporal Server and installed delivery dependencies. No device.
import {test} from 'node:test';

import assert from 'node:assert/strict';
import {fork} from 'node:child_process';
import {once} from 'node:events';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {readFileSync,mkdtempSync,appendFileSync,rmSync} from 'node:fs';
import {setTimeout as sleep} from 'node:timers/promises';
import {DatabaseSync} from 'node:sqlite';

const receipt='a'.repeat(64);
if(process.send&&process.argv[2]==='interrupted'){
 const {startService}=await import(pathToFileURL(resolve('delivery/service.mjs')));
 // Simulate a frontend that answers namespace reads before the first
 // workflow can start. No BIG-IP action can be dispatched by this check.
 const {WorkflowClient}=await import(pathToFileURL(resolve('delivery/node_modules/@temporalio/client/lib/index.js')));
 const start=WorkflowClient.prototype.start;
 WorkflowClient.prototype.start=async function(){
  WorkflowClient.prototype.start=start;
  throw Error('Injected cold-start failure');
 };
 const home=process.argv[3],service=await startService({home,readStage:()=>null});
 const audit=new DatabaseSync(join(home,'deliveries.sqlite'),{readOnly:true});
 const checks=audit.prepare("SELECT stage FROM deliveries WHERE op='check' ORDER BY rowid").all();
 audit.close();
 assert.equal(checks[0].stage,'NOT_SENT');
 assert.equal(checks.at(-1).stage,'CHECKED');
 await service.submit('deploy',receipt,async()=>{
  appendFileSync(join(home,'write-count'),'1');
  process.send('sent');
  await new Promise(()=>{});
 });
}else test('real Temporal service persists history, survives worker loss, and never repeats an uncertain write',
 {timeout:230000},async()=>{
  const {startService}=await import(pathToFileURL(resolve('delivery/service.mjs')));
  const parent=mkdtempSync(join(tmpdir(),'studio-temporal-')),home=join(parent,'private');
  const {privatePaths}=await import(pathToFileURL(resolve('lib/controller-store.mjs')));
  privatePaths(home,[],true);
  const child=fork(new URL(import.meta.url),['interrupted',home],{execArgv:[],windowsHide:true});
  const closed=once(child,'exit');
  try{
   assert.equal(await Promise.race([once(child,'message').then(([v])=>v),closed.then(()=>false)]),'sent');
  }finally{child.kill('SIGKILL');await closed}
  await sleep(3500);
  const service=await startService({home,readStage:id=>id===receipt?'DISPATCHING':null});
  try{
   assert.equal(service.latest().stage,'UNCONFIRMED');
   assert.equal(readFileSync(join(home,'write-count'),'utf8'),'1');
   assert.equal(await service.confirmRecovery(),'UNCONFIRMED');
   privatePaths(home,['owner.sqlite','deliveries.sqlite','local-store.json']);
   assert.equal(readFileSync(join(home,'write-count'),'utf8'),'1');
   const restored=await service.submit('rollback',receipt,()=>({status:'RESTORED',receipt}));
   assert.equal(restored.status,'RESTORED');
   const recovered=await service.submit('deploy',receipt,()=>({status:'RECOVERED_FAILURE',reason:'SERVICE'}));
   assert.equal(recovered.status,'RECOVERED_FAILURE');
   const db=new DatabaseSync(join(home,'deliveries.sqlite'),{readOnly:true});
   try{
    assert.deepEqual(db.prepare("SELECT stage FROM deliveries WHERE op!='check' ORDER BY rowid").all()
     .map(r=>r.stage),['UNCONFIRMED','RESTORED','RECOVERED_FAILURE']);
   }finally{db.close()}
  }finally{await service.close()}
  rmSync(parent,{recursive:true,maxRetries:5});
 });
