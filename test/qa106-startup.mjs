// Run explicitly from an extracted 1.06 operator package:
// node --test /absolute/path/to/test/qa106-startup.mjs
// Real loopback PostgreSQL, Temporal and worker. No device or operator enrollment.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {registerHooks,syncBuiltinESMExports} from 'node:module';
import cp from 'node:child_process';
import {tmpdir} from 'node:os';
import {existsSync,readFileSync,mkdtempSync,realpathSync,rmSync} from 'node:fs';
import {join,resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';

const file=path=>pathToFileURL(resolve(path)).href;
const text=path=>readFileSync(path,'utf8');
const digest=path=>createHash('sha256').update(readFileSync(path)).digest('hex');
const store=file('lib/controller-store.mjs');

test('a stalled local poller is replaced once before writes, preserving the original controller and database',
 {timeout:260000},async t=>{
  assert.equal(JSON.parse(text('package.json')).version,'1.0.6');
  const parent=mkdtempSync(join(realpathSync(tmpdir()),'studio-cold106-'));
  const home=join(parent,'.insight-studio-controller','delivery');
  const pid=join(home,'postgres','data','postmaster.pid');
  const binding=join(home,'local-store.json');
  function snapshot(){
   const db=new DatabaseSync(join(home,'deliveries.sqlite'),{readOnly:true});
   try{return db.prepare('SELECT id,op,stage FROM deliveries ORDER BY rowid').all()}
   finally{db.close()}
  }
  function identity(){
   return [digest(binding),digest(join(home,'postgres','identity'))];
  }
  // Only redirect the controller store's home. Keep the real uid, ACL
  // checks and all package runtime paths, including both server binaries.
  const loader=registerHooks({resolve(name,ctx,next){
   if(ctx.parentURL===store&&name==='node:os'){
    const source="import os from 'node:os';export const userInfo=()=>({...os.userInfo(),homedir:"+
     JSON.stringify(parent)+"});";
    return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent(source)};
   }
   return next(name,ctx);
  }});
  t.after(()=>loader.deregister());
  const {controllerDir,enrollmentDir,privatePaths}=await import(store);
  assert.equal(controllerDir,join(parent,'.insight-studio-controller'));
  assert.equal(enrollmentDir,join(parent,'.insight-studio-live'));
  privatePaths(controllerDir,[],true);
  const control=await import(file('delivery/controller.mjs'));
  const {Worker}=await import(file('delivery/node_modules/@temporalio/worker/lib/index.js'));
  const {WorkflowClient}=await import(file('delivery/node_modules/@temporalio/client/lib/index.js'));
  const guardians=[],attempts=[],accepted=[],writes=[];
  const originalFork=cp.fork,create=Worker.create,start=WorkflowClient.prototype.start;
  // Observe service process boundaries. Refuse a second attempt if the
  // previous owner did not cleanly close its local cluster.
  cp.fork=function(script,...args){
   if(script?.href!==file('delivery/sidecar.mjs'))return originalFork.call(this,script,...args);
   assert.ok(guardians.length<2);
   if(guardians.length){
    assert.equal(guardians[0].exitCode,0);
    assert.ok(!existsSync(pid));
    assert.deepEqual(identity(),attempts[0].identity);
    assert.deepEqual(snapshot().map(r=>[r.op,r.stage]),[['check','NOT_SENT']]);
   }
   const guardian=originalFork.call(this,script,...args);
   guardians.push(guardian);
   return guardian;
  };
  syncBuiltinESMExports();
  WorkflowClient.prototype.start=async function(...args){
   const handle=await start.apply(this,args);
   accepted.push({id:args[1].workflowId,at:performance.now()});
   return handle;
  };
  // Keep the server and actual client requests intact. The first worker
  // listens to an empty queue, leaving the genuine startup task unpolled.
  Worker.create=async function(options){
   assert.equal(options.taskQueue,JSON.parse(text(binding)).queue);
   const attempt={queue:options.taskQueue,identity:identity()};
   attempts.push(attempt);
   const config=attempts.length===1?{...options,taskQueue:options.taskQueue+'-unavailable'}:options;
   attempt.worker=await create.call(this,config);
   return attempt.worker;
  };
  try{
   const receipt='a'.repeat(64);
   const effect=op=>async()=>{
    writes.push(op);
    return {status:op==='deploy'?'RETAINED':'RESTORED',receipt};
   };
   const starting=control.startDelivery();
   assert.throws(()=>control.deliver('deploy',receipt,effect('deploy')),/TEMPORAL_UNAVAILABLE/);
   await starting;
   assert.deepEqual(await control.deliveryStatus(),{state:'READY',mode:'LOCAL',last:null});
   assert.equal(guardians.length,2);
   assert.equal(attempts.length,2);
   assert.equal(accepted.length,2);
   assert.ok(accepted[1].at-accepted[0].at>=49000,'The real poll deadline must expire');
   assert.equal(attempts[0].queue,attempts[1].queue);
   assert.deepEqual(attempts[0].identity,attempts[1].identity);
   assert.deepEqual(snapshot().map(r=>r.id),accepted.map(r=>r.id));
   assert.deepEqual(writes,[]);
   // The second worker may now receive the abandoned task. It must
   // reconcile to NOT_SENT and have no access to the old authorization.
   const client=attempts[1].worker.client;
   const previous=client.workflow.getHandle(accepted[0].id);
   assert.equal(await client.connection.withDeadline(Date.now()+60000,()=>previous.result()),'NOT_SENT');
   assert.deepEqual(snapshot().map(r=>[r.op,r.stage]),[['check','NOT_SENT'],['check','CHECKED']]);
   await control.deliver('deploy',receipt,effect('deploy'));
   await control.deliver('rollback',receipt,effect('rollback'));
   assert.deepEqual(writes,['deploy','rollback']);
   assert.deepEqual(snapshot().map(r=>[r.op,r.stage]),[
    ['check','NOT_SENT'],['check','CHECKED'],['deploy','RETAINED'],['rollback','RESTORED']]);
   assert.equal(new Set(accepted.map(r=>r.id)).size,4);
   assert.equal(accepted.length,4);
   assert.ok(!existsSync(enrollmentDir));
  }finally{
   Worker.create=create;
   WorkflowClient.prototype.start=start;
   cp.fork=originalFork;
   syncBuiltinESMExports();
   await control.stopDelivery();
   if(guardians.every(g=>g.exitCode===0)&&!existsSync(pid)&&!existsSync(enrollmentDir)&&realpathSync(parent)===parent)
    rmSync(parent,{recursive:true,maxRetries:4});
  }
  assert.equal(guardians[1].exitCode,0);
  assert.ok(!existsSync(parent));
 });
