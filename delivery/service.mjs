import {fork} from 'node:child_process';
import {once} from 'node:events';
import {setTimeout as delay} from 'node:timers/promises';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {DatabaseSync} from 'node:sqlite';
import {present,privatePaths,writePrivate} from '../lib/controller-store.mjs';
import {deliveryLedger} from './ledger.mjs';
import {Client,Connection} from '@temporalio/client';
import {Worker,Runtime,NativeConnection,DefaultLogger} from '@temporalio/worker';
import {Context} from '@temporalio/activity';

function bounded(promise,ms){
 let timer;
 return Promise.race([promise,new Promise((_,reject)=>{
  timer=setTimeout(()=>reject(Error('DELIVERY_UNCONFIRMED')),ms);
 })]).finally(()=>clearTimeout(timer));
}
function secureOptions(address,dir){
 return {address,tls:{serverRootCACertificate:readFileSync(join(dir,'ca.pem')),
  clientCertPair:{crt:readFileSync(join(dir,'client.pem')),key:readFileSync(join(dir,'client.key'))}}};
}
export async function startService({home,readStage,external,onFailure=()=>{},signal}){
 privatePaths(home);
 const lock=join(home,'owner.sqlite');
 if(!present(lock))writePrivate(lock,'');
 privatePaths(home,['owner.sqlite']);
 const lease=new DatabaseSync(lock);
 let db,guardian,exited,connection,native,worker,running,failed=false,closing=false,ready=false;
 const disconnect=()=>{if(guardian?.connected)guardian.disconnect()};
 const abortStartup=()=>{if(!ready)disconnect()};
 const fail=()=>{if(!closing&&!failed){failed=true;onFailure()}};
 async function close(){
  if(closing)return;
  closing=true;
  // A startup probe has no authority to write. If the SDK cannot drain
  // it, release this guardian before the launcher's shutdown deadline.
  // A ready worker must instead finish its active transaction normally.
  const timer=ready?null:setTimeout(disconnect,12000);
  try{
   if(worker?.getState()==='RUNNING')worker.shutdown();
   const drain=async()=>{
    await running?.catch(()=>{});
    await native?.close();
    await connection?.close();
   };
   if(ready)await drain();
   else await bounded(drain(),20000);
  }finally{
   clearTimeout(timer);
   // An asynchronous fork error rejects once('exit'). Always release
   // both handles, even when the guardian never reached startup.
   try{
    disconnect();
    const exit=await exited;
    if(exit&&exit[0]!==0)throw Error('DELIVERY_SHUTDOWN');
   }finally{
    try{db?.close()}finally{lease.close()}
   }
  }
 }
 try{
  signal?.throwIfAborted();
  lease.exec('BEGIN EXCLUSIVE');
  const binding=join(home,'local-store.json');
  if(!external&&present(binding)){
   privatePaths(home,['local-store.json','deliveries.sqlite']);
   if(!present(join(home,'postgres','identity')))throw Error('DELIVERY_STORAGE');
  }
  const ledger=join(home,'deliveries.sqlite');
  if(!present(ledger))writePrivate(ledger,'');
  privatePaths(home,['deliveries.sqlite']);
  db=new DatabaseSync(ledger);
  const jobs=deliveryLedger(db,readStage);
  db.exec(`CREATE TABLE IF NOT EXISTS unresolved_activity(id TEXT PRIMARY KEY) STRICT;
   INSERT OR IGNORE INTO unresolved_activity SELECT id FROM deliveries WHERE op!='check' AND stage='RUNNING';`);
  const interrupted=db.prepare('SELECT id FROM unresolved_activity').all();
  jobs.recover();
  let opts,namespace='default';
  if(external){
   namespace=external.namespace;
   opts=secureOptions(external.address,home);
  }else{
   const env=Object.fromEntries(['SystemRoot','WINDIR','TEMP','TMP','TMPDIR','HOME','USERPROFILE','PATH'].filter(k=>process.env[k]).map(k=>[k,process.env[k]]));
   // On Windows libuv kills ordinary child processes as a job when the
   // parent dies. The guardian needs to survive long enough to receive
   // IPC disconnect and stop Temporal and PostgreSQL in order. Keep the
   // IPC handle referenced and wait for the guardian's exit on shutdown.
   guardian=fork(new URL('./sidecar.mjs',import.meta.url),[],{
    env,execArgv:[],cwd:home,silent:true,windowsHide:true,detached:process.platform==='win32'});
   exited=once(guardian,'exit');
   exited.catch(fail);
   guardian.once('exit',fail);
   signal?.addEventListener('abort',abortStartup,{once:true});
   const [reply]=await bounded(Promise.race([once(guardian,'message'),
    exited.then(()=>{throw Error('TEMPORAL_START')})]),120000);
   if(failed||!Number.isInteger(reply.port)||reply.port<1024||reply.port>65535)
    throw Error(reply.error==='DATABASE'?'TEMPORAL_DATABASE':'TEMPORAL_START');
   const identity=readFileSync(join(home,'postgres','identity'),'utf8');
   const bound=JSON.stringify({queue:jobs.queue,identity});
   if(!present(binding))writePrivate(binding,bound);
   if(readFileSync(binding,'utf8')!==bound)throw Error('DELIVERY_STORAGE');
   opts=secureOptions('127.0.0.1:'+reply.port,join(home,'temporal'));
   opts.tls.serverNameOverride='localhost';
  }
  Runtime.install({shutdownSignals:[],logger:new DefaultLogger('ERROR'),
   telemetryOptions:{logging:{filter:'error',forward:{}}}});
  connection=await Connection.connect(opts);
  native=await NativeConnection.connect(opts);
  const client=new Client({connection,namespace,identity:'studio'});
  const current=()=>Context.current().info.workflowExecution.workflowId;
  worker=await Worker.create({connection:native,identity:'studio',namespace,taskQueue:jobs.queue,
   workflowsPath:fileURLToPath(new URL('./workflows.cjs',import.meta.url)),maxCachedWorkflows:16,
   maxConcurrentActivityTaskExecutions:2,maxConcurrentWorkflowTaskExecutions:2,
   activities:{
    async dispatch(){
     const ctx=Context.current();
     const pulse=setInterval(()=>ctx.heartbeat(),3000);
     try{ctx.heartbeat();await jobs.dispatch(current())}catch{throw Error('DISPATCH_UNCONFIRMED')}
     finally{clearInterval(pulse)}
    },
    async reconcile(){
     try{return jobs.reconcile(current())}catch{throw Error('JOURNAL_PENDING')}
    }
   }});
  running=worker.run();
  running.then(fail,fail);
  async function healthy(){
   if(failed||closing||worker.getState()!=='RUNNING')return false;
   try{
    await connection.withDeadline(Date.now()+3000,()=>connection.workflowService.getSystemInfo({}));
    return !failed&&!closing;
   }catch{return false}
  }
  async function submit(action,receipt,execute){
   if(!await healthy())throw Error('TEMPORAL_UNAVAILABLE');
   const request=jobs.open(action,receipt,execute);
   try{
    const handle=await connection.withDeadline(Date.now()+15000,()=>client.workflow.start('studioDeliveryV1',{
     workflowId:request.id,taskQueue:jobs.queue,workflowIdReusePolicy:'REJECT_DUPLICATE'}));
    const deadline=Date.now()+(action==='check'?50000:660000);
    let outcome;
    try{outcome=await connection.withDeadline(deadline,()=>handle.result())}
    catch(error){
     if(action==='check'&&!external&&!ready&&!failed&&!signal?.aborted&&
        !interrupted.length&&!request.result&&Date.now()>=deadline-250){
      const failure=Error('DELIVERY_COLD_START');
      failure.binding=readFileSync(binding,'utf8');
      throw failure;
     }
     throw error;
    }
    if(request.error)throw request.error;
    if(!request.result||request.result.status!==outcome)throw Error('DELIVERY_UNCONFIRMED');
    return request.result;
   }finally{jobs.release(request.id)}
  }
  // A frontend can answer describeNamespace before it can start a workflow.
  // Only the device-free readiness probe may be resubmitted. Each attempt
  // gets its own ID and releases the previous in-memory authorization.
  const readyBy=Date.now()+60000;
  for(let attempt=1;;attempt++){
   try{await submit('check',null,async()=>({status:'CHECKED'}));break}
   catch(error){
    if(error.message==='DELIVERY_COLD_START'||failed||closing||signal?.aborted||attempt>=4||Date.now()>=readyBy)throw error;
    await delay(1000*attempt);
   }
  }
  // Wait for the service's durable reconciliation as well as the local
  // journal. An interrupted activity is never reissued to a new session.
  async function confirmRecovery(id){
   const record=id?db.prepare("SELECT id,stage FROM deliveries WHERE id=?").get(id):
    db.prepare("SELECT id,stage FROM deliveries WHERE op!='check' ORDER BY rowid DESC LIMIT 1").get();
   if(!record||!['RETAINED','RESTORED','RECOVERED_FAILURE','UNCONFIRMED','NOT_SENT'].includes(record.stage))
    throw Error('DELIVERY_UNCONFIRMED');
   const outcome=await connection.withDeadline(Date.now()+60000,()=>client.workflow.getHandle(record.id).result());
   if(outcome!==record.stage)throw Error('DELIVERY_UNCONFIRMED');
   return outcome;
  }
  for(const {id} of interrupted){
   await confirmRecovery(id);
   db.prepare('DELETE FROM unresolved_activity WHERE id=?').run(id);
  }
  signal?.throwIfAborted();
  ready=true;
  return {submit,close,healthy,latest:jobs.latest,confirmRecovery};
 }catch(error){await close();throw error}
 finally{signal?.removeEventListener('abort',abortStartup)}
}
