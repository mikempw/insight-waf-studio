import {fork} from 'node:child_process';
import {once} from 'node:events';
import {createConnection} from 'node:net';
import {readFileSync} from 'node:fs';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import {setTimeout as delay} from 'node:timers/promises';
import {DatabaseSync} from 'node:sqlite';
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
function reachable(port){
 return new Promise(resolve=>{
  const sock=createConnection({host:'127.0.0.1',port});
  const done=value=>{sock.destroy();resolve(value)};
  sock.once('connect',()=>done(true)).once('error',()=>done(false)).setTimeout(500,()=>done(false));
 });
}
export async function startService({home,readStage,external,onFailure=()=>{}}){
 const lease=new DatabaseSync(join(home,'owner.sqlite'));
 let db,guardian,connection,native,worker,running,failed=false,closing=false;
 const fail=()=>{if(!closing&&!failed){failed=true;onFailure()}};
 async function close(){
  if(closing)return;
  closing=true;
  if(worker?.getState()==='RUNNING')worker.shutdown();
  await running?.catch(()=>{});
  await native?.close().catch(()=>{});
  await connection?.close().catch(()=>{});
  if(guardian?.connected){
   const exited=once(guardian,'exit');
   guardian.disconnect();await exited;
  }
  db?.close();lease.close();
 }
 try{
  lease.exec('BEGIN EXCLUSIVE');
  db=new DatabaseSync(join(home,'deliveries.sqlite'));
  const jobs=deliveryLedger(db,readStage);
  jobs.recover();
  let opts,namespace='default';
  if(external){
   namespace=external.namespace;
   opts={address:external.address,tls:{serverRootCACertificate:readFileSync(join(home,'ca.pem')),
    clientCertPair:{crt:readFileSync(join(home,'client.pem')),key:readFileSync(join(home,'client.key'))}}};
  }else{
   const env=Object.fromEntries(['SystemRoot','WINDIR','TEMP','TMP','TMPDIR','HOME','USERPROFILE','PATH'].filter(k=>process.env[k]).map(k=>[k,process.env[k]]));
   guardian=fork(new URL('./sidecar.mjs',import.meta.url),[],{env,execArgv:[],cwd:home,silent:true,windowsHide:true});
   guardian.once('exit',fail);
   const [port]=await Promise.race([once(guardian,'message'),once(guardian,'exit').then(()=>{throw Error('TEMPORAL_START')})]);
   for(let i=0;!await reachable(port);i++){
    if(i>=150||failed)throw Error('TEMPORAL_UNAVAILABLE');
    await delay(100);
   }
   opts={address:'127.0.0.1:'+port};
  }
  Runtime.install({shutdownSignals:[],logger:new DefaultLogger('ERROR')});
  connection=await Connection.connect(opts);
  native=await NativeConnection.connect(opts);
  const client=new Client({connection,namespace,identity:'studio'});
  const current=()=>Context.current().info.workflowExecution.workflowId;
  worker=await Worker.create({connection:native,identity:'studio',namespace,taskQueue:jobs.queue,
   workflowsPath:fileURLToPath(new URL('./workflows.cjs',import.meta.url)),maxCachedWorkflows:16,
   maxConcurrentActivityTaskExecutions:2,maxConcurrentWorkflowTaskExecutions:2,
   activities:{
    async dispatch(){
     try{await jobs.dispatch(current())}catch{throw Error('DISPATCH_UNCONFIRMED')}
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
    const handle=await bounded(client.workflow.start('studioDeliveryV1',{workflowId:request.id,taskQueue:jobs.queue,
     workflowIdReusePolicy:'REJECT_DUPLICATE'}),15000);
    const outcome=await bounded(handle.result(),action==='check'?30000:660000);
    if(request.error)throw request.error;
    if(!request.result||request.result.status!==outcome)throw Error('DELIVERY_UNCONFIRMED');
    return request.result;
   }finally{jobs.release(request.id)}
  }
  await submit('check',null,async()=>({status:'CHECKED'}));
  return {submit,close,healthy,latest:jobs.latest};
 }catch(error){await close();throw error}
}
