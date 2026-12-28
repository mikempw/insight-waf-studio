// Attended QA only. Run from the installed operator directory. The Linux
// supervisor owns the pinned sessions, fixture, allowed frames and cleanup.
import {EventEmitter} from 'node:events';
import {PassThrough} from 'node:stream';
import {createHash} from 'node:crypto';
import {registerHooks} from 'node:module';
import {createInterface} from 'node:readline';
import {DatabaseSync} from 'node:sqlite';
import {isAbsolute,join,resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {existsSync,lstatSync,writeFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';

const file=name=>pathToFileURL(resolve(process.cwd(),name)).href;
const check=ok=>{if(!ok)throw Error('Unconfirmed')};
const digest=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
const [mode,directory]=process.argv.slice(2);
let phase='startup';
function fail(){
 process.stderr.write('Temporal trial stopped at '+phase+'\n',()=>process.exit(1));
}
// A confirmation or health read can be outstanding while a guest is open.
// Never send the inventory, program, receipt or journal over the control pipe.
export function attendedEndpoint({input=process.stdin,output=process.stdout,onFault,
 hash=s=>createHash('sha256').update(s).digest('hex')}){
 check(typeof onFault==='function');
 const messages=createInterface({input,crlfDelay:Infinity});
 let pending,channel,ended=false;
 function finish(code){
  const child=channel;
  channel=null;
  child.stdout.end();
  child.emit('close',code);
 }
 function abort(){
  if(ended)return;
  ended=true;
  pending?.reject(Error('SUPERVISOR_CLOSED'));
  pending=null;
  if(channel)finish(null);
  messages.close();
  onFault();
 }
 messages.on('error',abort);
 output.on('error',abort);
 messages.on('close',()=>{
  if(pending||channel)abort();
  ended=true;
 });
 async function send(message){
  check(!ended);
  await new Promise((done,reject)=>output.write(JSON.stringify(message)+'\n',err=>err?reject(err):done()));
 }
 async function receive(kind,request){
  check(!ended&&!pending);
  return new Promise((done,reject)=>{
   pending={kind,done,reject};
   if(request)send(request).catch(abort);
  });
 }
 messages.on('line',text=>{
  try{
   const value=JSON.parse(text);
   check(!ended&&value&&typeof value==='object'&&!Array.isArray(value));
   const keys=Object.keys(value).sort().join(',');
   if(keys==='line'){
    check(channel&&typeof value.line==='string'&&value.line.length<=45000000&&!/[\r\n]/.test(value.line));
    if(['CLOSED','RETAINED','RESTORED'].includes(value.line))channel.finished=true;
    channel.stdout.write(value.line+'\n');
   }else if(keys==='closed'){
    check(channel&&Number.isSafeInteger(value.closed));
    finish(value.closed);
   }else{
    check(pending&&keys===pending.kind);
    const request=pending;
    pending=null;
    request.done(value);
   }
  }catch{abort()}
 });
 async function confirm(){
  check((await receive('ok',{type:'confirm'})).ok===true);
 }
 async function probe(phase){
  check(phase==='before'||phase==='after');
  const {sample}=await receive('sample',{type:'probe',phase});
  return sample===(phase==='before'?'A':'B').repeat(16);
 }
 function guest(program){
  check(!ended&&!channel&&!pending);
  const child=channel=new EventEmitter();
  child.stdout=new PassThrough();
  let eof=false;
  child.stdin={write(line){
   check(!eof&&channel===child&&['APPLY\n','CLOSE\n','RETAIN\n','RESTORE\n'].includes(line));
   send({type:'verb',verb:line.trimEnd()}).catch(abort);
  },end(){
   // The plan adapter ends stdin in both finish() and finally. If a
   // precondition failed, the guest is still waiting for a command.
   if(eof||channel!==child||child.finished)return;
   eof=true;
   send({type:'eof'}).catch(abort);
  }};
  send({type:'open',hash:hash(program)}).catch(abort);
  return child;
 }
 function close(){
  check(!pending&&!channel);
  messages.close();
  output.off('error',abort);
 }
 return {send,receive,confirm,probe,guest,close};
}
async function adapter(){
 const url=file('lib/plan-mcp.mjs')+'?attended-temporal';
 // Only substitute the SSH transport import in the plan module. Keep the
 // installed native executable selection and the MCP tool server intact.
 const hook=registerHooks({resolve(specifier,context,next){
  if(context.parentURL===url&&specifier==='./plan-runtime.mjs')
   return {shortCircuit:true,url:'data:text/javascript,export const openGuest=(guest,program)=>guest(program)'};
  return next(specifier,context);
 }});
 try{return await import(url)}finally{hook.deregister()}
}

async function run(){
 check(process.argv.length===4&&['deploy','recover'].includes(mode)&&isAbsolute(directory));
 const {send,receive,guest,confirm,probe,close}=attendedEndpoint({onFault:fail});
 const home=resolve(directory);
 const {target,platform}=await receive('platform,target');
 check(digest(target)&&['linux','win32','docker'].includes(platform)&&
  process.platform===(platform==='docker'?'linux':platform));
 phase='package';
 const {planQualification}=await import(file('lib/plan-qualification.mjs'));
 check(planQualification());
 const {privatePaths}=await import(file('lib/controller-store.mjs'));
 privatePaths(home,mode==='deploy'?[]:['live.sqlite','deliveries.sqlite']);
 const {verifyPostgres}=await import(file('delivery/postgres.mjs'));
 const {verifyBinary}=await import(file('delivery/binary.mjs'));
 verifyPostgres();
 verifyBinary();
 const {hash,change,undo}=await import(file('lib/live-verify.mjs'));
 const {callPlan}=await adapter();
 const {startService}=await import(file('delivery/service.mjs'));
 phase='journal';
 const path=join(home,'live.sqlite'),deliveries=join(home,'deliveries.sqlite');
 if(mode==='deploy'){
  check(!existsSync(deliveries));
  writeFileSync(path,'',{flag:'wx',mode:0o600,flush:true});
 }else check([path,deliveries].every(p=>lstatSync(p).isFile()));
 const db=new DatabaseSync(path);
 const host={guest,db,confirm,target,actor:hash('temporal-trial-'+platform),probe};
 const call=async(action,args={})=>{
  try{return await callPlan(action,args,host)}
  catch(e){
   if(['DRIFT','STATE','SERVICE','MCPD_UNCONFIRMED','EXPIRED','INVENTORY','EXIT','READINESS','CONNECT'].includes(e.message))
    phase='rejected-'+e.message.toLowerCase().replaceAll('_','-');
   throw e;
  }
 };
 const history=()=>db.prepare('SELECT stage FROM history ORDER BY rowid').all().map(r=>r.stage);
 const retained=['REVIEWED','DISPATCHING','RETAINED'];
 const deliveryRows=()=>{
  const ledger=new DatabaseSync(deliveries,{readOnly:true});
  try{return ledger.prepare("SELECT op,receipt,stage FROM deliveries WHERE op!='check' ORDER BY rowid")
   .all().map(({op,receipt,stage})=>[op,receipt,stage])}finally{ledger.close()}
 };
 const readStage=(receipt,op,since)=>{
  const stage=db.prepare('SELECT stage FROM changes WHERE id=? AND target=?').get(receipt,target)?.stage;
  const intent=op==='deploy'?'DISPATCHING':'RESTORING';
  if(['RETAINED','RESTORED'].includes(stage)&&!db.prepare(
    'SELECT 1 FROM history WHERE id=? AND stage=? AND at>=?').get(receipt,intent,since))return 'PREVIOUS';
  return stage;
 };
 let service,completed;
 try{
  if(mode==='recover'){
   const rows=deliveryRows();
   check(rows.length===1&&rows[0][0]==='deploy'&&rows[0][2]==='RUNNING'&&same(history(),retained));
  }
  phase='start-service';
  service=await startService({home,readStage});
  // The local service starts a private PostgreSQL cluster and authenticates
  // to Temporal. Require a successful workflow and a healthy worker before QA.
  check(await service.healthy());
  if(mode==='deploy'){
   phase='review';
   const reviewed=await call('review',{change});
   const {receipt}=reviewed;
   check(reviewed.status==='REVIEWED'&&reviewed.change===change&&reviewed.undo===undo&&digest(receipt));
   phase='deploy';
   await service.submit('deploy',receipt,async()=>{
    const result=await call('deploy',{receipt});
    phase='check-retention';
    check(result.status==='RETAINED'&&result.receipt===receipt&&same(history(),retained)&&
     same(deliveryRows(),[['deploy',receipt,'RUNNING']]));
    // The plan is durable. Crash before the Temporal activity can acknowledge it.
    await send({type:'retained'});
    process.exit(73);
   });
   throw Error('Missing crash');
  }
  phase='temporal-recovery';
  check(await service.confirmRecovery()==='RETAINED');
  phase='reconcile';
  const current=await call('status'),{receipt}=current;
  check(current.status==='RETAINED'&&current.change===change&&current.undo===undo&&digest(receipt)&&
   service.latest()?.stage==='RETAINED'&&same(deliveryRows(),[['deploy',receipt,'RETAINED']]));
  phase='probe-retained';
  await confirm();
  const healthy=await probe('after');
  phase='replay';
  let replayRejected=false;
  try{await call('deploy',{receipt})}catch(error){replayRejected=error.message==='CONSUMED'}
  check(replayRejected&&same(history(),retained));
  phase='rollback';
  const result=await service.submit('rollback',receipt,async()=>{
   const response=await call('rollback',{receipt});
   return {...response,receipt};
  });
  phase='restored';
  const stages=history();
  check(result.status==='RESTORED'&&result.receipt===receipt&&(await call('status')).status==='AVAILABLE'&&
   same(stages,[...retained,'RESTORING','RESTORED'])&&
   same(deliveryRows(),[['deploy',receipt,'RETAINED'],['rollback',receipt,'RESTORED']]));
  // Restore the exact retained plan even when the independent probe failed.
  phase='verify-retained-probe';
  check(healthy);
  completed={type:'complete',history:stages,replayRejected};
 }finally{
  await service?.close();
  db.close();
 }
 await send(completed);
 close();
 process.stdin.destroy();
 process.exit(0);
}
if(process.argv[1]&&pathToFileURL(resolve(process.argv[1])).href===import.meta.url){
 process.once('uncaughtException',fail);
 process.once('unhandledRejection',fail);
 process.stdout.on('error',fail);
 process.umask(0o077);
 run().catch(fail);
}
