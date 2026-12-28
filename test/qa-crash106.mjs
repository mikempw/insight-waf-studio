// Run from an extracted Studio operator directory with Node 24.
// node --test /path/to/test/qa-crash106.mjs
// The four SIGKILLs each interrupt two concurrent, independent activities.
// Only the SSH transport and HTTP replies are synthetic. No target is enrolled.
import assert from 'node:assert/strict';
import {fork} from 'node:child_process';
import {createHash} from 'node:crypto';
import {EventEmitter,once} from 'node:events';
import {appendFileSync,existsSync,mkdtempSync,readFileSync,rmSync,writeFileSync} from 'node:fs';
import {registerHooks} from 'node:module';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {DatabaseSync} from 'node:sqlite';
import {PassThrough} from 'node:stream';
import {test} from 'node:test';
import {setTimeout as sleep} from 'node:timers/promises';
import {pathToFileURL} from 'node:url';

const file=name=>pathToFileURL(resolve(name)).href;
const digest=text=>createHash('sha256').update(text).digest('hex');
const actor=digest('synthetic operator');
const change='create ltm node /Common/shop-node address 192.0.2.12';
const before='sys global-settings { hostname sandbox.invalid }\n';
const after=before+'ltm node /Common/shop-node {\n    address 192.0.2.12\n}\n';
const snapshot=listing=>'17.5.1.6 0.0.25 nominal Standalone '+[listing,'ltm','network'].map(digest).join(' ');
const faults=['before-command','during-command','lost-ack','before-activity-ack'];
const operations=['deploy','rollback'];
const target=(i,op)=>digest(faults[i]+'/'+op);
const effectPath=(home,i,op)=>join(home,faults[i]+'-'+op+'.txt');
const stages=['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED'];

async function controller(){
 const url=file('lib/plan-mcp.mjs')+'?qa-crash106';
 const hooks=registerHooks({resolve(name,ctx,next){
  if(ctx.parentURL===url&&name==='./plan-runtime.mjs')
   return {shortCircuit:true,url:'data:text/javascript,export const openGuest=(guest,program)=>guest(program)'};
  return next(name,ctx);
 }});
 try{return await import(url)}finally{hooks.deregister()}
}

// Record attempted and committed synthetic writes separately. Reopening the
// controller never opens these files for writing, or reauthorizes a lost verb.
function simulated(home,i,op,db,stop){
 const path=effectPath(home,i,op);
 writeFileSync(path,'',{flag:'wx',mode:0o600,flush:true});
 let listing=before;
 const record=line=>appendFileSync(path,line+'\n',{flush:true});
 return {db,target:target(i,op),actor,confirm(){},
  probe(phase){return listing===(phase==='before'?before:after)},
  guest(program){
   const mode=/^action=(inspect|review|deploy|rollback)$/m.exec(program)?.[1];
   assert.ok(mode);
   const child=new EventEmitter(),out=child.stdout=new PassThrough();
   const reply=line=>out.write(line+'\n');
   const inventory=()=>reply(Buffer.from(listing).toString('base64'));
   let closed=false;
   function finish(word){
    assert.equal(closed,false);
    if(word)reply(word);
    closed=true;
    out.end();
    setImmediate(()=>child.emit('close',word?0:1));
   }
   child.stdin={
    end(){if(!closed)finish()},
    write(line){
     assert.ok(!closed);
     if(mode==='review'&&line==='CLOSE\n')return finish('CLOSED');
     if(mode==='deploy'&&line==='RETAIN\n')return finish('RETAINED');
     assert.ok(mode==='deploy'||mode==='rollback');
     const forward=mode==='deploy';
     assert.equal(line,forward?'APPLY\n':'RESTORE\n');
     assert.equal(listing,forward?before:after);
     record(mode+' attempted');
     if(mode===op&&faults[i]==='during-command')return stop();
     listing=forward?after:before;
     record(mode+' committed');
     if(mode===op&&faults[i]==='lost-ack')return stop();
     if(!forward)return finish('RESTORED');
     reply('APPLIED '+snapshot(listing));
     inventory();
     reply('REVERSIBLE');
    }
   };
   reply('PTY '+snapshot(listing));
   reply('INFO '+digest('boot')+' '+digest('unchanged'));
   inventory();
   if(mode==='inspect')finish('CLOSED');
   else reply('READY');
   return child;
  }};
}

// Compare the independent effect log, MCP receipt history and delivery ledger.
// Only the latest pair may still be running when the controller is killed.
function evidence(home,count,interrupted=false){
 const db=new DatabaseSync(join(home,'live.sqlite'),{readOnly:true});
 const ledger=new DatabaseSync(join(home,'deliveries.sqlite'),{readOnly:true});
 const jobs=[];
 try{
  assert.equal(db.prepare('SELECT count(*) AS n FROM changes').get().n,count*2);
  assert.equal(ledger.prepare("SELECT count(*) AS n FROM deliveries WHERE op!='check'").get().n,count*3);
  assert.equal(ledger.prepare('SELECT count(*) AS n FROM unresolved_activity').get().n,0);
  for(let i=0;i<count;i++)for(const op of operations){
   const inverse=op==='rollback';
   const last=(inverse?2:0)+[0,1,1,2][i];
   const row=db.prepare('SELECT id,stage FROM changes WHERE target=?').get(target(i,op));
   assert.equal(row.stage,stages[last]);
   const history=db.prepare('SELECT stage FROM history WHERE id=? ORDER BY rowid').all(row.id);
   assert.deepEqual(history.map(h=>h.stage),stages.slice(0,last+1));
   const effects=['deploy attempted','deploy committed','rollback attempted','rollback committed'];
   const length=(inverse?2:0)+[0,1,2,2][i];
   assert.equal(readFileSync(effectPath(home,i,op),'utf8'),effects.slice(0,length).map(s=>s+'\n').join(''));
   const deliveries=ledger.prepare('SELECT id,op,stage FROM deliveries WHERE receipt=? ORDER BY rowid').all(row.id);
   const outcome=['NOT_SENT','UNCONFIRMED','UNCONFIRMED',stages[last]][i];
   const expected=interrupted&&i===count-1?'RUNNING':outcome;
   const prior=inverse?[['deploy','RETAINED']]:[];
   assert.deepEqual(deliveries.map(d=>[d.op,d.stage]),[...prior,[op,expected]]);
   jobs.push({id:deliveries.at(-1).id,op,outcome,receipt:row.id,target:target(i,op),stage:row.stage});
  }
  return jobs;
 }finally{ledger.close();db.close()}
}

async function worker(home,i){
 const {startService}=await import(file('delivery/service.mjs'));
 const {callPlan}=await controller();
 const db=new DatabaseSync(join(home,'live.sqlite'));
 const readStage=(receipt,op,since)=>{
  const stage=db.prepare('SELECT stage FROM changes WHERE id=?').get(receipt)?.stage;
  const intent=op==='deploy'?'DISPATCHING':'RESTORING';
  if(['RETAINED','RESTORED'].includes(stage)&&!db.prepare(
   'SELECT 1 FROM history WHERE id=? AND stage=? AND at>=?').get(receipt,intent,since))return 'PREVIOUS';
  return stage;
 };
 const service=await startService({home,readStage});
 assert.ok(await service.healthy());
 if(i){
  for(const job of evidence(home,i)){
   assert.equal(await service.confirmRecovery(job.id),job.outcome);
   const host={db,actor,target:job.target,confirm(){},guest:()=>assert.fail('Unexpected replay')};
   const status=await callPlan('status',{},host);
   assert.equal(status.status,['REVIEWED','RESTORED'].includes(job.stage)?'AVAILABLE':job.stage);
   if(job.outcome==='UNCONFIRMED')for(const action of operations)
    await assert.rejects(callPlan(action,{receipt:job.receipt},host),{message:'CONSUMED'});
  }
 }
 if(i===faults.length){
  await service.close();
  db.close();
  return;
 }
 const halted=new Set();
 function stop(op){
  assert.ok(!halted.has(op));
  halted.add(op);
  if(halted.size===2){
   evidence(home,i+1,true);
   process.send({killAt:faults[i]});
  }
 }
 const blocked=new Promise(()=>{});
 const trials=[];
 // First retain the rollback target through a completed, confirmed delivery.
 // Then interrupt one deploy and one rollback in separate worker slots.
 for(const op of operations){
  const host=simulated(home,i,op,db,()=>stop(op));
  const {receipt,status}=await callPlan('review',{change},host);
  assert.equal(status,'REVIEWED');
  if(op==='rollback'){
   const deployed=await service.submit('deploy',receipt,()=>callPlan('deploy',{receipt},host));
   assert.equal(deployed.status,'RETAINED');
   assert.equal(await service.confirmRecovery(),'RETAINED');
  }
  trials.push(()=>service.submit(op,receipt,async()=>{
   if(faults[i]==='before-command'){stop(op);return blocked}
   const result=await callPlan(op,{receipt},host);
   assert.equal(faults[i],'before-activity-ack');
   assert.equal(result.status,op==='deploy'?'RETAINED':'RESTORED');
   stop(op);
   return blocked;
  }));
 }
 await Promise.all(trials.map(start=>start()));
 assert.fail('Expected controller interruption');
}

async function cycle(home,i){
 const app=fork(new URL(import.meta.url),['worker',home,String(i)],{
  execArgv:[],windowsHide:true,timeout:240000,killSignal:'SIGKILL'
 });
 const exited=once(app,'exit');
 try{
  if(i===faults.length){
   assert.deepEqual(await exited,[0,null]);
   return;
  }
  const ready=await Promise.race([once(app,'message').then(([m])=>m),exited.then(()=>null)]);
  assert.deepEqual(ready,{killAt:faults[i]});
  assert.ok(app.kill('SIGKILL'));
  const [code,signal]=await exited;
  assert.ok(signal==='SIGKILL'||(process.platform==='win32'&&code!==0));
  evidence(home,i+1,true);
 }finally{
  if(app.exitCode===null&&app.signalCode===null)app.kill('SIGKILL');
  await exited;
 }
}

if(process.send&&process.argv[2]==='worker'){
 process.umask(0o077);
 worker(process.argv[3],Number(process.argv[4])).then(()=>process.exit(0),e=>{
  console.error(e);
  process.exit(1);
 });
}else test('eight synthetic command interruptions reconcile across real packaged Temporal restarts',
 {timeout:1260000},async t=>{
  const {planQualification}=await import(file('lib/plan-qualification.mjs'));
  const {privatePaths,writePrivate}=await import(file('lib/controller-store.mjs'));
  assert.ok(planQualification(),'Run from the current extracted operator build');
  const root=mkdtempSync(join(tmpdir(),'studio-qa106-'));
  const home=join(root,'private'),pid=join(home,'postgres','data','postmaster.pid');
  privatePaths(home,[],true);
  writePrivate(join(home,'live.sqlite'),'');
  try{
   for(let i=0;i<=faults.length;i++){
    await cycle(home,i);
    if(i<faults.length)t.diagnostic('Interrupted deploy and rollback at '+faults[i]);
    const until=Date.now()+30000;
    while(existsSync(pid)&&Date.now()<until)await sleep(250);
    assert.ok(!existsSync(pid),'PostgreSQL did not shut down');
   }
   const jobs=evidence(home,faults.length);
   assert.deepEqual(jobs.map(j=>j.outcome),['NOT_SENT','NOT_SENT','UNCONFIRMED','UNCONFIRMED',
    'UNCONFIRMED','UNCONFIRMED','RETAINED','RESTORED']);
   t.diagnostic('Synthetic effects only. Eight matching Temporal histories and no duplicate writes.');
  }finally{
   const until=Date.now()+30000;
   while(existsSync(pid)&&Date.now()<until)await sleep(250);
   if(!existsSync(pid))rmSync(root,{recursive:true,maxRetries:5});
  }
 });
