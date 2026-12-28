// QA worker. Only the transport is supplied by the supervisor. No enrollment,
// customer device details, command arguments or keys travel with this child.
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {existsSync,writeFileSync} from 'node:fs';
import {registerHooks} from 'node:module';
import {isAbsolute,join,resolve} from 'node:path';
import {pathToFileURL} from 'node:url';
import {attendedEndpoint} from './temporal-child.mjs';

const file=name=>pathToFileURL(resolve(name)).href;
const [pass,directory]=process.argv.slice(2);
let phase='bootstrap',exiting=false;
function fail(){
 if(exiting)return;
 exiting=true;
 process.stderr.write('CUT106 '+phase+'\n',()=>process.exit(1));
}
process.once('uncaughtException',fail);
process.once('unhandledRejection',fail);
process.umask(0o077);

async function adapter(){
 const url=file('lib/plan-mcp.mjs')+'?cut106';
 const hook=registerHooks({resolve(specifier,ctx,next){
  if(ctx.parentURL===url&&specifier==='./plan-runtime.mjs')
   return {shortCircuit:true,url:'data:text/javascript,export const openGuest=(guest,program)=>guest(program)'};
  return next(specifier,ctx);
 }});
 try{return await import(url)}finally{hook.deregister()}
}

async function run(){
 assert.ok(process.argv.length===4&&['deploy','recover'].includes(pass)&&isAbsolute(directory));
 const home=resolve(directory),recover=pass==='recover';
 const ep=attendedEndpoint({onFault:fail});
 const {platform,scenario,target}=await ep.receive('platform,scenario,target');
 assert.ok(['win32','linux','docker'].includes(platform)&&process.platform===(platform==='docker'?'linux':platform));
 assert.ok(['before','commit','rollback'].includes(scenario)&&/^[a-f0-9]{64}$/.test(target));
 const rollback=scenario==='rollback',op=rollback?'rollback':'deploy';
 const history=['REVIEWED','DISPATCHING','RETAINED','RESTORING'].slice(0,{before:1,commit:2,rollback:4}[scenario]);
 const expected=scenario==='before'?'NOT_SENT':'UNCONFIRMED';
 phase='package';
 const {planQualification}=await import(file('lib/plan-qualification.mjs'));
 assert.ok(planQualification());
 const {privatePaths}=await import(file('lib/controller-store.mjs'));
 privatePaths(home,recover?['live.sqlite','deliveries.sqlite','local-store.json']:[]);
 const {hash,change,undo}=await import(file('lib/live-verify.mjs'));
 const {callPlan}=await adapter();
 const {startService}=await import(file('delivery/service.mjs'));
 const actor=hash('cut106/'+platform+'/'+scenario);
 phase='journal';
 const path=join(home,'live.sqlite'),ledger=join(home,'deliveries.sqlite');
 if(!recover){
  assert.ok(!existsSync(ledger)&&!existsSync(join(home,'local-store.json')));
  writeFileSync(path,'',{flag:'wx',mode:0o600,flush:true});
 }
 const db=new DatabaseSync(path);
 let receipt,service;
 const readStage=(id,operation,since)=>{
  const stage=db.prepare('SELECT stage FROM changes WHERE id=? AND target=?').get(id,target)?.stage;
  const intent=operation==='deploy'?'DISPATCHING':'RESTORING';
  if(['RETAINED','RESTORED'].includes(stage)&&!db.prepare(
    'SELECT 1 FROM history WHERE id=? AND stage=? AND at>=?').get(id,intent,since))return 'PREVIOUS';
  return stage;
 };
 function audit(outcome){
  const rows=db.prepare('SELECT id,stage,plan FROM changes WHERE target=?').all(target);
  assert.equal(rows.length,1);
  const [row]=rows,plan=JSON.parse(row.plan);
  assert.ok(/^[a-f0-9]{64}$/.test(row.id)&&plan.actor===actor&&plan.change===change&&plan.undo===undo);
  if(!receipt&&recover)receipt=row.id;
  assert.equal(row.id,receipt);
  assert.equal(row.stage,history.at(-1));
  const actual=db.prepare('SELECT id,stage FROM history ORDER BY rowid').all();
  assert.ok(actual.every(r=>r.id===receipt));
  assert.deepEqual(actual.map(r=>r.stage),history);
  const deliveries=new DatabaseSync(ledger,{readOnly:true});
  try{
   const entries=deliveries.prepare("SELECT id,op,receipt,stage FROM deliveries WHERE op!='check' ORDER BY rowid").all();
   assert.deepEqual(entries.map(r=>[r.op,r.receipt,r.stage]),[
    ...(rollback?[['deploy',receipt,'RETAINED']]:[]),[op,receipt,outcome]]);
   return entries.at(-1).id;
  }finally{deliveries.close()}
 }
 async function interrupt(){
  phase='interrupt';
  assert.ok(!recover);
  audit('RUNNING');
  assert.equal(service.latest().stage,'RUNNING');
  await ep.send({type:'cut',history});
  // No close, shutdown or completion of the interrupted activity.
  process.exit(73);
 }
 function guest(program){
  assert.ok(!recover);
  const child=ep.guest(program);
  if(rollback){
   const write=child.stdin.write;
   child.stdin.write=line=>{
    write(line);
    if(line==='RESTORE\n'){
     // The supervisor writes the inverse to the guest, then signals us.
     // Its RESTORED acknowledgement is deliberately withheld from Studio.
     ep.receive('sent',{type:'restoring'}).then(async({sent})=>{
      assert.equal(sent,true);
      await interrupt();
     }).catch(fail);
    }
   };
  }
  return child;
 }
 const host={target,actor,db,guest,confirm:ep.confirm,async probe(which){
  assert.ok(!recover);
  const passed=await ep.probe(which);
  if(which==='after'&&scenario==='commit'&&passed)await interrupt();
  return passed;
 }};
 const call=(action,args={})=>callPlan(action,args,host);
 const id=recover?audit('RUNNING'):null;
 phase='service';
 try{
  service=await startService({home,readStage});
  assert.ok(await service.healthy());
  if(!recover){
   phase='review';
   const reviewed=await call('review',{change});
   assert.ok(reviewed.status==='REVIEWED'&&reviewed.change===change&&reviewed.undo===undo);
   receipt=reviewed.receipt;
   phase='deploy';
   const result=await service.submit('deploy',receipt,async()=>{
    if(scenario==='before')await interrupt();
    return call('deploy',{receipt});
   });
   assert.ok(rollback&&result.status==='RETAINED'&&result.receipt===receipt);
   assert.equal(await service.confirmRecovery(),'RETAINED');
   phase='rollback';
   await service.submit('rollback',receipt,async()=>({...await call('rollback',{receipt}),receipt}));
   throw Error('Missing interruption');
  }
  phase='reconcile';
  assert.equal(await service.confirmRecovery(id),expected);
  assert.equal(service.latest().stage,expected);
  const status=await call('status');
  assert.equal(status.status,scenario==='before'?'AVAILABLE':history.at(-1));
  if(scenario!=='before'){
   assert.equal(status.receipt,receipt);
   for(const action of ['deploy','rollback'])
    await assert.rejects(call(action,{receipt}),{message:'CONSUMED'});
  }
  assert.equal(audit(expected),id);
 }finally{
  await service?.close();
  db.close();
 }
 await ep.send({type:'recovered',history,delivery:expected,replayRejected:scenario==='before'?null:true});
 ep.close();
 process.exit(0);
}
run().catch(fail);
