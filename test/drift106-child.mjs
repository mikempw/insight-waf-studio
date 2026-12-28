// Run only from a packaged operator. A single Temporal owner controls the
// two private journals so an independent edit can invalidate a live review
// without the journal itself superseding the candidate in advance.
import {registerHooks} from 'node:module';
import {resolve,join,isAbsolute} from 'node:path';
import {pathToFileURL} from 'node:url';
import {existsSync,writeFileSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import assert from 'node:assert/strict';
import {attendedEndpoint} from './temporal-child.mjs';

const file=f=>pathToFileURL(resolve(f)).href;
let phase='init';
function fail(error){
 const code=/^[A-Z_]{2,35}$/.test(error?.message)?error.message:'UNCONFIRMED';
 process.stderr.write('DRIFT106 '+phase+' '+code+'\n',()=>process.exit(1));
}
process.once('uncaughtException',fail);
process.once('unhandledRejection',fail);
process.umask(0o077);

async function run(){
 const [directory]=process.argv.slice(2);
 assert.ok(process.argv.length===3&&isAbsolute(directory));
 const home=resolve(directory);
 const {privatePaths}=await import(file('lib/controller-store.mjs'));
 privatePaths(home);
 const {planQualification}=await import(file('lib/plan-qualification.mjs'));
 assert.ok(planQualification());
 const {hash}=await import(file('lib/live-verify.mjs'));
 const actor=file('lib/plan-mcp.mjs');
 const hook=registerHooks({resolve(specifier,context,next){
  if(context.parentURL===actor&&specifier==='./plan-runtime.mjs')
   return {shortCircuit:true,url:'data:text/javascript,export const openGuest=(guest,program)=>guest(program)'};
  return next(specifier,context);
 }});
 let callPlan;
 try{({callPlan}=await import(actor))}finally{hook.deregister()}
 const {startService}=await import(file('delivery/service.mjs'));
 const ep=attendedEndpoint({hash,onFault:fail});
 const {platform,target,candidate,intervening}=await ep.receive('candidate,intervening,platform,target');
 assert.ok(['win32','linux','docker'].includes(platform));
 assert.equal(process.platform,platform==='docker'?'linux':platform);
 assert.match(target,/^[0-9a-f]{64}$/);
 assert.equal(candidate,'create ltm node /Common/studio_trial_node address 192.0.2.167');
 assert.equal(intervening,'create net vlan /Common/studio_trial_transit mtu 1492');
 const ledgerPath=join(home,'deliveries.sqlite');
 assert.ok(!existsSync(ledgerPath));
 function journal(name){
  const path=join(home,name+'.sqlite');
  writeFileSync(path,'',{flag:'wx',mode:0o600,flush:true});
  const db=new DatabaseSync(path);
  const host={db,actor:hash('drift106-'+name+'-'+platform),target,guest:ep.guest,confirm:ep.confirm,
   async probe(phase){return (await ep.receive('passed',{type:'probe',phase})).passed===true}};
  return {db,call:(action,args={})=>callPlan(action,args,host),
   stage:id=>db.prepare('SELECT stage FROM changes WHERE id=? AND target=?').get(id,target)?.stage,
   history:id=>db.prepare('SELECT stage FROM history WHERE id=? ORDER BY rowid').all(id).map(r=>r.stage)};
 }
 const primary=journal('live'),other=journal('intervention'),owners=new Map();
 privatePaths(home,['live.sqlite','intervention.sqlite']);
 let service,summary;
 const delivery=[];
 async function review(owner,change,undo){
  const plan=await owner.call('review',{change});
  assert.equal(plan.status,'REVIEWED');
  assert.equal(plan.change,change);
  assert.equal(plan.undo,undo);
  assert.match(plan.receipt,/^[a-f0-9]{64}$/);
  assert.ok(!owners.has(plan.receipt));
  owners.set(plan.receipt,owner);
  return plan.receipt;
 }
 async function submit(action,receipt,want){
  const owner=owners.get(receipt);
  const dispatch=()=>service.submit(action,receipt,async()=>({...await owner.call(action,{receipt}),receipt}));
  if(want==='NOT_SENT'){
   await assert.rejects(dispatch(),e=>e.message==='DRIFT');
  }else{
   const outcome=await dispatch();
   assert.equal(outcome.receipt,receipt);
   assert.equal(outcome.status,want);
   assert.equal(owner.stage(receipt),want);
   if(action==='deploy'){
    assert.equal((await owner.call('status')).receipt,receipt);
    await assert.rejects(owner.call('deploy',{receipt}),e=>e.message==='CONSUMED');
   }else assert.equal((await owner.call('status')).status,'AVAILABLE');
  }
  assert.equal(service.latest()?.stage,want);
  const recovered=await service.confirmRecovery();
  assert.equal(recovered,want);
  delivery.push(recovered);
 }
 try{
  phase='start';
  service=await startService({home,readStage:id=>owners.get(id)?.stage(id)});
  assert.ok(await service.healthy());
  const undoNode='delete ltm node /Common/studio_trial_node';
  phase='propose';
  const stale=await review(primary,candidate,undoNode);
  phase='intervene';
  const intervened=await review(other,intervening,'delete net vlan /Common/studio_trial_transit');
  await submit('deploy',intervened,'RETAINED');
  phase='refuse';
  await submit('deploy',stale,'NOT_SENT');
  assert.equal(primary.stage(stale),'REVIEWED');
  assert.deepEqual(primary.history(stale),['REVIEWED']);
  assert.equal(other.stage(intervened),'RETAINED');
  await ep.send({type:'refused',reason:'DRIFT',delivery:delivery.at(-1)});
  phase='restore';
  await submit('rollback',intervened,'RESTORED');
  phase='review';
  const fresh=await review(primary,candidate,undoNode);
  await submit('deploy',fresh,'RETAINED');
  assert.equal(primary.stage(stale),'SUPERSEDED');
  await assert.rejects(primary.call('deploy',{receipt:stale}),e=>e.message==='CONSUMED');
  phase='rollback';
  await submit('rollback',fresh,'RESTORED');
  phase='audit';
  const ledger=new DatabaseSync(ledgerPath,{readOnly:true});
  try{
   const rows=ledger.prepare("SELECT op,receipt,stage FROM deliveries WHERE op!='check' ORDER BY rowid").all();
   assert.deepEqual(rows.map(r=>[r.op,r.receipt,r.stage]),[
    ['deploy',intervened,'RETAINED'],['deploy',stale,'NOT_SENT'],['rollback',intervened,'RESTORED'],
    ['deploy',fresh,'RETAINED'],['rollback',fresh,'RESTORED']]);
  }finally{ledger.close()}
  summary={candidate:hash(candidate),intervening:hash(intervening),stale:'DRIFT',delivery,
   node:primary.history(fresh),vlan:other.history(intervened),staleHistory:primary.history(stale),
   staleStage:primary.stage(stale),freshReceipt:fresh!==stale,replayRejected:true};
 }finally{
  await service?.close();
  primary.db.close();
  other.db.close();
 }
 await ep.send({type:'complete',summary});
 ep.close();
}
run().then(()=>process.exit(0),fail);
