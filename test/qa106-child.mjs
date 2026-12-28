// No credential, device selector or customer data. Tests run only from
// an extracted operator and use the supervisor's one-shot private pipe.
import {registerHooks} from 'node:module';
import {resolve,join,isAbsolute} from 'node:path';
import {pathToFileURL} from 'node:url';
import {DatabaseSync} from 'node:sqlite';
import {existsSync,writeFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {attendedEndpoint} from './temporal-child.mjs';
const file=f=>pathToFileURL(resolve(f)).href;
const [directory]=process.argv.slice(2);
let phase='initialization';
function fail(e){
 const code=/^[A-Z_]{2,35}$/.test(e?.message)?e.message:'UNCONFIRMED';
 process.stderr.write('QA106 '+phase+' '+code+'\n',()=>process.exit(1));
}
process.once('uncaughtException',fail);
process.once('unhandledRejection',fail);
process.umask(0o077);
const home=resolve(directory);
assert.ok(isAbsolute(directory));
const {privatePaths}=await import(file('lib/controller-store.mjs'));
privatePaths(home);
const {hash}=await import(file('lib/live-verify.mjs'));
const {planQualification}=await import(file('lib/plan-qualification.mjs'));
assert.ok(planQualification());
const actor=file('lib/plan-mcp.mjs');
const hook=registerHooks({resolve(specifier,context,next){
 if(context.parentURL===actor&&specifier==='./plan-runtime.mjs')
  return {shortCircuit:true,url:'data:text/javascript,export const openGuest=(guest,program)=>guest(program)'};
 return next(specifier,context);
}});
const {callPlan}=await import(actor);
hook.deregister();
const {startService}=await import(file('delivery/service.mjs'));
const ep=attendedEndpoint({hash,onFault:fail});
const {platform,target}=await ep.receive('platform,target');
assert.equal(process.platform,platform==='docker'?'linux':platform);
assert.match(target,/^[0-9a-f]{64}$/);
const path=join(home,'live.sqlite');
assert.ok(!existsSync(join(home,'deliveries.sqlite')));
writeFileSync(path,'',{flag:'wx',mode:0o600,flush:true});
const db=new DatabaseSync(path);
const host={db,actor:hash('qa106-'+platform),target,guest:ep.guest,confirm:ep.confirm,
 async probe(phase){return (await ep.receive('passed',{type:'probe',phase})).passed===true}};
const call=(verb,args={})=>callPlan(verb,args,host);
phase='startup';
const service=await startService({home,readStage:id=>db.prepare('SELECT stage FROM changes WHERE id=?').get(id)?.stage});
const stack=[];
try{
 assert.ok(await service.healthy());
 for(;;){
  const {action,change}=await ep.receive('action,change',{type:'ready'});
  if(action==='finish'){
   assert.equal(stack.length,0);
   assert.equal((await call('status')).status,'AVAILABLE');
   break;
  }
  assert.ok(['deploy','rollback'].includes(action));
  let receipt;
  if(action==='deploy'){
   phase='review';
   const review=await call('review',{change});
   assert.equal(review.status,'REVIEWED');
   receipt=review.receipt;
  }else{
   const last=stack.at(-1);
   assert.equal(change,last.change);
   receipt=last.receipt;
  }
  phase=action;
  const result=await service.submit(action,receipt,async()=>({...await call(action,{receipt}),receipt}));
  const want=action==='deploy'?'RETAINED':'RESTORED';
  assert.equal(result.status,want);
  assert.equal(service.latest().stage,want);
  assert.equal(await service.confirmRecovery(),want);
  if(action==='deploy'){
   stack.push({change,receipt});
   assert.equal((await call('status')).receipt,receipt);
   await assert.rejects(call('deploy',{receipt}),/CONSUMED/);
  }else stack.pop();
  const history=db.prepare('SELECT stage FROM history WHERE id=? ORDER BY rowid').all(receipt).map(r=>r.stage);
  await ep.send({type:'done',status:want,history,replayRejected:action==='deploy',proposal:hash(change)});
 }
}finally{
 await service.close();
 db.close();
}
await ep.send({type:'complete'});
ep.close();
process.exit(0);
