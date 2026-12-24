import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {PassThrough} from 'node:stream';
import {createHash} from 'node:crypto';
import {priorityAdapter,priorityDigests} from '../lib/pool-priority-adapter.mjs';
import {readinessScope} from '../lib/rc47-readiness.mjs';
import {deploymentJournal} from '../lib/rc88-deployment-journal.mjs';
import {servePoolMcp} from '../lib/pool-mcp-service.mjs';
import {openPoolMcp} from '../lib/rc88-deployment-mcp.mjs';
import {change,undo} from './rc49-service.mjs';
import {services} from './rc63-services.mjs';
import {inverses} from './rc70-inverse.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const plan=Object.freeze({requestId:'priority',target:'fixture',author:'creator',operation:'ltm.pool.modify',
 version:'17.5.1.6',build:'0.0.25',ha:'Standalone',probeCount:16,profile:hash('pre'),
 baseline:hash('baseline'),expected:hash('edited'),...priorityDigests,
 postProfile:hash('post'),servicePlan:hash('A-B-A'),adapter:hash('adapter')});
const epoch=hash('lock'),scope=readinessScope(plan);

test('the deployment command and inverse match both fixed MCPD trial vectors',()=>{
 assert.deepEqual(priorityDigests,{proposal:hash(change),inverse:hash(undo)});
 for(const r of services().filter(x=>x.stage==='inverse'))assert.deepEqual(r.commands.slice(-2),[change,undo]);
 for(const r of inverses().filter(x=>x.stage==='restore'))assert.equal(r.commands.at(-1),undo);
 const device={inspect(){},probe(){},commitIfCurrent(){}};
 assert.throws(()=>priorityAdapter(plan,epoch,Date.now()+5000,{}));
 assert.throws(()=>priorityAdapter(plan,epoch,Date.now()-10,device));
 for(const fields of [{proposal:hash(change+' ')},{inverse:hash(undo+' ')},{probeCount:1}]){
  assert.throws(()=>priorityAdapter({...plan,...fields},epoch,Date.now()+5000,device));
 }
});

async function setup(t,fault){
 const db=new DatabaseSync(':memory:'),journal=deploymentJournal(db);
 const input=new PassThrough(),output=new PassThrough(),attempts=[];
 let running=plan.baseline;
 const device={
  inspect(q){
   const profile=running===plan.baseline?plan.profile:plan.postProfile;
   return {...q,ready:true,active:true,settled:fault!=='unsettled',
    license:fault==='license'?'MODULE_LIST_ONLY':'VERIFIED',ha:plan.ha,
    version:plan.version,build:plan.build,exclusive:true,running,
    priority:fault==='wrongPriority'?7:running===plan.baseline?5:15,
    profile:fault==='drift'?hash('unexpected'):profile};
  },
  probe(q){
   const changed=q.phase==='changed';
   return {...q,exclusive:true,responses:(changed?'B':'A').repeat(fault==='short'?15:16),
    failedAttempts:changed&&['probe','stuck','lostInverse'].includes(fault)?1:0};
  },
  commitIfCurrent(tx){
   const {before,after,profile,postProfile,digest,command,...binding}=tx;
   attempts.push(tx);
   if(running!==before||!Object.isFrozen(tx)||tx.epoch!==epoch||tx.scope!==scope)throw Error();
   if(fault==='stuck'&&tx.op==='inverse')throw Error();
   running=after;
   if(fault==='lost'||fault==='lostInverse'&&tx.op==='inverse')throw Error('secret device detail');
   const result={...binding,exclusive:true,atomic:true,settled:true,before,after,profile,
    postProfile,digest,status:'CONFIRMED'};
   if(tx.op==='apply'&&fault in result)result[fault]=null;
   return result;
  }
 };
 const adapter=priorityAdapter(plan,epoch,Date.now()+10000,device);
 const done=servePoolMcp({input,output,plan,epoch,journal,adapter,
  authority:{checkOriginal:()=>true,claimDispatch:()=>true}});
 const client=await openPoolMcp(plan,epoch,{stdin:input,stdout:output});
 t.after(async()=>{client.close();await done;db.close()});
 return {client,attempts,state:()=>journal.status(scope)};
}
for(const fault of ['license','drift','unsettled','short','wrongPriority']){
 test('adapter blocks '+fault+' before dispatch',async t=>{
  const {client:c,attempts,state}=await setup(t,fault);
  await assert.rejects(async()=>{await c.inspect();await c.probe('baseline')});
  assert.deepEqual(attempts,[]);
  assert.equal(state(),'CANCELLED');
 });
}
for(const fault of ['success','probe','lost','stuck','lostInverse','digest','epoch','target','seq',
 'exclusive','before','after','atomic','profile','postProfile','settled','session','expires']){
 test('scoped priority adapter with simulated device / '+fault,async t=>{
  const {client:c,attempts,state}=await setup(t,fault);
  await c.inspect();await c.probe('baseline');await c.inspect();
  const ack=['success','probe','stuck','lostInverse'].includes(fault);
  if(ack)await c.apply();else await assert.rejects(c.apply(),/Scoped deployment MCP request failed/);
  assert.equal(await c.inspect(),plan.expected);
  if(ack){
   if(fault==='success')await c.probe('changed');
   else await assert.rejects(c.probe('changed'));
  }
  assert.equal(await c.inspect(),plan.expected);
  assert.equal(attempts[0].command,change);
  if(fault==='success'){
   assert.equal(state(),'VERIFIED');
   assert.equal(attempts.length,1);
   return;
  }
  if(['lost','stuck','lostInverse'].includes(fault))await assert.rejects(c.inverse());
  else await c.inverse();
  assert.deepEqual(attempts.map(t=>t.command),[change,undo]);
  if(fault==='stuck'){
   await assert.rejects(c.inspect());
   assert.equal(state(),'QUARANTINED');
   return;
  }
  assert.equal(await c.inspect(),plan.baseline);
  await c.probe('restored');await c.inspect();
  assert.equal(state(),'RECOVERED');
 });
}
