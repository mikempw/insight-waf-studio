// Execute the operator with only in-memory enrollment, fake counters and
// synthetic HTTP events. No listener, transport, Temporal or disk journal.
import test from 'node:test';
import assert from 'node:assert/strict';
import {EventEmitter} from 'node:events';
import {registerHooks} from 'node:module';
import {createHash,randomUUID} from 'node:crypto';
import {extendedSamples,additionalSamples,moduleSamples} from '../public/extended-operations.mjs';

const service='192.0.2.11';
const hash=body=>createHash('sha256').update(body).digest('hex');
const A=hash('A'),B=hash('B');
const receipt='1'.repeat(64);
const actor='operator';
const node='create ltm node /Common/studio_trial_node address 192.0.2.167';

async function fixture(t){
 const key='http106-'+randomUUID();
 const controller=new URL('../scripts/studio-plans.mjs?'+key,import.meta.url).href;
 const s={calls:[],gets:[],now:0,policy:{before:A,after:A},change:extendedSamples[0]};
 const bridge='const s=globalThis['+JSON.stringify(key)+'];';
 const modules={
  '../delivery/controller.mjs':'export const deliver=(_op,_id,work)=>work(),deliveryStatus=()=>({state:"READY"})',
  '../lib/controller-store.mjs':'export const enrollmentDir="test",present=()=>true,initializeEnrollment=()=>{throw Error()},readEnrollment=()=>({config:{management:"192.0.2.10",service:"192.0.2.11"},hosts:"192.0.2.10 fixture",identity:"fixture",policy:JSON.stringify(s.policy)})',
  '../lib/plan-runtime.mjs':'export const sshArguments=()=>[]',
  './studio-live.mjs':'export const settings=x=>x',
  'node:sqlite':'export class DatabaseSync {prepare(){return {get:()=>({plan:JSON.stringify({change:s.change})})}}close(){}}',
  'node:http':'export const get=(...args)=>s.get(...args)',
  '../lib/plan-qualification.mjs':'export const planQualification=()=>true',
  '../lib/plan-mcp.mjs':'export const callPlan=async (op,args,host)=>{s.calls.push(op);await host.confirm();return {healthy:await host.probe(op==="deploy"?"after":"before")}}'
 };
 globalThis[key]=s;
 t.after(()=>{delete globalThis[key]});
 const hooks=registerHooks({
  resolve(name,ctx,next){
   if(ctx.parentURL===controller&&Object.hasOwn(modules,name))
    return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent(bridge+modules[name])};
   return next(name,ctx);
  },
  load(url,ctx,next){
   const source=next(url,ctx);
   if(url!==controller)return source;
   // Simulate a delayed timer turn while the monotonic clock advances.
   return {...source,source:bridge+'const performance={now:()=>s.now},setTimeout=(fn,ms)=>s.timer(fn,ms),clearTimeout=id=>s.clear(id);\n'+source.source};
  }
 });
 try{
  const {runPlan}=await import(controller);
  s.run=op=>runPlan(op,op==='review'?{change:s.change}:{receipt},actor,()=>true);
 }finally{hooks.deregister()}
 const timers=new Map();
 s.timer=(fn,ms)=>{
  assert.equal(ms,2500-(s.setup??0));
  timers.set(fn,ms);
  return fn;
 };
 s.clear=id=>timers.delete(id);
 s.get=(options,reply)=>{
  assert.deepEqual(options,{host:service,family:4,port:80,path:'/',agent:false,headers:{Connection:'close'}});
  assert.equal(timers.size,0);
  const request=new EventEmitter(),response=new EventEmitter();
  const start=s.now;
  s.now+=s.setup??0;
  s.gets.push(options);
  request.destroy=()=>{request.destroyed=true;request.emit('close')};
  queueMicrotask(()=>{
   assert.equal(timers.size,1);
   if(s.fire)timers.keys().next().value();
   if(request.destroyed)return;
   s.now=start+(s.headers??200);
   Object.assign(response,{statusCode:s.status??200,complete:s.complete??true});
   reply(response);
   if(request.destroyed)return;
   s.now=start+(s.data??210);
   response.emit('data',Buffer.from(s.body??'A'));
   if(request.destroyed)return;
   s.now=start+(s.end??220);
   response.emit('end');
   request.emit('close');
  });
  return request;
 };
 return s;
}

test('a single 2500 ms monotonic budget includes connection setup, headers, data and response end',async t=>{
 const s=await fixture(t);
 s.setup=125;
 s.end=2499.75;
 assert.equal((await s.run('review')).healthy,true);
 assert.equal(s.gets.length,16);
 for(const fault of [{end:2500},{end:5100},{headers:2500},{data:2501},{fire:true}]){
  const count=s.gets.length;
  Object.assign(s,fault);
  assert.equal((await s.run('review')).healthy,false);
  assert.equal(s.gets.length,count+1);
  for(const key of Object.keys(fault))delete s[key];
 }
});

test('bad responses fail the first sample and never retry',async t=>{
 const s=await fixture(t);
 for(const fault of [{status:500},{complete:false},{body:''},{body:'B'},{body:Buffer.alloc(1048577)}]){
  const count=s.gets.length;
  Object.assign(s,fault);
  assert.equal((await s.run('review')).healthy,false);
  assert.equal(s.gets.length,count+1);
  for(const key of Object.keys(fault))delete s[key];
 }
});

test('all extended reviews and deployments require unchanged service; retained rollback stays available',async t=>{
 const s=await fixture(t);
 s.policy.after=B;
 for(const change of [...extendedSamples,...additionalSamples,...moduleSamples]){
  s.change=change;
  for(const op of ['review','deploy'])await assert.rejects(s.run(op),{message:'EXTENDED_SERVICE_POLICY'});
 }
 assert.deepEqual(s.calls,[]);
 assert.equal(s.gets.length,0);
 s.change=extendedSamples[0];
 assert.equal((await s.run('rollback')).healthy,true);
 assert.deepEqual(s.calls,['rollback']);
 assert.equal(s.gets.length,16);
 s.policy.after=A;
 assert.equal((await s.run('review')).healthy,true);
 assert.equal((await s.run('deploy')).healthy,true);
 assert.equal(s.gets.length,48);
});

test('the changing-service policy remains available for existing non-extension operations',async t=>{
 const s=await fixture(t);
 s.change=node;
 s.policy.after=B;
 assert.equal((await s.run('review')).healthy,true);
 s.body='B';
 assert.equal((await s.run('deploy')).healthy,true);
 s.body='A';
 assert.equal((await s.run('rollback')).healthy,true);
 assert.deepEqual(s.calls,['review','deploy','rollback']);
 assert.equal(s.gets.length,48);
});
