import test from 'node:test';
import assert from 'node:assert/strict';
import {connect,createServer} from 'node:net';
import {once} from 'node:events';
import {generateKeyPairSync,sign,randomBytes} from 'node:crypto';
import {measureSessions} from '../lib/ha-session-probe.mjs';
import {measureFresh,bindFresh} from '../lib/ha-fresh-probe.mjs';
import {assessPair} from '../lib/ha-paired.mjs';

const id=()=>randomBytes(32).toString('hex');
const now=()=>Math.floor(performance.timeOrigin+performance.now());
const plan={strategy:'ha',requestId:'fresh-test',author:'tester',adapter:id(),version:'17.5.1.6',
 build:'0.0.25',units:[{group:'lab',proposal:id(),inverse:id(),servicePlan:id(),probeCount:32,
 members:['east','west'].map(target=>({target,baseline:id(),expected:id(),profile:id(),postProfile:id()}))}]};
function signed(value,observer){
 const payload=JSON.stringify(value);
 return {payload,signature:sign(null,Buffer.from(payload),observer.privateKey).toString('hex')};
}

async function trial(t,scenario){
 const observer=generateKeyPairSync('ed25519'),peer=generateKeyPairSync('ed25519');
 const runId=id();
 const service=createServer(link=>{
  link.on('error',()=>{});
  let text='';
  link.on('data',chunk=>{
   text+=chunk;
   if(!text.endsWith('\n'))return;
   if(text.startsWith('studio-session ')){
    link.write(text);text='';
    return;
   }
   const seq=Number(text.split(' ')[1]);
   if(seq===17&&scenario==='lost')return link.destroy();
   link.end(text.slice(0,-1)+' '+(seq<=64?'B':'A')+'\n');
  });
 });
 service.listen(0,'127.0.0.1');
 await once(service,'listening');
 t.after(()=>service.close());
 // On Linux, a loopback source port can be reassigned within this
 // 16-second trial. Give each synthetic client its own loopback address
 // so the positive fixture cannot accidentally reuse a TCP tuple.
 const dial=(index=0)=>connect({host:'127.0.0.1',port:service.address().port,autoSelectFamily:false,
  ...(index&&process.platform==='linux'?{localAddress:'127.0.0.'+(index+1)}:{})});
 const original=dial();
 await once(original,'connect');
 let context,fresh,dials=0,reads=0;
 // Use the production cadence for the parallel positive path. A 70 ms
 // interval is shorter than the allowed 100 ms dispatch delay, so a busy
 // runner can coalesce adjacent sends into the same clock tick. The probe
 // must reject that ambiguity. Exercise short deadlines separately below.
 const established=await measureSessions({plan,runId,sockets:[original],
  onEnroll(enrollment){
   context={plan,runId,...enrollment,observerKey:observer.publicKey,peerKey:peer.publicKey};
   fresh=measureFresh({...context,connectFresh(){return dial(++dials)},
    async telemetry(){
     const n=++reads;
     const roles=n===17&&scenario==='dual'?['active','active']:
      n<=16?['active','standby']:n<=48?['fenced','active']:['standby','active'];
     return {at:now(),roles,sync:n>16&&n<=48?'isolated':'in-sync'};
    }});
  }});
 const result=await fresh;
 assert.equal(established.status,'COLLECTED',JSON.stringify({scenario,fault:established.fault,acknowledged:established.acknowledged}));
 const sessions=signed(established.data,observer);
 context.now=now();
 if(scenario==='lost'){
  assert.equal(result.status,'HOLD');
  assert.equal(result.failedSequence,17);
  assert.equal(dials,17);
  assert.throws(()=>bindFresh(context,sessions,result));
  assert.equal(assessPair(context,sessions,null).status,'HOLD');
  return;
 }
 assert.equal(result.status,'COLLECTED',JSON.stringify({scenario,fault:result.fault,failed:result.failedSequence,dials,reads}));
 assert.equal(dials,80);
 assert.equal(reads,80);
 assert.equal(new Set(result.samples.map(r=>r.connection)).size,80);
 const envelope=signed(bindFresh(context,sessions,result),peer);
 const verdict=assessPair(context,sessions,envelope);
 assert.equal(verdict.productionQualified,false);
 assert.equal(verdict.status,scenario==='dual'?'HOLD':'CONSISTENT');
 assert.deepEqual(verdict.blockers,scenario==='dual'?['unexpected_roles']:[]);
}
test('parallel real TCP session and fresh requests with signed synthetic roles',async t=>{
 await Promise.all(['healthy','lost','dual'].map(scenario=>trial(t,scenario)));
});

test('reject stale telemetry, a pending callback, expired slots and a repeated socket',async t=>{
 const service=createServer(link=>{
  link.on('error',()=>{});
  link.once('data',chunk=>link.end(chunk.toString().trimEnd()+' B\n'));
 });
 service.listen(0,'127.0.0.1');
 await once(service,'listening');
 t.after(()=>service.close());
 const dial=()=>connect({host:'127.0.0.1',port:service.address().port,autoSelectFamily:false});
 async function run(mode){
  let dials=0,previous,aborted=false;
  const start=now()+100;
  const options={plan,runId:id(),connections:[id()],boundaries:[0,16,48,64,80].map(i=>start+i*100),
   connectFresh(){
    dials++;
    if(mode==='reuse'&&previous)return previous;
    previous=dial();
    // Two distinct real sockets reporting one synthetic connection tuple.
    if(mode==='tuple')Object.defineProperty(previous,'localPort',{value:44001});
    return previous;
   },
   telemetry({signal}){
    signal.addEventListener('abort',()=>{aborted=true},{once:true});
    if(mode==='delay')return new Promise(()=>{});
    return {at:mode==='stale'?start-1:now(),roles:['active','standby'],sync:'in-sync'};
   }};
  if(mode==='expired'){
   await assert.rejects(measureFresh({...options,boundaries:options.boundaries.map(x=>x-2000)}));
   assert.equal(dials,0);
   return;
  }
  const result=await measureFresh(options);
  assert.equal(result.status,'HOLD');
  assert.equal(dials,['reuse','tuple'].includes(mode)?2:1);
  assert.equal(result.failedSequence,dials);
  assert.equal(result.fault,mode==='reuse'?'REUSED_SOCKET':mode==='tuple'?'REUSED_CONNECTION':'REPLY_OR_TELEMETRY');
  assert.equal(aborted,true);
  assert.equal(previous.destroyed,true);
 }
 await Promise.all(['stale','delay','expired','reuse','tuple'].map(run));
});
