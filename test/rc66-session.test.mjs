import test from 'node:test';
import assert from 'node:assert/strict';
import {createServer,createConnection} from 'node:net';
import {once} from 'node:events';
import {generateKeyPairSync,sign} from 'node:crypto';
import {assessSessions} from '../lib/ha-session.mjs';
import {measureSessions} from '../lib/ha-session-probe.mjs';

const id=n=>n.toString(16).repeat(64);
const plan={strategy:'ha',requestId:'tcp-test',author:'tester',adapter:id(1),version:'17.5.1.6',
 build:'0.0.25',units:[{group:'lab',proposal:id(2),inverse:id(3),servicePlan:id(4),probeCount:32,
 members:['east','west'].map(target=>({target,baseline:id(5),expected:id(6),profile:id(7),postProfile:id(8)}))}]};

async function lab(t,respond,count=1){
 const peers=[];
 const sockets=[];
 const host='127.0.0.1';
 const server=createServer(peer=>{
  peers.push(peer);
  peer.on('error',()=>{});
  peer.setNoDelay(true);
  let pending='';
  peer.on('data',chunk=>{
   pending+=chunk;
   while(pending.includes('\n')){
    const line=pending.slice(0,pending.indexOf('\n')+1);
    pending=pending.slice(line.length);
    respond(peer,line,Number(line.split(' ')[1]));
   }
  });
 });
 server.listen(0,host);
 await once(server,'listening');
 t.after(()=>{
  for(const s of [...sockets,...peers])s.destroy();
  server.close();
 });
 for(let i=0;i<count;i++){
  const client=createConnection({host,port:server.address().port});
  sockets.push(client);
  await once(client,'connect');
 }
 return {opts:{plan,runId:id(9),sockets,intervalMs:25},peers};
}

test('two persistent loopback sockets with fragmented replies feed the signed diagnostic',async t=>{
 const {opts,peers}=await lab(t,(peer,line)=>{
  peer.write(line.slice(0,4));
  setImmediate(()=>peer.write(line.slice(4)));
 },2);
 let enrolled;
 const result=await measureSessions({...opts,onEnroll:e=>{enrolled=e}});
 assert.equal(result.status,'COLLECTED',JSON.stringify(result.fault));
 assert.equal(result.signed,false);
 assert.equal(result.deploymentEnabled,false);
 assert.equal(peers.length,2);
 assert.ok(opts.sockets.every(s=>s.destroyed));
 assert.equal(new Set(enrolled.connections).size,2);
 const fixture=generateKeyPairSync('ed25519');
 const payload=JSON.stringify(result.data);
 const signature=sign(null,Buffer.from(payload),fixture.privateKey).toString('hex');
 const diagnosis=assessSessions({...enrolled,plan,runId:opts.runId,observerKey:fixture.publicKey,
  now:result.data.at},{payload,signature});
 assert.equal(diagnosis.status,'CONSISTENT');
 assert.equal(diagnosis.observations,160);
 assert.equal(diagnosis.deploymentEnabled,false);
});
for(const [name,sequence,action,expected] of [
 ['dropped reply at loss',17,()=>{},['TIMEOUT']],
 ['peer reset on rejoin',49,s=>s.resetAndDestroy(),['RESET','CLOSED','SOCKET_ERROR']],
 ['early EOF',2,s=>s.end(),['CLOSED']],
 ['wrong challenge',2,(s,line)=>s.write(line.replace('studio','other')),['MISMATCH']],
 ['duplicate response',2,(s,line)=>s.write(line+line),['UNSOLICITED','MISMATCH']],
 ['truncated echo',3,(s,line)=>s.write(line.slice(0,10)),['TIMEOUT']]
]){
 test('TCP probe holds on '+name+' without retry or replacement',async t=>{
  const {opts,peers}=await lab(t,(s,line,n)=>n===sequence?action(s,line):s.write(line));
  const r=await measureSessions(opts);
  assert.equal(r.status,'HOLD');
  assert.ok(expected.includes(r.fault.event),r.fault.event);
  assert.equal(r.acknowledged[0],sequence-1);
  assert.equal(r.fault.stream,0);
  assert.equal(peers.length,1);
  assert.equal(r.data,undefined);
  assert.equal(opts.sockets[0].destroyed,true);
 });
}
test('setup refuses duplicate, reused and non-TCP channels before sending',async t=>{
 const {opts}=await lab(t,(s,line)=>s.write(line));
 const [s]=opts.sockets;
 for(const patch of [{sockets:[s,s]},{sockets:[]},{sockets:[{}]},{intervalMs:0},{intervalMs:401},
  {runId:'invalid'},{plan:{...plan,strategy:'rolling'}}]){
  await assert.rejects(measureSessions({...opts,...patch}));
 }
 assert.equal(s.bytesWritten,0);
 const first=measureSessions({...opts,onEnroll(){throw Error('local fixture')}});
 assert.equal((await first).status,'HOLD');
 await assert.rejects(measureSessions(opts));
});

test('a delayed first socket does not reuse the later socket send timestamp during catch-up',async t=>{
 const {opts}=await lab(t,(peer,line)=>peer.write(line),2);
 const [first]=opts.sockets,write=first.write;
 let delayed=false;
 first.write=function(...args){
  if(!delayed){
   delayed=true;
   Atomics.wait(new Int32Array(new SharedArrayBuffer(4)),0,0,opts.intervalMs*2);
  }
  return write.apply(this,args);
 };
 const result=await measureSessions(opts);
 assert.ok(delayed);
 assert.equal(result.status,'COLLECTED',JSON.stringify(result.fault));
 const [early,late]=result.data.streams;
 assert.ok(late[0].sent-early[0].sent>=opts.intervalMs);
 assert.ok(early[1].sent>late[0].sent);
});
