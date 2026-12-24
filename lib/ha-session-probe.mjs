// The controller supplies dedicated connected TCP sockets. This collector
// owns and closes them after enrollment. No dial, retry or reconnect path.
import {setMaxListeners} from 'node:events';
import {TLSSocket,checkServerIdentity} from 'node:tls';
import {Socket} from 'node:net';
import {randomBytes,createHash,X509Certificate} from 'node:crypto';
import {setTimeout as delay} from 'node:timers/promises';
import {sessionScope,phases,counts} from './ha-session.mjs';

const inUse=new WeakSet();
const limits={deploymentEnabled:false,reentryAuthorized:false,signed:false};
function requireValid(value){if(!value)throw Error('Invalid TCP probe setup')}
const now=()=>Math.floor(performance.timeOrigin+performance.now());
const digest=socket=>createHash('sha256').update(randomBytes(32)).update(JSON.stringify([
 socket.localAddress,socket.localPort,socket.remoteAddress,socket.remotePort
])).digest('hex');

// A pin supplements the client's verified chain and independent hostname check.
// Reject resumed sessions because peer certificate data may be incomplete.
function authenticate(s,servername,certificateSha256){
 requireValid(s instanceof TLSSocket&&s.encrypted===true&&s.authorized===true&&!s.authorizationError&&
  !s.server&&s.servername===servername&&['TLSv1.2','TLSv1.3'].includes(s.getProtocol())&&!s.isSessionReused());
 const peer=s.getPeerCertificate();
 requireValid(peer?.raw&&new X509Certificate(peer.raw).checkHost(servername,{subject:'never'})&&
  checkServerIdentity(servername,peer)===undefined&&
  createHash('sha256').update(peer.raw).digest('hex')===certificateSha256);
 const finished=s.getPeerFinished();
 requireValid(Buffer.isBuffer(finished)&&finished.length>0);
 return finished;
}

export async function measureSessions({plan,runId,sockets,intervalMs=200,onEnroll,tls}){
 requireValid(Array.isArray(sockets)&&sockets.length>=1&&sockets.length<=16&&
  new Set(sockets).size===sockets.length&&Number.isInteger(intervalMs)&&intervalMs>=20&&intervalMs<=400);
 const clients=[...sockets];
 for(const s of clients)requireValid(s instanceof Socket&&!inUse.has(s)&&s.readyState==='open'&&
  s.remotePort&&s.localPort&&(tls!==undefined||(!(s instanceof TLSSocket)&&!s.encrypted))&&!s.readableEncoding&&!s.readableLength&&!s.writableLength&&
  s.bytesWritten===0&&s.bytesRead===0&&!s.listenerCount('data')&&!s.listenerCount('readable'));
 const connections=clients.map(digest);
 const boundaries=[now()+150];
 for(const count of counts)boundaries.push(boundaries.at(-1)+count*intervalMs);
 const scope=sessionScope({plan,runId,connections,boundaries,tls});
 const bindings=tls===undefined?null:clients.map(s=>authenticate(s,scope[5],scope[6]));
 const streams=clients.map(()=>[]);
 const abort=new AbortController();
 const {signal}=abort;
 setMaxListeners(18,signal);
 let fault;
 function fail(event,stream){
  if(!fault){
   fault={event,stream};
   abort.abort();
  }
 }
 const deadline=setTimeout(()=>fail('DEADLINE',null),Math.max(1,boundaries.at(-1)-now()+400));
 async function waitUntil(t){
  while(now()<t)await delay(Math.max(1,t-now()),undefined,{signal});
  signal.throwIfAborted();
 }
 function watch(s,i){
  let pending;
  inUse.add(s);
  if(bindings){
   s.disableRenegotiation();
   s.once('secure',()=>fail('TLS_HANDSHAKE',i));
  }
  s.on('error',e=>fail(e.code==='ECONNRESET'?'RESET':'SOCKET_ERROR',i));
  s.once('end',()=>fail('CLOSED',i));
  s.once('close',()=>fail('CLOSED',i));
  s.on('data',chunk=>{
   if(signal.aborted)return;
   if(!pending)return fail('UNSOLICITED',i);
   const {frame,offset,resolve}=pending;
   if(!Buffer.isBuffer(chunk)||chunk.length>frame.length-offset||
      !chunk.equals(frame.subarray(offset,offset+chunk.length)))return fail('MISMATCH',i);
   pending.offset+=chunk.length;
   if(pending.offset===frame.length){
    pending=undefined;
    resolve(now());
   }
  });
  s.setNoDelay(true);
  return async function exchange(phase,sequence,start,end){
   const frame=Buffer.from('studio-session '+sequence+' '+randomBytes(16).toString('hex')+'\n');
   signal.throwIfAborted();
   const sent=now();
   const last=streams[i].at(-1);
   if(last&&(sent<=last.sent||sent-last.sent>600))return fail('GAP',i);
   if(sent>=end||(!last||last.phase!==phase)&&sent-start>600)return fail('MISSED_PHASE',i);
   const row={phase,sequence,connection:connections[i],sent,received:null,event:'PENDING'};
   streams[i].push(row);
   let cancel;
   const response=new Promise((resolve,reject)=>{
    pending={frame,offset:0,resolve};
    cancel=()=>reject(signal.reason);
    signal.addEventListener('abort',cancel,{once:true});
   });
   const timer=setTimeout(()=>fail('TIMEOUT',i),Math.min(401,end-sent));
   try{
    try{s.write(frame)}catch{fail('SOCKET_ERROR',i)}
    const received=await response;
    if(received-sent>400||received>=end)return fail('TIMEOUT',i);
    Object.assign(row,{received,event:'ACK'});
   }finally{
    clearTimeout(timer);
    signal.removeEventListener('abort',cancel);
   }
  };
 }
 try{
  const exchanges=clients.map(watch);
  if(onEnroll!==undefined){
   const outcome=onEnroll(structuredClone({connections,boundaries}));
   if(outcome instanceof Promise)outcome.catch(()=>{});
   requireValid(outcome===undefined);
  }
  let sequence=0,previous;
  for(const [p,phase] of phases.entries()){
   for(let j=0;j<counts[p];j++){
    await waitUntil(Math.max(boundaries[p]+intervalMs*j,(previous??0)+1));
    if(previous!==undefined&&now()-previous>600)fail('GAP',null);
    signal.throwIfAborted();
    sequence++;
    await Promise.all(exchanges.map(exchange=>exchange(phase,sequence,boundaries[p],boundaries[p+1])));
    signal.throwIfAborted();
    // A delayed write to an earlier socket can consume the entire slot.
    // The next round must advance beyond every stream's actual send time.
    previous=Math.max(...streams.map(stream=>stream.at(-1).sent));
   }
  }
  await waitUntil(boundaries.at(-1));
  if(now()-boundaries.at(-1)>600||clients.some(s=>s.readyState!=='open'))fail('INCOMPLETE',null);
  signal.throwIfAborted();
  if(bindings)for(const [i,s] of clients.entries()){
   if(!bindings[i].equals(authenticate(s,scope[5],scope[6])))fail('TLS_HANDSHAKE',i);
  }
  signal.throwIfAborted();
  return {...limits,status:'COLLECTED',data:{scope,at:now(),streams}};
 }catch{
  fail('COLLECTOR_ERROR',null);
  return {...limits,status:'HOLD',fault,acknowledged:streams.map(rows=>rows.filter(r=>r.event==='ACK').length)};
 }finally{
  clearTimeout(deadline);
  for(const s of clients)s.destroy();
 }
}
