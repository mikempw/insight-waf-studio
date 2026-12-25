// The controller owns the destination and telemetry source. No device actions here.
import {randomBytes,createHash} from 'node:crypto';
import {Socket} from 'node:net';
import {TLSSocket} from 'node:tls';
import {setTimeout as delay} from 'node:timers/promises';
import {sessionScope,phases,counts} from './ha-session.mjs';
import {pairedScope} from './ha-paired.mjs';

const used=new WeakSet();
const limits={signed:false,productionQualified:false,deploymentEnabled:false,reentryAuthorized:false};
const now=()=>Math.floor(performance.timeOrigin+performance.now());
const check=value=>{if(!value)throw Error('Invalid fresh observation')};

async function sample({connectFresh,telemetry},phase,sequence,scheduled,end,state){
 const cancel=new AbortController(),{signal}=cancel;
 const deadline=Math.min(scheduled+400,end-1);
 let socket,timer;
 try{
  state.fault='DISPATCH_WINDOW';
  const started=now();
  check(started<=scheduled+100&&started<deadline);
  const expired=new Promise((_,reject)=>{
   timer=setTimeout(()=>reject(Error('Deadline')),deadline-started);
  });
  const row=await Promise.race([expired,new Promise((resolve,reject)=>{
   state.fault='CONNECT';
   const client=connectFresh({signal});
   state.fault=used.has(client)?'REUSED_SOCKET':'SOCKET_STATE';
   check(client instanceof Socket&&!used.has(client)&&client.connecting&&!client.destroyed);
   used.add(client);
   socket=client;
   client.on('error',reject);
   check(!(client instanceof TLSSocket)&&!client.encrypted&&!client.server&&!client.readableEncoding&&
    !client.listenerCount('data')&&!client.listenerCount('readable')&&!client.listenerCount('connect')&&
    !client.readableLength&&!client.writableLength&&!client.bytesRead&&!client.bytesWritten);
   client.once('close',()=>{if(!client.readableEnded)reject(Error('Closed'))});
   state.fault='CONNECT';
   client.once('connect',()=>{
    try{
     state.fault='DESTINATION';
     const destination=JSON.stringify([client.remoteAddress,client.remotePort]);
     state.destination??=destination;
     check(destination===state.destination&&client.localPort&&client.remotePort&&
      !client.bytesRead&&!client.bytesWritten&&!client.autoSelectFamilyAttemptedAddresses?.length);
     const connection=createHash('sha256').update(state.salt)
      .update(JSON.stringify([client.localAddress,client.localPort,destination])).digest('hex');
     state.fault='REUSED_CONNECTION';
     check(!state.seen.has(connection));
     state.seen.add(connection);
     state.fault='DISPATCH_WINDOW';
     const challenge='studio-fresh '+sequence+' '+randomBytes(16).toString('hex');
     const response=Buffer.alloc(challenge.length+3);
     let size=0;
     const reply=new Promise((done,fail)=>{
      client.on('data',chunk=>{
       if(!Buffer.isBuffer(chunk)||size+chunk.length>response.length)return fail(Error('Oversize'));
       size+=chunk.copy(response,size);
      });
      client.once('end',()=>{
       const backend=String.fromCharCode(response.at(-2));
       if(size!==response.length||!['A','B'].includes(backend)||
          !response.equals(Buffer.from(challenge+' '+backend+'\n')))return fail(Error('Mismatch'));
       done(backend);
      });
     });
     client.setNoDelay(true);
     const sent=now();
     check(sent<=scheduled+100&&sent<deadline);
     state.fault='REPLY_OR_TELEMETRY';
     client.write(challenge+'\n');
     const observed=Promise.resolve().then(()=>telemetry({signal})).then(value=>{
      const {roles,sync,at}=structuredClone(value);
      check(Number.isSafeInteger(at)&&at>=sent&&at<=now()&&Array.isArray(roles)&&roles.length===2&&
       [roles[0],roles[1]].every(r=>['active','standby','fenced','unknown'].includes(r))&&
       ['isolated','in-sync','out-of-sync','unknown'].includes(sync));
      return {roles,sync};
     });
     Promise.all([reply,observed]).then(([backend,reading])=>{
      resolve({phase,sequence,sent,received:now(),connection,backend,...reading});
     },reject);
    }catch(error){reject(error)}
   });
  })]);
  state.fault='RESPONSE_WINDOW';
  check(row.received<=deadline&&row.received>=row.sent);
  return row;
 }finally{
  clearTimeout(timer);
  socket?.destroy();
  cancel.abort();
 }
}

export async function measureFresh(options){
 const {plan,runId,connections,boundaries:times,tls,connectFresh,telemetry}=options;
 const scope=sessionScope({plan,runId,connections,boundaries:times,tls});
 const boundaries=scope[4],interval=(boundaries[1]-boundaries[0])/counts[0];
 check(tls===undefined&&plan.units[0].probeCount===32&&typeof connectFresh==='function'&&
  typeof telemetry==='function'&&Number.isInteger(interval)&&interval>=20&&interval<=400&&
  counts.every((n,i)=>boundaries[i+1]-boundaries[i]===n*interval)&&
  boundaries[0]>=now()&&boundaries[0]-now()<=1000);
 const state={salt:randomBytes(32),seen:new Set(scope[3])};
 const samples=[];
 try{
  for(const [p,phase] of phases.entries()){
   for(let i=0;i<counts[p];i++){
    const scheduled=boundaries[p]+interval*i;
    while(now()<scheduled)await delay(Math.max(1,scheduled-now()));
    const row=await sample({connectFresh,telemetry},phase,samples.length+1,scheduled,boundaries[p+1],state);
    state.fault='SAMPLE_ORDER';
    const previous=samples.at(-1);
    if(previous)check(row.sent>previous.sent&&row.sent>=previous.received&&row.sent-previous.sent<=600);
    samples.push(row);
   }
  }
  return {...limits,status:'COLLECTED',scope,samples};
 }catch{
  return {...limits,status:'HOLD',fault:state.fault??'SCHEDULING',completed:samples.length,failedSequence:samples.length+1};
 }
}

// Use only after the independent session observer has signed its own evidence.
export function bindFresh(context,sessions,result){
 const scope=pairedScope(context,sessions);
 check(result.status==='COLLECTED'&&JSON.stringify(result.scope)===JSON.stringify(scope[1])&&
  result.samples.length===80&&context.now>=JSON.parse(sessions.payload).at);
 return {scope,at:context.now,samples:structuredClone(result.samples)};
}
