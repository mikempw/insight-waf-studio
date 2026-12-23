// External service only. Neither the controller nor the browser has its keys.
import {createHash,createPublicKey,sign} from 'node:crypto';
import {createServer} from 'node:tls';
import {exactFields,incidentReview} from './incident-review.mjs';
import {checkPolicyFile} from './disposition-broker.mjs';
import {approved,validateReviewSample} from './authority-approvals.mjs';

const bytes=value=>Buffer.from(JSON.stringify(value));
export const digest=value=>createHash('sha256').update(bytes(value)).digest('hex');
const requireValid=ok=>{if(!ok)throw Error('Authority unavailable')};
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
export function compact(raw){
 requireValid(Buffer.isBuffer(raw)&&raw.length>0&&raw.length<=32768);
 const value=JSON.parse(raw.toString('utf8'));
 requireValid(bytes(value).equals(raw));
 return value;
}

export function createDispatcher({policy:input,key,archive,provider,clock=Date.now}){
 const policy=structuredClone(input);
 const {sha256}=checkPolicyFile(bytes(policy));
 requireValid(key.type==='private'&&key.asymmetricKeyType==='ed25519'&&
  createPublicKey(key).export({format:'der',type:'spki'}).toString('base64')===policy.broker);
 const {inventory,journalDigest,pair}=policy;
 const seen=new Map();
 let busy=false,last=0,pending;
 function now(){
  const time=clock();
  requireValid(Number.isSafeInteger(time)&&time>0&&time>=last);
  return last=time;
 }
 async function handle(action,data){
  if(action==='preflight'){
   requireValid(exactFields(data,['inventory','journalDigest','pair'])&&data.inventory===inventory&&
    data.journalDigest===journalDigest&&digest(data.pair)===digest(pair));
   archive.exists();
   return approved(action,data,policy,provider,now);
  }
  if(action==='retrieve'){
   requireValid(exactFields(data,['pair','journalDigest'])&&data.journalDigest===journalDigest&&digest(data.pair)===digest(pair));
   return archive.retrieve();
  }
  if(action==='window'||action==='review'){
   return approved(action,data,policy,provider,now,archive.retrieve());
  }
  if(action==='prepareReview'){
   // The independent archive supplies the receipt. A client may submit
   // a fresh review sample only, never a substitute retirement record.
   const receipt=archive.retrieve();
   const pin=digest(receipt);
   requireValid(validateReviewSample(data,policy,receipt,now()));
   const reply=await provider(action,structuredClone({...data,receipt}),null);
   const current=archive.retrieve();
   requireValid(digest(current)===pin&&validateReviewSample(data,policy,current,now()));
   requireValid(reply==='WAITING'||reply==='READY');
   return reply;
  }
  if(action==='prepare'){
   // Hand off a fresh retirement observation only. No pending decision,
   // lease or archive entry is created by a readiness response.
   const valid=()=>!archive.exists()&&(!pending||now()>=pending.until)&&
    exactFields(data,['observation','inventory'])&&data.inventory===inventory&&
    incidentReview(data.observation,null,null,now()).reason==='INDEPENDENT_FENCE_AND_REVIEW_REQUIRED'&&
    !Object.hasOwn(data.observation,'decision');
   requireValid(valid());
   const reply=await provider(action,structuredClone(data),null);
   requireValid(valid()&&(reply==='WAITING'||reply==='READY'));
   return reply;
  }
  if(action==='attest'){
   requireValid(!archive.exists()&&(!pending||now()>=pending.until));
   const intent=await approved(action,data,policy,provider,now);
   const {challenge,evidence,started}=data.observation;
   const {epoch,expires}=intent.attestation;
   pending={request:{observation:data.observation,...intent},lease:{epoch,challenge,evidence},
    until:Math.min(expires,started+60000)};
   return intent;
  }
  requireValid(pending&&now()<pending.until);
  const live=async()=>{
   const result=await approved('check',pending.lease,policy,provider,now);
   requireValid(now()<pending.until);
   return result;
  };
  if(action==='check'){
   requireValid(digest(data)===digest(pending.lease));
   return live();
  }
  requireValid(!archive.exists());
  if(action==='decide'){
   requireValid(!pending.signature&&digest(data.request)===digest(pending.request));
   await live();
   const signature=await approved(action,data,policy,provider,now);
   await live();
   pending.signature=signature;
   return signature;
  }
  requireValid(action==='archive'&&pending.signature&&
   digest(data.request)===digest({...pending.request,signature:pending.signature}));
  await live();
  return archive.store(data);
 }
 return async raw=>{
  requireValid(!busy);
  busy=true;
  try{
   const message=compact(raw);
   requireValid(Array.isArray(message)&&message.length===5);
   const [scope,action,nonce,hash,data]=message;
   requireValid(scope==='rc65/disposition'&&typeof action==='string'&&
    typeof nonce==='string'&&uuid.test(nonce)&&hash===sha256);
   const start=now();
   for(const [id,expiry] of seen)if(expiry<=start)seen.delete(id);
   requireValid(!seen.has(nonce)&&seen.size<4096);
   seen.set(nonce,start+300000);
   const body=await handle(action,data);
   requireValid(now()-start<3000);
   const signature=sign(null,bytes(['rc65/reply',digest(message),body]),key).toString('hex');
   const response=bytes({body,signature});
   requireValid(response.length<=32768);
   return response;
  }finally{busy=false}
 };
}

export function authorityServer({ca,cert,key,clientSha256},dispatch,audit){
 requireValid(typeof clientSha256==='string'&&/^[a-f0-9]{64}$/.test(clientSha256));
 const server=createServer({ca,cert,key,requestCert:true,rejectUnauthorized:true,
  minVersion:'TLSv1.3',handshakeTimeout:2500},socket=>{
  const timer=setTimeout(()=>socket.destroy(),3400);
  socket.once('close',()=>clearTimeout(timer));
  socket.on('error',()=>socket.destroy());
  const peer=socket.getPeerCertificate();
  if(!socket.authorized||!peer.raw||socket.isSessionReused()||
    createHash('sha256').update(peer.raw).digest('hex')!==clientSha256){
   audit('peer-denied');
   return socket.destroy();
  }
  let input=Buffer.alloc(0);
  socket.on('data',function read(chunk){
   if(input.length+chunk.length>32769)return socket.destroy();
   input=Buffer.concat([input,chunk]);
   const lf=input.indexOf(10);
   if(lf===-1)return;
   socket.off('data',read);
   if(lf!==input.length-1)return socket.destroy();
   const raw=input.subarray(0,lf),id=createHash('sha256').update(raw).digest('hex');
   dispatch(raw).then(response=>{
    audit('answered',id,JSON.parse(raw)[1]);
    if(!socket.destroyed)socket.end(response);
   }).catch(()=>{audit('denied',id);socket.destroy()});
  });
 });
 server.on('tlsClientError',()=>audit('tls-denied'));
 server.maxConnections=16;
 return server;
}
