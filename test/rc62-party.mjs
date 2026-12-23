// Synthetic IPC drill only. Each disposable process owns exactly one private key.
import {generateKeyPairSync,sign,createPublicKey} from 'node:crypto';
import {observeRecovery,reviewRecovery,fenceMessage} from '../lib/recovery-proof.mjs';
const role=process.argv[2];
const {publicKey,privateKey}=generateKeyPairSync('ed25519');
const signer={publicKey,sign:s=>sign(null,Buffer.from(s),privateKey).toString('hex')};
const encode=k=>k.export({type:'spki',format:'der'}).toString('base64');
let context,local;
process.on('message',request=>{
 try{
  const {op}=request;
  if(op==='setup'&&!context){
   const {plan,row,trust}=request;
   trust.publicKey=createPublicKey({type:'spki',format:'der',key:Buffer.from(trust.pin,'base64')});
   context={plan,row,readFence:()=>trust,signer,clock:()=>150};
   local=request.sample;
   process.send({ready:true});
  }else if(role==='coordinator'&&op==='grant'){
   const lease={epoch:'e'.repeat(64),since:120,expires:200};
   process.send({...lease,signature:signer.sign(fenceMessage(request.scope,lease))});
  }else if(role==='observer'&&op==='observe'){
   process.send(observeRecovery(context,local));
  }else if(role==='reviewer'&&op==='review'){
   process.send(reviewRecovery(context,request.receipt,local));
  }else throw Error();
 }catch{process.send({refused:true})}
});
process.send({pin:encode(publicKey)});
