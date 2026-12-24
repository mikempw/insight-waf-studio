// Synthetic authority outside the controller process. No device transport.
import {createServer} from 'node:net';
import {generateKeyPairSync,createHash,sign} from 'node:crypto';
const {privateKey,publicKey}=generateKeyPairSync('ed25519');
const hash=x=>createHash('sha256').update(JSON.stringify(x)).digest('hex');
process.once('message',({socket,request,scenario})=>{
 let checks=0,receipt;
 const server=createServer(client=>{
  let raw='';
  client.on('error',()=>{});
  client.on('data',part=>{
   raw+=part;
   if(!raw.endsWith('\n'))return;
   const message=JSON.parse(raw),action=message[1];
   let body;
   if(action==='attest')body={attestation:request.attestation,decidedAt:request.decidedAt};
   if(action==='decide')body=request.signature;
   if(action==='check')body={epoch:request.attestation.epoch,exclusive:true,independentCustody:true,
    ownersFenced:!(++checks===3&&scenario==='revoked')};
   if(action==='archive'){
    receipt=message[4];
    process.send({stored:receipt});
    body=scenario==='archive-loss'?'unconfirmed':hash(message[4]);
   }
   if(action==='retrieve'&&receipt){
    const {pair,journalDigest}=receipt.policy;
    if(hash(message[4])===hash({pair,journalDigest})){
     body=receipt;
     if(scenario==='missing')body=null;
     if(scenario==='different-time')body={...receipt,recordedAt:receipt.recordedAt-1};
     if(scenario==='different-policy')body={...receipt,policy:{...receipt.policy,inventory:'a'.repeat(64)}};
     if(scenario==='different-request')body={...receipt,request:{...receipt.request,signature:'0'.repeat(128)}};
    }
   }
   const digest=(scenario==='replay'||(scenario==='replay-read'&&action==='retrieve'))?hash('old'):hash(message);
   const signature=sign(null,Buffer.from(JSON.stringify(['rc65/reply',digest,body])),privateKey).toString('hex');
   client.end(JSON.stringify({body,signature}));
  });
 });
 server.listen(socket,()=>process.send({key:publicKey.export({format:'der',type:'spki'}).toString('base64')}));
});
