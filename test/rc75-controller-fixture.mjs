// Synthetic controller in a separate event loop for synchronous RC.65 calls.
import {broker,disposition} from '../lib/disposition-broker.mjs';
process.once('message',({policy,path,socket,observation})=>{
 const {inventory,journalDigest,pair}=policy;
 const channel=broker(policy,socket);
 const preflight=channel.exchange('preflight',{inventory,journalDigest,pair});
 const result=disposition(path,observation,inventory,channel,()=>750);
 const receipt=channel.exchange('retrieve',{pair,journalDigest});
 process.send({preflight,result,receipt});
});
