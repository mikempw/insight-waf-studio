// A second, immutable drift reference for the attended 114 GiB lab only.
// Neither this file nor the structural observation authorizes device writes.
import {isDeepStrictEqual as same} from 'node:util';
import {hkdfSync,randomUUID} from 'node:crypto';
import {linkSync,unlinkSync} from 'node:fs';
import {protectedFile,openSaved,sealSaved,writePrivate,syncDir,verifyDirectory,sha} from './rc88-saved-config.mjs';
import {checkpointFile} from './rc91-paired-checkpoint.mjs';
export const maintenanceFile='rc91-maintenance-114.enc';
const domain='studio/rc91/maintenance-114/v1';
const check=x=>{if(!x)throw Error('Maintenance reference unconfirmed')};
const digest=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
export function maintenanceReference(root,key,sample,layout,metadata,capture,now=Date.now()){
 return reference(root,key,sample,layout,metadata,capture,now,false);
}
// A larger, temporary clone cannot qualify as a matching maintenance pair.
// Require the precise recorded identities, saved state, module readback,
// layout and key metadata. The clone must have a different raw hash.
export function checkCopyReference(root,key,sample,layout,metadata,now=Date.now()){
 return reference(root,key,sample,layout,metadata,false,now,true);
}
function reference(root,key,sample,layout,metadata,capture,now,copy){
 verifyDirectory(root);
 const {current,checkpointDigest,result}=sample;
 const {started,finished,challenges,targets,binding}=current;
 check(typeof capture==='boolean'&&Number.isSafeInteger(started)&&Number.isSafeInteger(finished)&&
   started===result.started&&finished===result.finished&&started<finished&&finished<=now&&now-finished<60000&&
   digest(binding)&&digest(metadata)&&digest(layout)&&digest(checkpointDigest)&&
   targets.length===2&&targets.every(t=>digest(t.identity)&&digest(t.snapshot)&&digest(t.readback))&&
   targets[0].identity!==targets[1].identity&&challenges.length===2&&new Set(challenges).size===2);
 const source=root+'/'+checkpointFile,path=root+'/'+maintenanceFile;
 const verifyParent=()=>check(sha(protectedFile(source,8192))===checkpointDigest);
 verifyParent();
 const aad={domain,binding,checkpointDigest};
 const local=Buffer.from(hkdfSync('sha256',key,Buffer.alloc(0),domain,32));
 const record={started,finished,challenges,targets,layout,metadata};
 function open(data){
  const raw=openSaved(data,local,aad);
  try{return JSON.parse(raw)}finally{raw.fill(0)}
 }
 try{
  if(capture){
   const raw=Buffer.from(JSON.stringify(record)),temp=root+'/.'+randomUUID();
   try{
    writePrivate(temp,sealSaved(raw,local,aad));
    try{
     check(same(open(protectedFile(temp,8192)),record));
     verifyParent();
     linkSync(temp,path);
    }finally{unlinkSync(temp)}
    syncDir(root);
   }finally{raw.fill(0)}
  }
  const data=protectedFile(path,8192);
  const prior=open(data);
  verifyParent();
  check(protectedFile(path,8192).equals(data));
  if(copy){
   const [a,b]=prior.targets;
   let peer=targets[0];
   if(sample.peerBeforeStatus){
    check(result.profiles[0].drift==='SOFTWARE_UPDATE_STATUS_ONLY'&&peer.identity===a.identity&&
     peer.snapshot!==a.snapshot&&peer.readback!==a.readback);
    peer=sample.peerBeforeStatus;
   }
   check(prior.finished<started&&new Set([...prior.challenges,...challenges]).size===4&&
    prior.layout===layout&&prior.metadata===metadata&&b.snapshot!==targets[1].snapshot&&
    same(a,peer)&&same({...b,snapshot:targets[1].snapshot},targets[1]));
   return {copyOnly:true,digest:sha(data),at:prior.finished};
  }
  if(capture)check(same(prior,record));
  else check(prior.finished<started&&new Set([...prior.challenges,...challenges]).size===4&&
   same(prior.targets,targets)&&prior.layout===layout&&prior.metadata===metadata);
  return {digest:sha(data),at:prior.finished};
 }finally{local.fill(0)}
}
