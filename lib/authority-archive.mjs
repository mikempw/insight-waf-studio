// One independent broker directory per incident pair, outside controller custody.
// Create the final inode exclusively. A crash can leave an incomplete receipt
// requiring reconciliation, but a retry must never replace an earlier decision.
import {constants as C,openSync,closeSync,readFileSync,writeFileSync,fsyncSync,
 fstatSync,realpathSync} from 'node:fs';
import {createHash,createPublicKey,verify} from 'node:crypto';
import {authorityPayload} from './authority-approvals.mjs';
import {checkPolicyFile} from './disposition-broker.mjs';
import {exactFields} from './incident-review.mjs';

const requireValid=ok=>{if(!ok)throw Error('Unconfirmed independent archive')};
const digest=bytes=>createHash('sha256').update(bytes).digest('hex');
const key=pin=>createPublicKey({key:Buffer.from(pin,'base64'),format:'der',type:'spki'});

// The independently pinned pair and trace stand in for the controller's
// database. Reconstruct the signed RC.59 bytes without accepting a payload.
function validate(receipt,policy,now,fresh){
 requireValid(exactFields(receipt,['policy','request','recordedAt'])&&
  JSON.stringify(receipt.policy)===JSON.stringify(policy));
 const {request,recordedAt}=receipt;
 requireValid(exactFields(request,['observation','attestation','decidedAt','signature']));
 const {signature,...intent}=request;
 requireValid(Number.isSafeInteger(recordedAt)&&recordedAt<=now);
 const payload=authorityPayload(intent,policy,recordedAt);
 if(fresh)requireValid(authorityPayload(intent,policy,now)===payload);
 requireValid(typeof signature==='string'&&/^[a-f0-9]{128}$/.test(signature)&&
  verify(null,Buffer.from(payload),key(policy.disposition),Buffer.from(signature,'hex')));
}

export function openArchive(directory,policy){
 requireValid(process.platform==='linux'&&realpathSync(directory)===directory);
 const bytes=Buffer.from(JSON.stringify(policy));
 checkPolicyFile(bytes);
 const pinned=JSON.parse(bytes);
 let identity,observed;
 function access(operation){
  const dir=openSync(directory,C.O_DIRECTORY|C.O_NOFOLLOW|C.O_RDONLY);
  try{
   const st=fstatSync(dir,{bigint:true});
   identity??=st;
   const path='/proc/self/fd/'+dir;
   requireValid(realpathSync(path)===directory&&st.dev===identity.dev&&st.ino===identity.ino&&
    st.uid===BigInt(process.getuid())&&(st.mode&0o7777n)===0o700n);
   return operation(path+'/retirement.json',dir);
  }finally{closeSync(dir)}
 }
 access(()=>{});
 function read(optional){
  return access(path=>{
   let fd;
   try{fd=openSync(path,C.O_RDONLY|C.O_NONBLOCK|C.O_NOFOLLOW)}
   catch(error){if(optional&&!observed&&error.code==='ENOENT')return null;throw error}
   try{
    const st=fstatSync(fd);
    requireValid(st.isFile()&&st.nlink===1&&st.uid===process.getuid()&&
     (st.mode&0o7777)===0o400&&st.size<=32768+65);
    const raw=readFileSync(fd);
    const body=raw.subarray(65);
    requireValid(raw.length===st.size&&raw.subarray(0,65).equals(Buffer.from(digest(body)+'\n')));
    const receipt=JSON.parse(body);
    requireValid(Buffer.from(JSON.stringify(receipt)).equals(body));
    validate(receipt,pinned,Date.now(),false);
    const hash=digest(body);
    requireValid(!observed||hash===observed);
    observed=hash;
    return receipt;
   }finally{closeSync(fd)}
  });
 }
 return {
  exists:()=>read(true)!==null,
  retrieve:()=>read(false),
  store(receipt){
   requireValid(!observed);
   const body=Buffer.from(JSON.stringify(receipt));
   requireValid(body.length<=32768);
   const data=JSON.parse(body);
   validate(data,pinned,Date.now(),true);
   const hash=digest(body);
   access((path,dir)=>{
    const fd=openSync(path,C.O_CREAT|C.O_EXCL|C.O_NOFOLLOW|C.O_WRONLY,0o400);
    try{
     writeFileSync(fd,Buffer.concat([Buffer.from(hash+'\n'),body]));
     fsyncSync(fd);
    }finally{closeSync(fd)}
    fsyncSync(dir);
   });
   requireValid(JSON.stringify(read(false))===body.toString());
   validate(data,pinned,Date.now(),true);
   return hash;
  }
 };
}
