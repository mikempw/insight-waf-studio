// Only two saved files per fixed appliance. No server commands, paths or key
// material from the browser. Restore proof here means bytes in memory only.
import {createHash,createCipheriv,createDecipheriv,randomBytes} from 'node:crypto';
import {readSync,readlinkSync,fstatSync,closeSync,readFileSync,openSync,fsyncSync,
 lstatSync,realpathSync,writeFileSync,constants as C} from 'node:fs';
import {isDeepStrictEqual} from 'node:util';
const requireValid=ok=>{if(!ok)throw Error('Saved configuration unconfirmed')};
export const sha=bytes=>createHash('sha256').update(bytes).digest('hex');
export const filenames=Object.freeze(['bigip.conf','bigip_base.conf']);
const max=32*1024*1024;
const magic=Buffer.from('STUDIO-SAVED-CONFIG-1\n');
export function readBackupKey(){return readKeyPipe(3)}
export function readDiskKey(){return readKeyPipe(4)}
function readKeyPipe(index){
 const fd=fstatSync(index);
 requireValid(fd.isFIFO()&&readlinkSync('/proc/self/fd/'+index)==='pipe:['+fd.ino+']');
 const bytes=Buffer.alloc(33);
 try{
  let n=0;
  while(n<33){
   const count=readSync(index,bytes,n,33-n,null);
   if(!count)break;
   n+=count;
  }
  requireValid(n===32&&new Set(bytes.subarray(0,n)).size>=12);
  return Buffer.from(bytes.subarray(0,32));
 }finally{bytes.fill(0);closeSync(index)}
}
export function validateSaved(frame){
 const end=frame.indexOf(10);
 requireValid(end>0&&end<100);
 const data=frame.subarray(end+1);
 requireValid(data.length>0&&data.length<=max&&frame.subarray(0,end).equals(Buffer.from(data.length+' '+sha(data))));
 return data;
}
export function sealSaved(data,key,binding){
 requireValid(data.length>0&&data.length<=max);
 const nonce=randomBytes(12),enc=createCipheriv('aes-256-gcm',key,nonce);
 enc.setAAD(Buffer.from(JSON.stringify(binding)));
 return Buffer.concat([magic,nonce,enc.update(data),enc.final(),enc.getAuthTag()]);
}
export function openSaved(bytes,key,binding){
 requireValid(bytes.length>magic.length+28&&bytes.length<=max+magic.length+28&&bytes.subarray(0,magic.length).equals(magic));
 const n=magic.length,dec=createDecipheriv('aes-256-gcm',key,bytes.subarray(n,n+12));
 dec.setAAD(Buffer.from(JSON.stringify(binding)));
 dec.setAuthTag(bytes.subarray(-16));
 const part=dec.update(bytes.subarray(n+12,-16));
 try{return Buffer.concat([part,dec.final()])}finally{part.fill(0)}
}

export function protectedFile(path,limit){
 const st=lstatSync(path);
 requireValid(realpathSync(path)===path&&st.isFile()&&st.nlink===1&&st.uid===process.getuid()&&
  (st.mode&0o7777)===0o600&&st.size>0&&st.size<=limit);
 const fd=openSync(path,C.O_RDONLY|C.O_NOFOLLOW|C.O_NONBLOCK);
 try{
  requireValid(isDeepStrictEqual(fstatSync(fd),st));
  const bytes=readFileSync(fd);
  requireValid(bytes.length===st.size&&fstatSync(fd).ctimeMs===st.ctimeMs);
  return bytes;
 }finally{closeSync(fd)}
}
export function writePrivate(path,bytes){
 writeFileSync(path,bytes,{flag:'wx',flush:true,mode:0o600});
 requireValid(protectedFile(path,bytes.length).equals(bytes));
}
export function verifyDirectory(path){
 const s=lstatSync(path);
 requireValid(realpathSync(path)===path&&s.isDirectory()&&s.uid===process.getuid()&&(s.mode&0o7777)===0o700);
}
export function syncDir(path){
 const fd=openSync(path,C.O_DIRECTORY|C.O_NOFOLLOW|C.O_RDONLY);
 try{fsyncSync(fd)}finally{closeSync(fd)}
}
export function verifyBundle(dir,key,pin,expectedId){
 verifyDirectory(dir);
 const bytes=protectedFile(dir+'/manifest.json',65536);
 requireValid(sha(bytes)===pin);
 const {schema,id,inventory,incident,state,files}=JSON.parse(bytes);
 requireValid(schema===1&&[inventory,incident,state].every(v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v))&&
  id===expectedId&&typeof id==='string'&&/^[a-f0-9-]{36}$/.test(id)&&Array.isArray(files)&&files.length===4);
 for(const [i,entry] of files.entries()){
  const slot=Math.floor(i/2),name=filenames[i%2];
  const blob=protectedFile(dir+'/'+slot+'-'+name+'.enc',max+100);
  requireValid(sha(blob)===entry.encrypted);
  const data=openSaved(blob,key,{schema,id,inventory,incident,state,slot,name});
  try{requireValid(entry.sha256===sha(data)&&entry.size===data.length)}finally{data.fill(0)}
 }
 return {savedFiles:4,byteRestoreChecked:true,completeApplianceBackup:false,rollbackVerified:false,
  reentryAuthorized:false,deploymentEnabled:false};
}
