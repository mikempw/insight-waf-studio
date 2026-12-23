// Offline Linux/WSL only. Use the existing journal checker for both directions.
// Input is one passphrase line on a pipe. No service activation or takeover.
// Format v1: magic, 16-byte salt, 12-byte IV, ciphertext, 16-byte GCM tag.
// Header bytes are authenticated. v1 fixes the KDF parameters locally.
import {createCipheriv,createDecipheriv,createHash,randomBytes,scryptSync} from 'node:crypto';
import {spawnSync} from 'node:child_process';
import {closeSync,constants as C,fstatSync,fsyncSync,linkSync,lstatSync,mkdtempSync,openSync,
 readSync,realpathSync,rmSync,statfsSync,unlinkSync,writeSync} from 'node:fs';
import {basename,dirname,join,resolve} from 'node:path';
import {fileURLToPath} from 'node:url';

const checker=fileURLToPath(new URL('./journal-recovery.mjs',import.meta.url));
const magic=Buffer.from('STUDIO-JOURNAL-V1\n','ascii');
const headerLength=magic.length+28,tagLength=16;
const digest=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const check=ok=>{if(!ok)throw Error('Recovery unconfirmed')};
const privateFile=C.O_RDONLY|C.O_NOFOLLOW|C.O_NONBLOCK;
function privatePath(path,dir=false){
 check(resolve(path)===path&&realpathSync(path)===path);
 const st=lstatSync(path);
 check(st.uid===process.getuid()&&(st.mode&0o7777)===(dir?0o700:0o600));
 check(dir?st.isDirectory():st.isFile()&&st.nlink===1&&st.size>0&&Number.isSafeInteger(st.size));
 return st;
}
function absent(path){
 try{lstatSync(path)}catch(error){if(error.code==='ENOENT')return;throw error}
 throw Error('Existing path');
}
function clean(path){
 for(const suffix of ['-wal','-shm','-journal'])absent(path+suffix);
}
function syncDirectory(path){
 const fd=openSync(path,C.O_RDONLY|C.O_DIRECTORY|C.O_NOFOLLOW);
 try{fsyncSync(fd)}finally{closeSync(fd)}
}

async function passphrase(){
 check(!process.stdin.isTTY);
 const pass=Buffer.alloc(1026);
 let length=0;
 try{
  for await(const part of process.stdin){
   try{check(length+part.length<=pass.length);length+=part.copy(pass,length)}
   finally{part.fill(0)}
  }
  if(pass[length-1]===10){
   length--;
   if(pass[length-1]===13)length--;
  }
  const input=pass.subarray(0,length);
  check(length>=16&&length<=1024&&input.every(n=>n!==0&&n!==10&&n!==13)&&input.some(n=>n>32));
  return Buffer.from(input);
 }finally{pass.fill(0)}
}
function journal(mode,source,destination,expected){
 const args=[checker,mode,source,destination];
 if(expected)args.push(expected);
 const result=spawnSync(process.execPath,args,{env:{},stdio:['ignore','pipe','ignore'],maxBuffer:4096,encoding:'utf8'});
 check(result.status===0&&!result.error);
 const row=JSON.parse(result.stdout);
 check(row.mode===mode&&digest(row.sha256)&&row.reviewRequired===true&&row.deploymentEnabled===false);
 for(const k of ['rehearsals','events','watermark','quarantined','controllerHolds','dispositions'])
  check(Number.isSafeInteger(row[k])&&row[k]>=0);
 return row;
}
function write(fd,bytes){
 let offset=0;
 while(offset<bytes.length){
  const n=writeSync(fd,bytes,offset,bytes.length-offset);
  check(n>0);
  offset+=n;
 }
}
function transform(source,destination,encrypt,expected,pass){
 const initial=privatePath(source),input=openSync(source,privateFile);
 let output,key;
 const chunk=Buffer.alloc(65536);
 try{
  const same=st=>check(st.dev===initial.dev&&st.ino===initial.ino&&st.nlink===1&&
   st.size===initial.size&&st.ctimeMs===initial.ctimeMs&&st.mtimeMs===initial.mtimeMs);
  same(fstatSync(input));
  const header=encrypt?Buffer.concat([magic,randomBytes(28)]):Buffer.alloc(headerLength);
  if(!encrypt){
   check(initial.size>headerLength+tagLength&&readSync(input,header)===headerLength);
   check(header.subarray(0,magic.length).equals(magic));
  }
  const salt=header.subarray(magic.length,magic.length+16);
  key=scryptSync(pass,salt,32,{N:131072,r:8,p:1,maxmem:192*1024*1024});
  const codec=(encrypt?createCipheriv:createDecipheriv)('aes-256-gcm',key,header.subarray(-12),{authTagLength:tagLength});
  codec.setAAD(header);
  const encrypted=createHash('sha256').update(header),plain=createHash('sha256');
  output=openSync(destination,'wx',0o600);
  if(encrypt)write(output,header);
  // During restore unauthenticated bytes stay in a private temporary memory
  // filesystem. Never submit them to SQLite or publish them before final().
  let remaining=initial.size-(encrypt?0:headerLength+tagLength);
  while(remaining>0){
   const length=readSync(input,chunk,0,Math.min(chunk.length,remaining));
   check(length>0);
   remaining-=length;
   const data=chunk.subarray(0,length),converted=codec.update(data);
   plain.update(encrypt?data:converted);
   encrypted.update(encrypt?converted:data);
   try{write(output,converted)}finally{converted.fill(0)}
  }
  const tag=Buffer.alloc(tagLength);
  if(!encrypt){
   check(readSync(input,tag)===tagLength);
   codec.setAuthTag(tag);
  }
  check(codec.final().length===0);
  if(encrypt){codec.getAuthTag().copy(tag);write(output,tag)}
  const encryptedSha256=encrypted.update(tag).digest('hex'),sha256=plain.digest('hex');
  check((encrypt?sha256:encryptedSha256)===expected);
  same(fstatSync(input));same(privatePath(source));
  fsyncSync(output);
  return {encryptedSha256,sha256};
 }finally{
  key?.fill(0);chunk.fill(0);
  closeSync(input);
  if(output!==undefined)closeSync(output);
 }
}

// Inherit the two wrapping secrets on separate one-use pipes. Read at most
// one extra byte so a concatenated or ambiguous secret fails closed.
function readWrappingSecrets(){
 const buffers=[Buffer.alloc(33),Buffer.alloc(33)];
 try{
  for(const [i,b] of buffers.entries()){
   const fd=i+3,stat=fstatSync(fd);
   check(stat.isFIFO()||stat.isSocket());
   let offset=0;
   while(offset<b.length){
    const n=readSync(fd,b,offset,b.length-offset);
    if(!n)break;
    offset+=n;
   }
   closeSync(fd);
   check(offset===32);
  }
  return buffers.map(b=>b.subarray(0,32));
 }catch(error){
  for(const b of buffers)b.fill(0);
  throw error;
 }
}
async function run(args,temporaryPass,verifyCopy){
 check(process.platform==='linux'&&Number(process.versions.node.split('.')[0])===24);
 const [mode,source,destination,expected,...extra]=args;
 if(mode==='verify-signers'){
  const [,backup,pin,observer,reviewer]=args;
  // Arguments: encrypted snapshot, trusted ciphertext digest, observer and
  // reviewer envelopes. Restore to private tmpfs only, even on failure.
  check(args.length===5&&digest(pin));
  check(realpathSync('/dev/shm')==='/dev/shm'&&statfsSync('/dev/shm').type===0x01021994);
  const dir=mkdtempSync('/dev/shm/studio-signer-check-');
  try{
   const file=join(dir,'review.sqlite');
   const report=await run(['restore',backup,file,pin],undefined,async (restored,sha)=>{
    const {checkRestoredSigners}=await import('../lib/recovery-key-drill.mjs');
    return checkRestoredSigners(restored,sha,observer,reviewer,readWrappingSecrets);
   });
   return {...report,mode,reviewCopyRetained:false};
  }finally{rmSync(dir,{recursive:true,force:true})}
 }
 check(!extra.length);
 // A drill is ephemeral. It cannot select an output or accept a restore digest.
 if(mode==='drill'){
  check(destination===undefined&&expected===undefined&&typeof source==='string');
  check(statfsSync('/dev/shm').type===0x01021994);
  const dir=mkdtempSync('/dev/shm/studio-drill-');
  const pass=randomBytes(32);
  try{
   const report=await run(['backup',source,join(dir,'test.enc')],pass);
   const {encryptedSha256,...summary}=report;
   return {...summary,mode,backupRetained:false};
  }finally{
   pass.fill(0);
   rmSync(dir,{recursive:true,force:true});
  }
 }
 const encrypt=mode==='backup';
 check(encrypt?expected===undefined:mode==='restore'&&digest(expected));
 process.umask(0o077);
 privatePath(dirname(source),true);privatePath(source);clean(source);
 const identity=()=>{
  const st=lstatSync(source,{bigint:true});
  return [st.dev,st.ino,st.size,st.ctimeNs,st.mtimeNs].join('/');
 };
 const original=identity();
 const unchanged=()=>{
  privatePath(dirname(source),true);privatePath(source);clean(source);
  check(identity()===original);
 };
 const parent=dirname(destination);
 privatePath(parent,true);
 check(resolve(destination)===destination&&!/-(?:wal|shm|journal)$/.test(basename(destination)));
 check(!destination.includes('/.local/state/insight-studio/'));
 absent(destination);clean(destination);
 check(realpathSync('/dev/shm')==='/dev/shm'&&statfsSync('/dev/shm').type===0x01021994);
 const ram=mkdtempSync('/dev/shm/insight-recovery-'),plain=join(ram,'private.sqlite');
 let stage,record,hashes,pass;
 try{
  if(encrypt)stage=mkdtempSync(join(parent,'.encrypted-journal-'));
  pass=temporaryPass??await passphrase();
  unchanged();
  if(encrypt){
   record=journal('backup',source,plain);
   const file=join(stage,'snapshot.enc');
   hashes=transform(plain,file,true,record.sha256,pass);
   // Exercise the actual restore path before publishing any backup. Verify
   // every snapshot byte, then independently reopen the restored SQLite file.
   const decoded=join(ram,'decoded.sqlite');
   const proof=transform(file,decoded,false,hashes.encryptedSha256,pass);
   check(proof.sha256===record.sha256);
   const restored=journal('restore',decoded,join(ram,'checked.sqlite'),record.sha256);
   for(const field of ['sha256','watermark','events','rehearsals','quarantined','controllerHolds','dispositions'])
    check(restored[field]===record[field]);
   check(JSON.stringify(restored.recovery)===JSON.stringify(record.recovery));
   privatePath(file);privatePath(parent,true);unchanged();clean(destination);
   linkSync(file,destination);unlinkSync(file);syncDirectory(stage);syncDirectory(parent);
  }else{
   hashes=transform(source,plain,false,expected,pass);
   unchanged();
   record=journal('restore',plain,destination,hashes.sha256);
   check(record.sha256===hashes.sha256);
   if(verifyCopy)record.recovery=await verifyCopy(destination,record.sha256);
  }
  const {watermark,rehearsals,events,quarantined,controllerHolds,dispositions}=record;
  return {mode,journalRestoreChecked:true,recovery:record.recovery,encryptedSha256:hashes.encryptedSha256,watermark,rehearsals,events,quarantined,
   controllerHolds,dispositions,reviewRequired:true,reentryAuthorized:false,deploymentEnabled:false};
 }finally{
  pass?.fill(0);
  rmSync(ram,{recursive:true,force:true});
  if(stage)rmSync(stage,{recursive:true,force:true});
 }
}
try{console.log(JSON.stringify(await run(process.argv.slice(2))))}
catch{
 console.error('Offline recovery failed. Preserve the source and inspect any interrupted publication before retrying.');
 process.exitCode=1;
}
