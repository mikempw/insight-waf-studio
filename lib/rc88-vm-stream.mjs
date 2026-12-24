// Authenticated fixed-size frames for multi-GiB backups. A final empty
// frame authenticates the length. The ordinary verify and inspect paths never
// write plaintext. Restore takes only a caller-created protected file handle.
import {createCipheriv,createDecipheriv,createHash,randomBytes} from 'node:crypto';
import {createZstdDecompress} from 'node:zlib';
import {pipeline} from 'node:stream/promises';
import {auditVma} from './rc88-vma-audit.mjs';
import {open} from 'node:fs/promises';
import {constants as C,readFileSync} from 'node:fs';

const requireValid=v=>{if(!v)throw Error('Incomplete archive')};
const size=4*1024*1024,magic=Buffer.from('STUDIO-VMA-1\n');
function parameters(prefix,n,binding,len){
 const iv=Buffer.alloc(12);
 prefix.copy(iv);iv.writeUInt32BE(n,8);
 const header=Buffer.alloc(4);
 header.writeUInt32BE(len);
 return {header,iv,aad:Buffer.concat([magic,iv,header,Buffer.from(JSON.stringify(binding))])};
}
function result(bytes,digest,stored){
 return {bytes,content:digest.digest('hex'),encrypted:stored.digest('hex')};
}
export async function sealArchive(source,path,key,binding){
 const file=await open(path,'wx',0o600);
 const prefix=randomBytes(8),digest=createHash('sha256'),stored=createHash('sha256');
 const buf=Buffer.alloc(size);
 let used=0,n=0,bytes=0;
 async function write(data){
  stored.update(data);
  await file.writeFile(data);
 }
 async function frame(){
  const {header,iv,aad}=parameters(prefix,n++,binding,used);
  const enc=createCipheriv('aes-256-gcm',key,iv);
  enc.setAAD(aad);
  const sealed=enc.update(buf.subarray(0,used));
  enc.final();
  await write(Buffer.concat([header,sealed,enc.getAuthTag()]));
  used=0;
 }
 try{
  await write(Buffer.concat([magic,prefix]));
  for await(const part of source){
   bytes+=part.length;
   requireValid(bytes<=256*1024**3);
   digest.update(part);
   for(let offset=0;offset<part.length;){
    const count=part.copy(buf,used,offset,offset+size-used);
    offset+=count;used+=count;
    if(used===size)await frame();
   }
  }
  requireValid(bytes>0);
  if(used)await frame();
  await frame();
  await file.sync();
  return result(bytes,digest,stored);
 }finally{buf.fill(0);await file.close()}
}

async function* frames(path,key,binding,out,extract){
 const file=await open(path,C.O_RDONLY|C.O_NOFOLLOW|C.O_NONBLOCK);
 const digest=createHash('sha256'),stored=createHash('sha256');
 let n=0,bytes=0,pos=0;
 async function read(len){
  const data=Buffer.alloc(len);
  for(let i=0;i<len;){
   const {bytesRead}=await file.read(data,i,len-i,pos);
   requireValid(bytesRead>0);
   i+=bytesRead;pos+=bytesRead;
  }
  stored.update(data);
  return data;
 }
 try{
  const st=await file.stat();
  requireValid(st.isFile()&&st.nlink===1&&st.uid===process.getuid()&&(st.mode&0o7777)===0o600);
  requireValid((await read(magic.length)).equals(magic));
  const prefix=await read(8);
  for(;;){
   const len=(await read(4)).readUInt32BE();
   requireValid(len<=size&&bytes+len<=256*1024**3);
   const {iv,aad}=parameters(prefix,n++,binding,len);
   const dec=createDecipheriv('aes-256-gcm',key,iv);
   dec.setAAD(aad);
   const plain=dec.update(await read(len));
   try{
    dec.setAuthTag(await read(16));dec.final();
    if(!len)break;
    bytes+=len;digest.update(plain);
    if(extract)yield Buffer.from(plain);
   }finally{plain.fill(0)}
  }
  const end=await file.stat();
  requireValid(bytes>0&&pos===st.size&&end.size===pos&&end.ctimeMs===st.ctimeMs);
  Object.assign(out,result(bytes,digest,stored));
 }finally{await file.close()}
}

export async function verifyArchive(path,key,binding){
 const result={};
 await frames(path,key,binding,result,false).next();
 return result;
}
export async function inspectDisk(path,key,binding,target){
 return inspectStream(path,key,binding,target);
}
async function inspectStream(path,key,binding,target,consumeCluster){
 const result={};
 const disk=await pipeline(frames(path,key,binding,result,true),
  createZstdDecompress({chunkSize:256*1024}),source=>auditVma(source,target,consumeCluster));
 return {result,disk};
}

// The controller creates a dedicated file exclusively inside a private,
// encrypted temporary filesystem. Keep ownership and cleanup with that caller.
// Linux ignores positional offsets on append handles, so check actual flags.
async function outputState(handle){
 requireValid(process.platform==='linux'&&Number.isSafeInteger(handle?.fd)&&handle.fd>=0);
 const st=await handle.stat();
 requireValid(st.isFile()&&st.uid===process.getuid()&&st.nlink===1&&(st.mode&0o7777)===0o600);
 const flags=readFileSync('/proc/self/fdinfo/'+handle.fd,'utf8').match(/^flags:\s*([0-7]+)$/m);
 requireValid(flags);
 const mode=parseInt(flags[1],8);
 requireValid((mode&C.O_APPEND)===0&&(mode&(C.O_WRONLY|C.O_RDWR))!==0);
 return st;
}

export async function inspectRestoreDisk(path,key,binding,target,handle){
 const initial=await outputState(handle);
 requireValid(initial.size===0);
 let boot;
 async function write(offset,bytes,mask,sector){
  // Coalesce adjacent allocated sectors, including full 64 KiB clusters.
  // Omitted sectors read as zero because the output was initially empty.
  for(let i=0;i<16;){
   if(!(mask&(1<<i))){i++;continue}
   let pos=i*sector;
   while(i<16&&(mask&(1<<i)))i++;
   const end=i*sector;
   while(pos<end){
    const {bytesWritten}=await handle.write(bytes,pos,end-pos,offset+pos);
    requireValid(bytesWritten>0&&bytesWritten<=end-pos);
    pos+=bytesWritten;
   }
  }
 }
 try{
  const observation=await inspectStream(path,key,binding,target,async(offset,bytes,mask,sector)=>{
   // Withhold the boot cluster until the authenticated final frame, the VMA
   // layout, complete allocation map and exact end of stream all check out.
   if(offset===0)boot={bytes:Buffer.from(bytes),mask,sector};
   else await write(offset,bytes,mask,sector);
  });
  const length=observation.disk.diskGiB*1024**3;
  const before=await outputState(handle);
  requireValid(boot&&observation.result.bytes>0&&before.dev===initial.dev&&before.ino===initial.ino&&before.size<=length);
  await handle.truncate(length);
  await write(0,boot.bytes,boot.mask,boot.sector);
  await handle.sync();
  const end=await outputState(handle);
  requireValid(end.dev===initial.dev&&end.ino===initial.ino&&end.size===length);
  return observation;
 }catch(error){
  // A failed output must never be used, even if cleanup itself fails.
  await handle.truncate(0);
  await handle.sync();
  throw error;
 }finally{boot?.bytes.fill(0)}
}
