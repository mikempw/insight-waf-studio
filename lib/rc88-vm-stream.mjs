// Authenticated fixed-size frames for multi-GiB backups. A final empty
// frame authenticates the length. No plaintext file or extraction target.
import {createCipheriv,createDecipheriv,createHash,randomBytes} from 'node:crypto';
import {createZstdDecompress} from 'node:zlib';
import {pipeline} from 'node:stream/promises';
import {auditVma} from './rc88-vma-audit.mjs';
import {open} from 'node:fs/promises';
import {constants as C} from 'node:fs';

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
 const result={};
 const disk=await pipeline(frames(path,key,binding,result,true),
  createZstdDecompress({chunkSize:256*1024}),source=>auditVma(source,target));
 return {result,disk};
}
