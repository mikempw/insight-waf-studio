// Isolated Linux/WSL rehearsal only. Supply independent, uniformly random
// 32-byte wrapping keys from outside the journal and signer directories.
// No passphrases, automatic key replacement or production authorization.
import {createCipheriv,createDecipheriv,createPrivateKey,createPublicKey,
 generateKeyPairSync,randomBytes,sign,timingSafeEqual} from 'node:crypto';
import {constants as fs,openSync,closeSync,fstatSync,fsyncSync,writeFileSync,readSync} from 'node:fs';
import {basename,dirname,resolve} from 'node:path';

const format=Buffer.from('studio-recovery-ed25519-v1');
const size=format.length+12+48+16; // nonce, Ed25519 PKCS8 DER, GCM tag
function check(ok){
 if(!ok)throw Error('Invalid recovery signer or custody settings');
}
function validate(path,secret){
 check(process.platform==='linux'&&typeof path==='string'&&resolve(path)===path&&path!=='/');
 check(Buffer.isBuffer(secret)&&secret.length===32&&!secret.equals(Buffer.alloc(32)));
}

// Keep each directory pinned while opening its child. Never resolve through
// a user-controlled symbolic link, even in an intermediate component.
function withFile(path,create,fn){
 const uid=process.getuid(),flags=fs.O_RDONLY|fs.O_DIRECTORY|fs.O_NOFOLLOW;
 let dir=openSync('/',flags);
 try{
  for(const name of dirname(path).split('/').slice(1)){
   check(name);
   const next=openSync('/proc/self/fd/'+dir+'/'+name,flags);
   const prev=dir;
   dir=next;
   closeSync(prev);
   const s=fstatSync(dir);
   check((s.uid===uid||s.uid===0)&&(!(s.mode&0o022)||(s.mode&0o1000)));
  }
  const parent=fstatSync(dir);
  check(parent.uid===uid&&(parent.mode&0o7777)===0o700);
  const mode=create?fs.O_WRONLY|fs.O_CREAT|fs.O_EXCL:fs.O_RDONLY;
  const fd=openSync('/proc/self/fd/'+dir+'/'+basename(path),mode|fs.O_NOFOLLOW|fs.O_NONBLOCK,0o600);
  try{
   const s=fstatSync(fd);
   check(s.isFile()&&s.uid===uid&&s.nlink===1&&(s.mode&0o7777)===0o600);
   check(s.size===(create?0:size));
   const value=fn(fd);
   if(create){
    fsyncSync(fd);
    fsyncSync(dir);
   }
   return value;
  }finally{closeSync(fd)}
 }finally{closeSync(dir)}
}

function signer(privateKey){
 check(privateKey.asymmetricKeyType==='ed25519');
 return Object.freeze({
  publicKey:createPublicKey(privateKey),
  sign(text){
   check(typeof text==='string'&&text.length>0&&text.length<8192);
   return sign(null,Buffer.from(text),privateKey).toString('hex');
  }
 });
}

export function createSigner(path,secret){
 validate(path,secret);
 const {privateKey}=generateKeyPairSync('ed25519');
 const nonce=randomBytes(12);
 const cipher=createCipheriv('aes-256-gcm',secret,nonce);
 cipher.setAAD(format);
 const der=privateKey.export({format:'der',type:'pkcs8'});
 try{
  const data=Buffer.concat([format,nonce,cipher.update(der),cipher.final(),cipher.getAuthTag()]);
  check(data.length===size);
  // A torn creation remains unusable and cannot overwrite an existing key.
  withFile(path,true,fd=>writeFileSync(fd,data));
 }finally{der.fill(0)}
 return signer(privateKey);
}

export function loadSigner(path,secret){
 validate(path,secret);
 const data=Buffer.alloc(size+1);
 withFile(path,false,fd=>check(readSync(fd,data)===size));
 const start=format.length;
 check(data.subarray(0,start).equals(format));
 const decipher=createDecipheriv('aes-256-gcm',secret,data.subarray(start,start+12));
 decipher.setAAD(format);
 decipher.setAuthTag(data.subarray(size-16,size));
 const der=decipher.update(data.subarray(start+12,size-16));
 try{
  check(decipher.final().length===0);
  return signer(createPrivateKey({key:der,format:'der',type:'pkcs8'}));
 }catch{
  throw Error('Cannot unlock recovery signer');
 }finally{der.fill(0)}
}

function pair(action,a,x,b,y){
 validate(a,x);
 validate(b,y);
 check(a!==b&&!timingSafeEqual(x,y));
 const observer=action(a,x),reviewer=action(b,y);
 check(!observer.publicKey.equals(reviewer.publicKey));
 return Object.freeze({observer,reviewer});
}
export const createSigners=(...args)=>pair(createSigner,...args);
export const loadSigners=(...args)=>pair(loadSigner,...args);
