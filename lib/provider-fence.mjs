// Verify local custody only. The independent operator must enforce isolation
// on all management paths for the full window, including after this sample.
import {constants as C,openSync,closeSync,fstatSync,lstatSync,readFileSync,
 readSync,realpathSync} from 'node:fs';
import {dirname,isAbsolute} from 'node:path';

const check=ok=>{if(!ok)throw Error('Unconfirmed fence custody')};
const stat=path=>lstatSync(path,{bigint:true});

function inspectPath(path){
 check(isAbsolute(path)&&realpathSync(path)===path);
 for(let dir=dirname(path);;dir=dirname(dir)){
  const st=stat(dir);
  check(st.isDirectory()&&st.uid===0n&&(st.mode&0o022n)===0n);
  if(dir==='/')break;
 }
 const st=stat(path);
 check(st.isFile()&&st.uid===0n&&st.nlink===1n&&(st.mode&0o7777n)===0o640n&&
  st.size>0n&&st.size<=4096n);
 return st;
}

function same(a,b){
 for(const field of ['dev','ino','mode','uid','gid','nlink','ctimeNs','mtimeNs','size']){
  check(a[field]===b[field]);
 }
}

function lockOwner(st){
 // Linux dev_t encoded by stat(2). /proc/locks uses hex major and minor.
 const major=((st.dev>>8n)&0xfffn)|((st.dev>>32n)&0xfffff000n);
 const minor=(st.dev&0xffn)|((st.dev>>12n)&0xffffff00n);
 const owners=[];
 for(const entry of readFileSync('/proc/locks','utf8').split('\n')){
  const m=/^\d+:\s+FLOCK\s+ADVISORY\s+WRITE\s+([1-9]\d*)\s+([a-f\d]+):([a-f\d]+):(\d+)\s+0\s+EOF$/.exec(entry);
  if(m&&BigInt('0x'+m[2])===major&&BigInt('0x'+m[3])===minor&&BigInt(m[4])===st.ino){
   owners.push(m[1]);
  }
 }
 check(owners.length===1);
 const pid=owners[0],dir='/proc/'+pid;
 const status=readFileSync(dir+'/status','utf8');
 check(/^Uid:\s+0\s+0\s+0\s+0$/m.test(status));
 const raw=readFileSync(dir+'/stat','utf8');
 const fields=raw.slice(raw.lastIndexOf(')')+2).split(' ');
 // Only running or interruptible-sleep owners. Field 22 binds PID reuse.
 check(raw.startsWith(pid+' (')&&['R','S'].includes(fields[0])&&/^\d+$/.test(fields[19]));
 return pid+' '+fields[19];
}

// path comes from fixed provider configuration, never the controller request.
export function inspectFence(path){return sampleFence(path).bytes}
export function sampleFence(path){
 check(process.platform==='linux'&&typeof path==='string');
 const initial=inspectPath(path);
 const fd=openSync(path,C.O_RDONLY|C.O_NOFOLLOW|C.O_NONBLOCK);
 try{
  same(initial,fstatSync(fd,{bigint:true}));
  const owner=lockOwner(initial);
  const buffer=Buffer.alloc(4097);
  const count=readSync(fd,buffer,0,buffer.length,0);
  check(BigInt(count)===initial.size);
  const body=buffer.subarray(0,count);
  const value=JSON.parse(body);
  check(value&&typeof value==='object'&&!Array.isArray(value)&&
   Buffer.from(JSON.stringify(value)).equals(body));
  check(lockOwner(initial)===owner);
  same(initial,fstatSync(fd,{bigint:true}));
  same(initial,inspectPath(path));
  const boot=readFileSync('/proc/sys/kernel/random/boot_id','utf8').trim();
  check(/^[a-f0-9-]{36}$/.test(boot));
  return {bytes:body,identity:[boot,owner,initial.dev,initial.ino,initial.ctimeNs].join(':')};
 }finally{closeSync(fd)}
}
