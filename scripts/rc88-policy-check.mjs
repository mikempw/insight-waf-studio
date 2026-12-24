// Offline Linux controller check. Supply the independently confirmed policy
// SHA-256 from check-disposition-format.mjs (compact UTF-8, no trailing LF).
// node scripts/rc88-policy-check.mjs --staged "$PIN" < disposition.json
// node scripts/rc88-policy-check.mjs --installed "$PIN"
// A match exits 1 (HOLD). Unconfirmed exits 2. No broker or device calls.
import {constants as C,closeSync,fstatSync,lstatSync,openSync,readSync,realpathSync} from 'node:fs';
import {isDeepStrictEqual} from 'node:util';
import {checkPolicyFile,compareCandidate} from '../lib/disposition-broker.mjs';
import {original} from './rc88-admission.mjs';

const check=ok=>{if(!ok)throw Error('Unconfirmed policy')};
const hold=reason=>({status:'HOLD',reason,authorityVerified:false,
 historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false});
const same=(a,b)=>check(isDeepStrictEqual(a,b));

function identity(st,directory){
 check(st.uid===0n&&!(st.mode&0o022n));
 if(directory)check(st.isDirectory());
 else check(st.isFile()&&st.nlink===1n&&st.size>0n&&st.size<=4096n);
 return [st.dev,st.ino,st.size,st.mtimeNs,st.ctimeNs];
}

// The CLI only uses the fixed root-managed location. No arbitrary installed
// path or inventory override is accepted, even if no relay exists yet.
export function installedSnapshot(directory='/etc/insight-studio'){
 const file=directory+'/disposition.json';
 function stat(path,dir){
  const id=identity(lstatSync(path,{bigint:true}),dir);
  check(realpathSync(path)===path);
  return id;
 }
 const parent=stat(directory,true),child=stat(file,false);
 const fd=openSync(file,C.O_RDONLY|C.O_NOFOLLOW|C.O_NONBLOCK);
 try{
  const opened=()=>identity(fstatSync(fd,{bigint:true}),false);
  same(child,opened());
  const bytes=Buffer.alloc(4097);
  check(readSync(fd,bytes,0,bytes.length,0)===Number(child[2]));
  same(child,opened());
  same(parent,stat(directory,true));
  same(child,stat(file,false));
  return {parent,child,bytes:bytes.subarray(0,Number(child[2]))};
 }finally{closeSync(fd)}
}

async function staged(){
 let size=0;
 const chunks=[];
 for await(const part of process.stdin){
  size+=part.length;
  check(size<=4096);
  chunks.push(part);
 }
 return {bytes:Buffer.concat(chunks)};
}

export async function verifyPolicy(args,readOriginal,readStaged,readInstalled,clock=Date.now){
 let reason='INVALID_ARGUMENTS';
 try{
  const [mode,pin]=args;
  check(args.length===2&&['--staged','--installed'].includes(mode)&&
   typeof pin==='string'&&/^[a-f0-9]{64}$/.test(pin));
  const installed=mode==='--installed';
  reason='POLICY_UNCONFIRMED';
  const snapshot=installed?readInstalled():await readStaged();
  const {bytes}=snapshot;
  const format=checkPolicyFile(bytes);
  if(format.sha256!==pin)return hold('POLICY_PIN_MISMATCH');
  reason='ORIGINAL_PAIR_UNCONFIRMED';
  const start=clock(),before=readOriginal(),{summary,binding}=before;
  check(Number.isSafeInteger(start)&&start>0&&Number.isSafeInteger(summary.watermark)&&
   summary.watermark<=start&&summary.quarantined===2&&[0,1].includes(summary.dispositions));
  if(summary.controllerHolds!==0)return hold('CONTROLLER_HELD');
  reason='BINDINGS_UNCONFIRMED';
  check(compareCandidate(bytes,binding).sha256===pin);
  reason='CHANGED_OR_STALE';
  same(before,readOriginal());
  if(installed)same(snapshot,readInstalled());
  const end=clock();
  check(Number.isSafeInteger(end)&&end>=start&&end-start<10000);
  return hold(installed?'INSTALLED_PIN_AND_BINDINGS_MATCH':'STAGED_PIN_AND_BINDINGS_MATCH');
 }catch{return hold(reason)}
}

if(import.meta.main){
 const report=process.platform==='linux'&&process.getuid()!==0&&process.geteuid()===process.getuid()?
  await verifyPolicy(process.argv.slice(2),original,staged,installedSnapshot):hold('CONTROLLER_OWNER_REQUIRED');
 console.log(JSON.stringify(report));
 process.exitCode=['INSTALLED_PIN_AND_BINDINGS_MATCH','STAGED_PIN_AND_BINDINGS_MATCH'].includes(report.reason)?1:2;
}
