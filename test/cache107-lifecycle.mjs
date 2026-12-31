// Private lab fixture. Call only inside isolatedModule(...,'guard',...)
// with a durable one-shot grant and an independently recoverable copy.
// No entry point in Studio and no customer proposal or inverse input.
import {once} from 'node:events';
import {lstatSync,readFileSync,realpathSync} from 'node:fs';
import {isIPv4} from 'node:net';
import process from 'node:process';
import {createInterface} from 'node:readline';
import {isDeepStrictEqual as same} from 'node:util';
import {hash,submitProgram} from '../lib/live-verify.mjs';
import {openGuest} from '../lib/plan-runtime.mjs';
import {operations} from '../public/dns-operations.mjs';
import {cacheProgram,cacheScope,cacheVectors} from './cache107.mjs';
import {trialProfile} from './profile107.mjs';
import {validatedProbe} from './rc91-transient-trial.mjs';

const check=(ok,code='CACHE_LIFECYCLE_SCOPE')=>{if(!ok)throw Error(code)};
const read=path=>readFileSync(new URL(path,import.meta.url),'utf8').replaceAll('\r\n','\n');
const guestBody=read('cache107-lifecycle.sh');
const hex=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const used=new Set();
let busy=false;
function fixture(family){
 check(['cache','resolver'].includes(family)&&trialProfile==='apm,asm,ltm');
 const [,forward,reverse]=cacheVectors('empty').find(([id])=>id===family+'-exact');
 const [create]=forward,[remove]=reverse,object=remove.slice(7);
 const retained='retained-'+family;
 const [,deletion]=cacheVectors(retained).find(([id])=>id===family+'-retained-exact');
 const op=operations.find(o=>o.task===(family==='cache'?'Cache':'Resolver'));
 const base=trialProfile.split(',').map(m=>'sys provision '+m+' { level nominal }\n').join('');
 const after=base+object+' { description Regional'+(family==='resolver'?' route-domain /Common/0':'')+' }\n';
 check(forward.length===1&&reverse.length===1&&same(reverse,deletion)&&
  op.compile(op)===create&&op.inverse(op,base)===remove&&op.readback(op,after)&&!op.readback(op,base));
 return {create,remove,object,retained};
}
export function cacheLifecycleScope(family){
 check(arguments.length===1);
 const {create,remove,retained}=fixture(family);
 return hash(JSON.stringify(['107/cache-lifecycle',trialProfile,family,create,remove,
  cacheScope('empty'),cacheScope(retained),hash(guestBody)]));
}
function part(program,first,last){
 const start=program.indexOf(first),end=program.indexOf(last,start);
 check(start>=0&&end>start&&program.lastIndexOf(first)===start);
 return program.slice(start,end);
}
export function cacheLifecycleProgram(ref,family){
 check(arguments.length===2&&ref?.disposableCopy===true&&ref.modules===trialProfile&&
  ['F5BIGIP1','F5BIGIP2'].includes(ref.name)&&same(Object.keys(ref).sort(),
   ['boot','config','disposableCopy','modules','name','point','running','saved','target'])&&
  [ref.boot,ref.config,ref.point,ref.running,ref.saved,ref.target].every(hex));
 const {create,remove,object,retained}=fixture(family);
 const empty=cacheProgram(ref,'empty');
 const levels=part(empty,'\nlevels(){','\ncache_inventory(){');
 const inventory=(program,name)=>part(program,'\ncache_inventory(){','\nunchanged(){')
  .replace('cache_inventory()',name+'()');
 // Drain failover output. An early grep -q match can close a pipe while
 // tmsh is still writing and turn a successful guard into SIGPIPE.
 const lock=read('../lib/live-guard.sh').replace(/commit_current\(\)\{[\s\S]*?\n\}\n/,'')
  .replace('guard_submission(){','guard_snapshot(){')
  .replace("|grep -q 'Failover active'","| grep 'Failover active' >/dev/null");
 const validate=validatedProbe()
  .replace('coproc LAB { /bin/script','coproc LAB { timeout -k 2 35 /bin/script')
  .replace('stty cols 2048; tmsh -q','stty cols 2048; timeout --foreground -k 1 30 tmsh -q');
 const commit=submitProgram().replace('commit_priority() (','commit_cache() (')
  .replace('guard_submission && send_line','guard_submission "$@" && send_line');
 check(lock.includes('guard_snapshot(){')&&!lock.includes('commit_current')&&
  lock.includes("tmsh -q show sys failover | grep 'Failover active' >/dev/null")&&
  validate.includes('timeout -k 2 35')&&validate.includes('timeout --foreground')&&
  commit.includes('commit_cache() (\n  (( $# == 1 ))')&&
  commit.includes('guard_submission "$@" && send_line \'submit cli transaction\''));
 return ['set -o pipefail','exec 3<&0 4>&1 </dev/null','boot='+ref.boot,'running='+ref.running,
  'saved='+ref.saved,"create='"+create+"'","remove='"+remove+"'","object='"+object+"'",
  lock,validate,commit,levels,inventory(empty,'empty_caches'),
  inventory(cacheProgram(ref,retained),'retained_cache'),guestBody].join('\n');
}

function transport(guest,ref){
 const code='CACHE_LIFECYCLE_TRANSPORT';
 check(Array.isArray(guest)&&typeof guest.at(-1)==='string',code);
 const host=guest.at(-1).slice(5),socket=guest[4];
 check(isIPv4(host)&&hash(host)===ref.target&&typeof socket==='string'&&socket.startsWith('/')&&
  same(guest,['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes','-oProxyCommand=false','--','root@'+host]),code);
 try{
  const stat=lstatSync(socket);
  check(realpathSync(socket)===socket&&stat.isSocket()&&stat.uid===process.getuid()&&(stat.mode&0o077)===0,code);
  return [stat.dev,stat.ino];
 }catch{throw Error(code)}
}
export async function cacheLifecycle(guest,confirm,reference,family){
 check(arguments.length===4&&typeof confirm==='function'&&process.platform==='linux'&&!busy);
 const args=structuredClone(guest),ref=structuredClone(reference);
 const program=cacheLifecycleProgram(ref,family),scope=cacheLifecycleScope(family);
 const socket=transport(args,ref),id=hash(JSON.stringify([ref.target,ref.point,ref.boot,scope]));
 check(!used.has(id),'CACHE_LIFECYCLE_REPLAY');
 const authorize=async()=>{
  let timer;
  try{
   const timeout=new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('CACHE_LIFECYCLE_ISOLATION')),10000)});
   check(await Promise.race([timeout,confirm()])===true&&same(guest,args)&&same(reference,ref)&&
    same(socket,transport(args,ref)),'CACHE_LIFECYCLE_ISOLATION');
  }finally{clearTimeout(timer)}
 };
 busy=true;
 used.add(id);
 let dispatched=false;
 try{
  await authorize();
  const child=openGuest(args,"exec timeout -k 3 255 /bin/bash -c '"+program.replaceAll("'","'\\''")+"'");
  const closed=once(child,'close'),lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
  const events=[];
  try{
   const first=(await lines.next()).value;
   check(typeof first==='string'&&/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [a-f0-9]{64}){3}$/.test(first)&&
    first.split(' ')[5]===ref.running,'CACHE_LIFECYCLE_BASELINE');
   for(const event of ['READY CREATE','READBACK','INVERSE_VALIDATED','READY DELETE','RESTORED']){
    check((await lines.next()).value===event,'CACHE_LIFECYCLE_SEQUENCE');
    events.push(event);
    if(event.startsWith('READY ')){
     await authorize();
     dispatched=true;
     child.stdin.write('SUBMIT '+event.slice(6)+'\n');
    }
   }
   child.stdin.end();
   check((await lines.next()).done&&(await closed)[0]===0,'CACHE_LIFECYCLE_EXIT');
   await authorize();
  }finally{
   if(!child.stdin.writableEnded)child.stdin.end();
   const [status]=await closed;
   if(status!==0||events.at(-1)!=='RESTORED'){
    // Only fixed state identifiers. Never log the guest stream or host.
    const code=Number.isInteger(status)&&status>=81&&status<=90?status:'UNKNOWN';
    console.error('Qualification step cache lifecycle',family,events.length,code);
   }
  }
  const {create,remove}=fixture(family);
  return {result:'OBSERVED',status:'RESTORED',family,scope,version:'17.5.1.6',build:'0.0.25',
   modules:trialProfile,disposableCopy:true,proposal:hash(create),inverse:hash(remove),events,
   combined:'REJECTED 01020036:3',postStateInverse:'CLEAN',cleanup:true,trafficVerified:false,
   productionApproved:false,deploymentEnabled:false};
 }catch(error){
  // After the first permit, only a verified restore and clean channel exit
  // may clear the supervisor's recovery hold. Never retry a blind deletion.
  if(dispatched)throw Error('CACHE_LIFECYCLE_RECOVERY_REQUIRED');
  throw Error(/^CACHE_LIFECYCLE_[A-Z_]+$/.test(error?.message)?error.message:'CACHE_LIFECYCLE_UNCONFIRMED');
 }finally{busy=false}
}
