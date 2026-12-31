// Row 29. Disposable standalone GTM/LTM copy only. Test the unmodified
// wizard command on a separate disposable VLAN. No service traffic.
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {lstatSync,readFileSync,realpathSync} from 'node:fs';
import {isIPv4} from 'node:net';
import {createInterface} from 'node:readline';
import {isDeepStrictEqual as same} from 'node:util';
import {hash,submitProgram} from '../lib/live-verify.mjs';
import {listenerProgram,listenerVectors,listenerFixture} from './listener107-survey.mjs';
import {udp107,udpInventory107} from './udp107-inventory.mjs';

const check=ok=>{if(!ok)throw Error('UDP_LIFECYCLE_UNCONFIRMED')};
const read=path=>readFileSync(new URL(path,import.meta.url),'utf8').replaceAll('\r\n','\n');
const quote=text=>"'"+text.replaceAll("'","'\\''")+"'";
const trial=listenerVectors().find(row=>row.id==='wizard');
const {change,undo,vlan,unvlan}=udp107;
const body=read('udp107-lifecycle.sh');
const inventory=udpInventory107();
const submit=submitProgram().replace('commit_priority() (','commit_udp() (')
 .replace('guard_submission && send_line','guard_submission "$@" && send_line');
const events=['READY VLAN','BASELINE','READY CREATE','READBACK','INVERSE_VALIDATED','READY DELETE',
 'BASELINE_RESTORED','READY UNVLAN','RESTORED'];
export const udpGuards=Object.freeze(['BEGIN','VLAN','CREATE','DELETE','UNVLAN','RESTORED']);
export function udpLifecycleFixture(){
 check(!arguments.length&&hash(JSON.stringify(trial))==='159ecb253216be62d6ac658416f818252317606c42b6496b9d4ded2b8e3256fd'&&
  same(trial,{id:'wizard',commands:[vlan,change],undo:[undo,unvlan]})&&
  submit.includes('commit_udp() (\n  (( $# == 1 ))')&&
  submit.includes('guard_submission "$@" && send_line \'submit cli transaction\''));
 return hash(JSON.stringify(['107/udp-lifecycle','gtm,ltm',trial,listenerFixture(),udpGuards,
  ...[submit,inventory,body,read('udp107-inventory.mjs'),read('listener107-survey.mjs'),
   read('udp107-lifecycle.mjs'),read('../lib/live-guard.sh'),read('../lib/validation-probe107.mjs'),
   read('stage106-cases.mjs')].map(hash)]));
}
export function udpLifecycleProgram(ref){
 check(arguments.length===1&&ref.modules==='gtm,ltm'&&same(Object.keys(ref).sort(),
  ['boot','config','disposableCopy','modules','name','point','running','saved','target']));
 udpLifecycleFixture();
 const src=listenerProgram(ref).split('listener_inputs && unchanged || exit 92');
 check(src.length===2);
 let pre=src[0];
 const swap=(from,to)=>{
  check(pre.split(from).length===2);
  pre=pre.replace(from,()=>to);
 };
 swap('guard_submission(){','guard_snapshot(){');
 swap('guard_submission && levels &&','guard_snapshot && link_read levels empty &&');
 swap('coproc LAB { /bin/script','coproc LAB { timeout -k 2 35 /bin/script');
 swap('stty cols 2048; tmsh -q','stty cols 2048; timeout --foreground -k 1 30 tmsh -q');
 const script=[pre,inventory,submit,'change='+quote(change),'remove='+quote(undo),
  'vlan='+quote(vlan),'unvlan='+quote(unvlan),body].join('\n');
 check(!/\b(?:load|save) sys config|modify sys provision|commit_priority|^probe /m.test(script));
 return script;
}
function identity(args){
 const socket=args[4],host=args[8]?.slice(5);
 check(isIPv4(host)&&typeof socket==='string'&&/^\/[A-Za-z0-9_./-]+$/.test(socket)&&
  same(args,['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes','-oProxyCommand=false','--','root@'+host]));
 const info=lstatSync(socket);
 check(realpathSync(socket)===socket&&info.isSocket()&&info.uid===process.getuid()&&(info.mode&0o077)===0);
 return [info.dev,info.ino];
}

export function udpObserved107(missingDelete){
 check(arguments.length===1&&typeof missingDelete==='string'&&/^REJECTED 01[0-9a-fA-F]{6}:3$/.test(missingDelete));
 return {result:'OBSERVED',status:'RESTORED',version:'17.5.1.6',build:'0.0.25',modules:'gtm,ltm',
  family:'udp',scope:udpLifecycleFixture(),proposal:hash(change),inverse:hash(undo),
  fixtureProposal:hash(vlan),fixtureInverse:hash(unvlan),missingDelete,events:[...events],
  postStateInverse:'CLEAN',gtmSavedRestored:true,cleanup:true,disposableCopy:true,
  trafficVerified:false,rollbackVerified:true,productionApproved:false,deploymentEnabled:false};
}

const used=new Set();
export async function udpLifecycle(guest,confirm,ref){
 check(arguments.length===3&&process.platform==='linux'&&typeof confirm==='function');
 const [args,copy]=structuredClone([guest,ref]);
 const script=udpLifecycleProgram(copy);
 const pinned=identity(args);
 check(hash(args[8].slice(5))===copy.target);
 const key=hash(JSON.stringify([copy.target,copy.boot,copy.point]));
 check(!used.has(key));used.add(key);
 const guards=[];
 const permit=async action=>{
  check(udpGuards[guards.length]===action&&await confirm(action)===true&&
   same([args,copy],[guest,ref])&&same(identity(args),pinned));
  guards.push(action);
 };
 await permit('BEGIN');
 const child=spawn('/usr/bin/ssh',[...args,'exec timeout -k 5 790 /bin/bash -c '+quote(script)],
  {stdio:['pipe','pipe','ignore'],timeout:810000,windowsHide:true});
 child.stdin.on('error',()=>{});
 const closed=once(child,'close');
 const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 const next=async()=>(await lines.next()).value;
 let complete=false,missingDelete;
 try{
  const first=await next();
  check(typeof first==='string'&&/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [a-f0-9]{64}){3}$/.test(first)&&
   first.split(' ')[5]===copy.running);
  for(const event of events){
   const value=await next();
   if(event==='READY VLAN'&&typeof value==='string'&&/^CONTROL (?:CLEAN|REJECTED 01[0-9a-fA-F]{6}:3|SUBMIT_FAILURE|STAGE_[A-Z_]+@[1-4])(?: \/ (?:CLEAN|REJECTED 01[0-9a-fA-F]{6}:3|SUBMIT_FAILURE|STAGE_[A-Z_]+@[1-4])){3}$/.test(value))console.error('UDP',value);
   check(value===event);
   if(event==='BASELINE'){
    const control=await next();
    check(typeof control==='string'&&/^MISSING REJECTED 01[0-9a-fA-F]{6}:3$/.test(control));
    missingDelete=control.slice(8);
   }
   if(event.startsWith('READY ')){
    const action=event.slice(6);
    await permit(action);
    child.stdin.write('SUBMIT '+action+'\n');
   }
  }
  child.stdin.end();
  check((await lines.next()).done&&(await closed)[0]===0);
  await permit('RESTORED');
  check(same(guards,udpGuards));
  const result=udpObserved107(missingDelete);
  complete=true;
  return result;
 }finally{
  if(!child.stdin.writableEnded)child.stdin.end();
  const [code]=await closed;
  if(!complete)console.error('UDP lifecycle unconfirmed',guards.length,Number.isInteger(code)?code:'transport');
 }
}
