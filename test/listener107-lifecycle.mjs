// Row 29. One reserved, disposable, standalone GTM/LTM copy. A failed
// guard or ambiguous submit stops all writes for supervised disk recovery.
// The fixed fallback is a DNS answer only. No application traffic is tested.
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {lstatSync,readFileSync,realpathSync} from 'node:fs';
import {isIPv4} from 'node:net';
import {createInterface} from 'node:readline';
import {isDeepStrictEqual as same} from 'node:util';
import {hash,submitProgram} from '../lib/live-verify.mjs';
import {listenerProgram,listenerVectors,listenerFixture} from './listener107-survey.mjs';
import {listenerSamples} from './listener107-dns.mjs';

const check=ok=>{if(!ok)throw Error('LISTENER_LIFECYCLE_UNCONFIRMED')};
const read=path=>readFileSync(new URL(path,import.meta.url),'utf8').replaceAll('\r\n','\n');
const quote=text=>"'"+text.replaceAll("'","'\\''")+"'";
const trial=listenerVectors().at(-1);
const {commands:forward,undo}=trial;
const inventory=read('../lib/gtm-inventory106.sh');
const body=read('listener107-lifecycle.sh');
const submit=submitProgram().replace('commit_priority() (','commit_dns() (')
 .replace('(( $# == 1 ))','(( $# == 2 ))')
 .replace('guard_submission && send_line','guard_submission "$@" && send_line');
const actions=['DNS BEFORE','NETWORK','FALLBACK','LISTEN','DNS ACTIVE','UNLISTEN','UNFALLBACK','UNNETWORK','DNS AFTER'];
export const listenerGuards=Object.freeze(['BEGIN',...actions.flatMap(action=>action.startsWith('DNS ')?
 [action,'CONFIRMED '+action]:[action]),'RESTORED']);
export function listenerLifecycleFixture(){
 check(!arguments.length&&trial.id==='lab-both'&&hash(JSON.stringify(trial))==='a51974d9d6ce1f4614291089ae97c5a8f9e7e1c1b5cb49c34a1a085af78371af'&&
  submit.includes('commit_dns() (\n  (( $# == 2 ))')&&
  submit.includes('guard_submission "$@" && send_line \'submit cli transaction\''));
 return hash(JSON.stringify(['107/listener-lifecycle','gtm,ltm',trial,listenerFixture(),listenerGuards,
  ...[submit,inventory,body,read('listener107-dns.mjs'),read('listener107-survey.mjs'),read('listener107-lifecycle.mjs')].map(hash)]));
}
export function listenerLifecycleProgram(ref){
 check(arguments.length===1&&ref.modules==='gtm,ltm'&&same(Object.keys(ref).sort(),
  ['boot','config','disposableCopy','modules','name','point','running','saved','target']));
 listenerLifecycleFixture();
 // Use the exact pinned survey initialization, inventory, and PTY guards.
 // Only the separate quiet boundaries compare the GTM startup file. GTM
 // writes it asynchronously, so a comparison while active would be invalid.
 const src=listenerProgram(ref).split('listener_inputs && unchanged || exit 92');
 check(src.length===2);
 let pre=src[0];
 const change=(from,to)=>{
  check(pre.split(from).length===2);
  pre=pre.replace(from,()=>to);
 };
 change('guard_submission(){','guard_snapshot(){');
 change('guard_submission && levels &&','guard_snapshot && link_read levels empty &&');
 change('coproc LAB { /bin/script','coproc LAB { timeout -k 2 35 /bin/script');
 change('stty cols 2048; tmsh -q','stty cols 2048; timeout --foreground -k 1 30 tmsh -q');
 const script=[pre,inventory,submit,'forward=('+forward.map(quote).join(' ')+')',
  'undo=('+undo.map(quote).join(' ')+')',body].join('\n');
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
const used=new Set();
export async function listenerLifecycle(guest,client,confirm,ref){
 check(arguments.length===4&&process.platform==='linux'&&typeof confirm==='function');
 const [args,observer,copy]=structuredClone([guest,client,ref]);
 const script=listenerLifecycleProgram(copy),fixture=listenerLifecycleFixture();
 const identities=()=>[identity(args),identity(observer)];
 const pinned=identities();
 check(hash(args[8].slice(5))===copy.target&&observer[8]!==args[8]&&!same(...pinned));
 const key=hash(JSON.stringify([copy.target,copy.boot,copy.point]));
 check(!used.has(key));used.add(key);
 const guards=[];
 const permit=async action=>{
  check(listenerGuards[guards.length]===action&&await confirm(action)===true&&
   same([args,observer,copy],[guest,client,ref])&&same(identities(),pinned));
  guards.push(action);
 };
 await permit('BEGIN');
 const child=spawn('/usr/bin/ssh',[...args,'exec timeout -k 5 790 /bin/bash -c '+quote(script)],
  {stdio:['pipe','pipe','ignore'],timeout:810000,windowsHide:true});
 child.stdin.on('error',()=>{});
 const closed=once(child,'close');
 const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 const next=async()=>(await lines.next()).value;
 const samples=[];
 let complete=false;
 try{
  const first=await next();
  check(typeof first==='string'&&/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [a-f0-9]{64}){3}$/.test(first)&&
   first.split(' ')[5]===copy.running);
  for(const action of actions){
   const dns=action.startsWith('DNS ');
   check(await next()===(dns?action:'READY '+action));
   await permit(action);
   if(!dns){child.stdin.write('SUBMIT '+action+'\n');continue}
   const phase=action.slice(4);
   let sample;
   try{sample=await listenerSamples(observer,phase)}catch{sample=null}
   const valid=sample===(phase==='ACTIVE'?'A'.repeat(16):'SILENT');
   await permit('CONFIRMED '+action);
   if(!valid)check(phase==='ACTIVE');
   samples.push(valid?sample:null);
   child.stdin.write((valid?'PASSED ':'FAILED ')+phase+'\n');
  }
  child.stdin.end();
  check(await next()==='RESTORED'&&(await lines.next()).done&&(await closed)[0]===0&&
   same(samples,['SILENT','A'.repeat(16),'SILENT']));
  await permit('RESTORED');
  check(same(guards,listenerGuards));complete=true;
  return {result:'OBSERVED',status:'RESTORED',version:'17.5.1.6',build:'0.0.25',modules:copy.modules,
   family:'listener',scope:fixture,proposal:hash(forward.join('\n')),inverse:hash(undo.join('\n')),
   samples,postStateInverse:'CLEAN',gtmSavedRestored:true,cleanup:true,disposableCopy:true,
   trafficVerified:true,rollbackVerified:true,productionApproved:false,deploymentEnabled:false};
 }finally{
  if(!child.stdin.writableEnded)child.stdin.end();
  const [code]=await closed;
  if(!complete)console.error('Listener lifecycle unconfirmed',guards.length,Number.isInteger(code)?code:'transport');
 }
}
