// Standalone isolated scheduler trial only. No SMTP receiver or delivery test.
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {lstatSync,readFileSync,realpathSync} from 'node:fs';
import {isIPv4} from 'node:net';
import {createInterface} from 'node:readline';
import {isDeepStrictEqual as same} from 'node:util';
import {hash,submitProgram} from '../lib/live-verify.mjs';
import {reportFixture,reportProgram,reportVectors} from './report107-survey.mjs';
import {reportInventory107} from './report107-inventory.mjs';

const check=ok=>{if(!ok)throw Error('REPORT_LIFECYCLE_UNCONFIRMED')};
const read=path=>readFileSync(new URL(path,import.meta.url),'utf8').replaceAll('\r\n','\n');
const quote=text=>"'"+text.replaceAll("'","'\\''")+"'";
const modules='afm,asm,avr,gtm,ltm';
const trial=Object.fromEntries(reportVectors());
const [mail,create,change,restore,remove,unmail]=trial.cleanup;
const body=read('report107-lifecycle.sh');
const inventory=reportInventory107();
const submit=submitProgram().replace('commit_priority() (','commit_report() (')
 .replace('guard_submission && send_line','guard_submission "$@" && send_line');
const events=['MISSING','READY MAIL','MAIL_VALIDATED','READY CREATE','DUPLICATE','BASELINE',
 'READY CHANGE','READBACK','INVERSE_VALIDATED','READY RESTORE','BASELINE_RESTORED',
 'READY DELETE','MAIL_RESTORED','READY UNMAIL','RESTORED'];
export const reportGuards=Object.freeze(['BEGIN','MAIL','CREATE','CHANGE','RESTORE','DELETE','UNMAIL','RESTORED']);
export function reportLifecycleFixture(){
 check(!arguments.length&&same(trial.cleanup,[mail,create,change,restore,remove,unmail])&&
  hash(JSON.stringify(trial.cleanup))==='b57c985fa006047069cae4c10e18988ccdddd4265f36c8fa4300bc7fcb8f9b8e'&&
  submit.includes('commit_report() (\n  (( $# == 1 ))')&&
  submit.includes('guard_submission "$@" && send_line \'submit cli transaction\''));
 return hash(JSON.stringify(['107/report-lifecycle',modules,trial,reportFixture(),reportGuards,
  ...[submit,inventory,body,read('report107-inventory.mjs'),read('report107-lifecycle.mjs')].map(hash)]));
}
export function reportLifecycleProgram(ref){
 check(arguments.length===1&&ref.modules===modules);
 reportLifecycleFixture();
 const src=reportProgram(ref).split('\nprobe(){');
 check(src.length===2);
 const pre=src[0].replace('guard_submission(){','guard_snapshot(){')
  .replace('guard_submission && levels &&','guard_snapshot && levels &&');
 check(pre.includes('guard_snapshot(){')&&pre.includes('guard_snapshot && levels &&')&&
  pre.includes('clean_report(){')&&!pre.includes('guard_submission'));
 const script=[pre,inventory,submit,...Object.entries({mail,create,change,restore,remove,unmail})
  .map(([k,v])=>k+'='+quote(v)),body].join('\n');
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

function observed(controls){
 check(same(Object.keys(controls),['MISSING','DUPLICATE']));
 return {result:'OBSERVED',status:'RESTORED',version:'17.5.1.6',build:'0.0.25',modules,
  family:'report',scope:reportLifecycleFixture(),proposal:hash(change),inverse:hash(restore),
  fixtureProposal:hash([mail,create].join('\n')),fixtureInverse:hash([remove,unmail].join('\n')),
  controls,events:[...events],postStateInverse:'CLEAN',gtmSavedRestored:true,cleanup:true,disposableCopy:true,
  trafficVerified:false,deliveryVerified:false,rollbackVerified:true,productionApproved:false,deploymentEnabled:false};
}
const used=new Set();
export async function reportLifecycle(guest,confirm,ref){
 check(arguments.length===3&&process.platform==='linux'&&typeof confirm==='function');
 const [args,copy]=structuredClone([guest,ref]);
 const script=reportLifecycleProgram(copy);
 const pinned=identity(args);
 check(hash(args[8].slice(5))===copy.target);
 const key=hash(JSON.stringify([copy.target,copy.boot,copy.point]));
 check(!used.has(key));used.add(key);
 const guards=[];
 const permit=async action=>{
  check(reportGuards[guards.length]===action&&await confirm(action)===true&&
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
 let complete=false;
 const controls={};
 try{
  const first=await next();
  check(typeof first==='string'&&/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [a-f0-9]{64}){3}$/.test(first)&&
   first.split(' ')[5]===copy.running);
  for(const event of events){
   const line=await next();
   if(event==='MISSING'||event==='DUPLICATE'){
    check(typeof line==='string'&&line.startsWith(event+' ')&&/^REJECTED 01[0-9a-fA-F]{6}:3$/.test(line.slice(event.length+1)));
    controls[event]=line.slice(event.length+1);
   }else check(line===event);
   if(event.startsWith('READY ')){
    const action=event.slice(6);
    await permit(action);
    child.stdin.write('SUBMIT '+action+'\n');
   }
  }
  child.stdin.end();
  check((await lines.next()).done&&(await closed)[0]===0);
  await permit('RESTORED');
  check(same(guards,reportGuards));
  const result=observed(controls);
  complete=true;
  return result;
 }finally{
  if(!child.stdin.writableEnded)child.stdin.end();
  const [code]=await closed;
  if(!complete)console.error('Report lifecycle unconfirmed',guards.length,Number.isInteger(code)?code:'transport');
 }
}
