// F5BIGIP2 only. Every stage is bound to the independently observed post-ASM copy.
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {lstatSync,readFileSync,realpathSync} from 'node:fs';
import {isIPv4} from 'node:net';
import {createInterface} from 'node:readline';
import {isDeepStrictEqual as same} from 'node:util';
import {hash,submitProgram} from '../lib/live-verify.mjs';
import {levelFixture107,levelGuards} from './level107-lifecycle.mjs';
import {asmProgram} from './module106-provision.mjs';

const check=ok=>{if(!ok)throw Error('LEVEL_SECOND_UNCONFIRMED')};
const read=path=>readFileSync(new URL(path,import.meta.url),'utf8').replaceAll('\r\n','\n');
const quote=text=>"'"+text.replaceAll("'","'\\''")+"'";
const modules='asm,ltm';
const change='modify sys provision asm level minimum';
const restore='modify sys provision asm level nominal';
const body=read('level107-lifecycle.sh');
const inventory=read('level107-inventory.py');
const events=['PREVALIDATED','READY MINIMUM','REQUESTED_MINIMUM','MINIMUM_READY',
 'INVERSE_VALIDATED','READY NOMINAL','REQUESTED_NOMINAL','RESTORED'];
export {levelGuards};
export function secondLevelFixture107(){
 check(!arguments.length);
 return hash(JSON.stringify(['107/level-lifecycle',2,levelFixture107(),modules,change,restore,levelGuards,
  ...[inventory,body,read('level107-second.mjs'),read('level107-prerequisite.mjs'),
   read('module106-grant.mjs'),read('module106-provision.mjs'),submitProgram()].map(hash)]));
}
export function secondLevelProgram107(ref,originalSaved){
 check(arguments.length===2&&ref?.name==='F5BIGIP2'&&ref.modules===modules&&ref.disposableCopy===true&&
  same(Reflect.ownKeys(ref).sort(),['boot','config','disposableCopy','modules','name','point','running','saved','target'])&&
  typeof originalSaved==='string'&&/^[a-f0-9]{64}$/.test(originalSaved));
 secondLevelFixture107();
 // An unsaved APM -> ASM transition can retain the original APM startup
 // files. In that case require every byte unchanged, including during
 // minimum. Do not infer an ASM startup stanza or allow a reload.
 const stop='need(pair(files)==stored and sum(count(d) for _,d in files)==1)';
 const split=inventory.split(stop);
 check(split.length===2&&split[0].includes('need(sha(preimage(root,phase.encode("ascii")))==base)'));
 const projector=ref.saved===originalSaved?split[0]+'need(pair(files)==stored==saved)\n':inventory;
 const parts=asmProgram(ref,'asm-restore').split('\nguard_submission(){');
 check(parts.length===2);
 let pre=parts[0];
 function swap(a,b){check(pre.split(a).length===2);pre=pre.replace(a,()=>b)}
 swap("forward=('modify sys provision asm level none' 'modify sys provision apm level nominal')",'change='+quote(change));
 swap("inverse=('modify sys provision apm level none' 'modify sys provision asm level nominal')",'restore='+quote(restore));
 swap('commit_copy() (\n  (( $# == 2 ))','commit_level() (\n  (( $# == 1 ))');
 swap('guard_submission && send_line','guard_submission "$@" && send_line');
 swap('($2=="nominal" || $2=="none")','($2=="nominal" || $2=="none" || ($2=="minimum" && module=="asm"))');
 const unused=pre.match(/commit_current\(\)\{[\s\S]*?\n\}\n/);
 check(unused);swap(unused[0],'');
 const projection="level_inventory(){ timeout -k 1 20 tmsh -q -c 'cd /; list recursive' | /usr/bin/python -E -S -B -c "+quote(projector)+' "$@" 2>/dev/null; }';
 const script=[pre,projection,body.replace('# Slot one disposable copy only.','# Slot two disposable ASM copy only.')].join('\n');
 check(script.includes('guard_submission "$@" && send_line')&&script.includes('check_baseline(){')&&
  !/\b(?:load|save) sys config|commit_priority|commit_copy|\breboot\b/i.test(script)&&
  (script.match(/modify sys provision/g)??[]).length===2);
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

function observed(){
 return {result:'OBSERVED',status:'RESTORED',version:'17.5.1.6',build:'0.0.25',modules,
  row:43,slot:2,scope:secondLevelFixture107(),proposal:hash(change),inverse:hash(restore),
  module:'asm',before:'nominal',changed:'minimum',restored:'nominal',events:[...events],
  validatedAndDiscarded:3,postStateInverse:'CLEAN',promptActive:true,sameBoot:true,
  runningMatched:true,savedMatched:true,cleanup:true,disposableCopy:true,
  provisioningVerified:true,rollbackVerified:true,restartVerified:false,trafficVerified:false,
  productionApproved:false,deploymentEnabled:false};
}
const used=new Set();
export async function secondLevelLifecycle107(guest,confirm,ref,originalSaved){
 check(arguments.length===4&&process.platform==='linux'&&typeof confirm==='function');
 const [args,copy]=structuredClone([guest,ref]);
 const script=secondLevelProgram107(copy,originalSaved);
 const pinned=identity(args);
 check(hash(args[8].slice(5))===copy.target);
 const key=hash(JSON.stringify([copy.target,copy.boot,copy.point]));
 check(!used.has(key));used.add(key);
 const guards=[];
 const permit=async action=>{
  check(levelGuards[guards.length]===action&&await confirm(action)===true&&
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
 try{
  const first=await next();
  check(typeof first==='string'&&/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [a-f0-9]{64}){3}$/.test(first)&&
   first.split(' ')[5]===copy.running);
  for(const event of events){
   const message=await next();
   if(typeof message==='string'&&/^HOLD (?:PTY|SAMPLE|FINAL) [012]$/.test(message))console.error('Level',message);
   check(message===event);
   if(event.startsWith('READY ')){
    const action=event.slice(6);
    await permit(action);
    child.stdin.write('SUBMIT '+action+'\n');
   }
  }
  child.stdin.end();
  check((await lines.next()).done&&(await closed)[0]===0);
  await permit('RESTORED');
  check(same(guards,levelGuards));
  const result=observed();
  complete=true;
  return result;
 }finally{
  if(!child.stdin.writableEnded)child.stdin.end();
  const [code]=await closed;
  if(!complete)console.error('Level lifecycle unconfirmed',guards.length,Number.isInteger(code)?code:'transport');
 }
}
