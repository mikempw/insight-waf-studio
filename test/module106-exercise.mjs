// Attended disposable copies only. isolatedModule owns enrollment, the disk
// identity, management isolation and the before/after inventory checks.
import {spawn} from 'node:child_process';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {isIPv4} from 'node:net';
import {isDeepStrictEqual as same} from 'node:util';
import {hash} from '../lib/live-verify.mjs';
import {setup,change,undo} from './rc49-service.mjs';
import {qualifiedProfile,moduleWorkerScope} from './module106-grant.mjs';
import * as qa from './qa106.mjs';
import {combinedProfile,combinedWorkerScope,combinedBatchScope,combinedBatches} from './combined107-exercise.mjs';

const check=(x,code='MODULE_EXERCISE_SCOPE')=>{if(!x)throw Error(code)};
const hex=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const quote=s=>"'"+s.replaceAll("'","'\\''")+"'";
function transport(args){
 check(Array.isArray(args)&&typeof args.at(-1)==='string');
 const host=args.at(-1).slice(5),socket=args[4];
 check(isIPv4(host)&&typeof socket==='string'&&socket.startsWith('/')&&
  same(args,['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes','-oProxyCommand=false','--','root@'+host]));
 return host;
}

// Reuse only the fixed HTTP setup and its state-by-state cleanup trap.
// Do not append either historical change runner or arm its priority undo.
function program(ref){
 const source=setup();
 const oldActions='change='+quote(change)+'\nundo='+quote(undo)+'\n';
 const anchor='batch "${create[@]}" &&';
 check(source.split(oldActions).length===2&&source.split(anchor).length===2&&
  source.includes('trap cleanup EXIT')&&source.includes('pending=no')&&!source.includes('pending=yes'));
 const guard=[
  '[[ "$first" = "17.5.1.6 0.0.25 nominal Standalone '+ref.running+' "* ]] || exit 82',
  'module_copy(){',
  ' local stored epoch',
  ' epoch=$(sha256sum /proc/sys/kernel/random/boot_id | cut -c1-64) && [[ "$epoch" = '+ref.boot+' ]] || return 1',
  ' stored=$(sha256sum /config/bigip.conf /config/bigip_base.conf | digest) && [[ "$stored" = '+ref.saved+' ]] || return 1',
  " tmsh -q list sys provision level | awk '",
  '  $1=="sys" && $2=="provision" {m=$3;next}',
  '  $1=="level" && $2!="none" {if($2!="nominal" || NF!=2 || seen[m]++)exit 1;print m}',
  " ' | LC_ALL=C sort | paste -sd, | grep -Fxq "+ref.modules,
  '}',
  'module_copy || exit 82'
 ].join('\n');
 const fixture=source.replace(oldActions,'').replace(anchor,()=>guard+'\n'+anchor);
 return ['modules='+ref.modules,fixture,'sleep 20','same "$old" && module_copy || exit 86',
  'echo STARTED','IFS= read -r -t 770 -u 3 ack && [[ "$ack" = CLOSE ]] && same "$old" && module_copy || exit 90',
  ''].join('\n');
}

export async function moduleExercise(guest,client,confirm,ref,stage,spec){
 check(arguments.length===6);
 return exercise(guest,client,confirm,ref,stage,spec,false);
}
export async function combinedExercise(guest,client,confirm,ref,stage,spec){
 check(arguments.length===6);
 return exercise(guest,client,confirm,ref,stage,spec,true);
}
async function exercise(guest,client,confirm,ref,stage,spec,combined){
 check(typeof confirm==='function'&&typeof stage==='function');
 const [args,origin,copy,trial]=structuredClone([guest,client,ref,spec]);
 check(copy?.disposableCopy===true&&copy.modules===(combined?combinedProfile:qualifiedProfile)&&
  [copy.running,copy.boot,copy.saved,copy.config,copy.point,copy.target].every(hex)&&
  ['1','2'].includes(trial?.side)&&copy.name==='F5BIGIP'+trial.side);
 if(combined){
  check(hex(combinedWorkerScope(trial.side,'combined-qa-'+trial.platform,copy,trial))&&
   qa.qaScope(trial.platform,trial.wave)===combinedBatchScope(trial.platform,trial.wave));
 }else check(hex(moduleWorkerScope(trial.side,'module-qa-'+trial.platform,copy,trial)));
 const host=transport(args);
 check(hash(host)===copy.target&&transport(origin)!==host&&origin[4]!==args[4]);
 let active=true;
 const authorize=async()=>{
  check(active&&await confirm()===true&&active&&same([args,origin,copy,trial],[guest,client,ref,spec]),'MODULE_EXERCISE_ISOLATION');
  return true;
 };
 const script=program(copy);
 await authorize();
 stage('setup');
 const child=spawn('/usr/bin/ssh',[...args,'/bin/bash -c '+quote(script)],{stdio:['pipe','pipe','ignore'],timeout:880000});
 child.stdin.on('error',()=>{});
 const closed=once(child,'close').then(status=>{active=false;return status});
 const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 const next=async()=>(await lines.next()).value;
 try{
  const first=await next();
  check(typeof first==='string'&&/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [a-f0-9]{64}){3}$/.test(first)&&
   first.split(' ')[5]===copy.running,'MODULE_EXERCISE_BASELINE');
  check(await next()==='STARTED','MODULE_EXERCISE_SETUP');
  await authorize();
  const batches=await qa.exercise106(trial,args,origin,authorize,copy,stage);
  check(Array.isArray(batches)&&batches.length>0,'MODULE_EXERCISE_EMPTY');
  if(combined)combinedBatches(trial.wave,batches);
  await authorize();
  stage('closing');
  child.stdin.end('CLOSE\n');
  const restored=await next(),end=await lines.next(),[code]=await closed;
  check(restored==='RESTORED'&&end.done&&code===0,'FIXTURE_CLOSE_FAILED');
  return {version:'17.5.1.6',build:'0.0.25',modules:copy.modules,platform:trial.platform,wave:trial.wave,
   batches,cleanup:true,productionApproved:false,status:'OBSERVED'};
 }finally{
  if(!child.stdin.writableEnded)child.stdin.end();
  await closed;
 }
}
