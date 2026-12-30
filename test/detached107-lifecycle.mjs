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
import {rule107,ruleInventory} from '../lib/rule107-inventory.mjs';
import {fixedTemplate107,templateInventory} from '../lib/template107.mjs';
import {originalProgram,combinedSurveyProgram,vectors} from './module106-survey.mjs';
import {accessVectors} from './access107.mjs';
import {linkedInventory} from './linked107-inventory.mjs';
import {detachedInventory} from './detached107-inventory.mjs';
import {requestGuest,requestLifecycleFixture,requestLifecycleScope} from './request107-lifecycle.mjs';
import {link107,linkTrialInventory,linkGuest,routingCommands,routingProfile} from './link107-inventory.mjs';
import {trialProfile} from './profile107.mjs';
import {validatedProbe} from './rc91-transient-trial.mjs';

const check=(ok,code='DETACHED_LIFECYCLE_SCOPE')=>{if(!ok)throw Error(code)};
const read=path=>readFileSync(new URL(path,import.meta.url),'utf8').replaceAll('\r\n','\n');
const guestBody=read('detached107-lifecycle.sh');
const hex=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const fileBody=read('file107-merge.sh');
import {cgnat107,cgnatInventory} from '../lib/cgnat107-inventory.mjs';
import {fps107,fpsTrialInventory} from '../lib/fps107-inventory.mjs';
const carrier=family=>family==='lsn'||family==='napt';
const isFile=family=>family==='request'||family==='link'||family==='rule'||family==='template'||carrier(family)||family==='fps';
const used=new Set();
let busy=false;
// Detached namespace observations only. This profile has ASM but no
// dedicated dos provisioning. No templates or service bindings are tested.
function fixture(family,name='F5BIGIP1'){
 if(family==='request')return requestLifecycleFixture();
 if(family==='link'){
  routingCommands(name.slice(-1),'routing-provision');
  return {...link107,combined:'MERGE_ONLY',inventory:linkTrialInventory()};
 }
 if(family==='fps'){
  const {key:object,merge:create,undo:remove}=fps107;
  return {object,create,remove,combined:'MERGE_ONLY',inventory:fpsTrialInventory(name)};
 }
 if(carrier(family)){
  const {key:object,merge:create,undo:remove}=cgnat107(family);
  return {object,create,remove,combined:'MERGE_ONLY',inventory:cgnatInventory(family)};
 }
 if(isFile(family)){
  const rule=family==='rule';
  const object=rule?rule107.key:'sys application template /Common/qa_template';
  const create=rule?rule107.merge:fixedTemplate107;
  check(create.startsWith(object+' {')&&create.endsWith('}\n'));
  return {object,create,remove:'delete '+object,combined:'MERGE_ONLY',
   inventory:rule?ruleInventory():templateInventory()};
 }
 check(['app','dos','linked'].includes(family)&&trialProfile==='apm,asm,ltm');
 if(family==='linked'){
  const policy='apm policy access-policy /Common/qa_access',profile='apm profile access /Common/qa_ap';
  const create=['create '+policy+' type access-policy',
   'create '+profile+' access-policy /Common/qa_access log-settings add { /Common/default-log-setting }'];
  const remove=['delete '+profile,'delete '+policy];
  check(same(accessVectors().filter(([id])=>id==='access-pair'),[['access-pair',create,remove]]));
  return {object:policy,create:create.join('\n'),remove:remove.join('\n'),
   combined:'REJECTED 01070295:3',inventory:linkedInventory()};
 }
 const app=family==='app';
 const object=app?'sys application service /Common/qa_app':'security dos profile /Common/qa_dos';
 const create='create '+object+(app?' template none':' description qa');
 // "template none" creates the service in its generated application folder.
 // Test the observed nested path for every delete, including the controls.
 const remove='delete '+object+(app?'.app/qa_app':'');
 const combined=app?'REJECTED 01020036:3':'REJECTED 01070295:3';
 check(same(vectors().filter(([id])=>id===family),[[family,[create],['delete '+object]]]));
 const inventory=detachedInventory(family);
 check(typeof inventory==='string'&&['empty_objects','retained_object','owned'].every(fn=>
  inventory.split(fn+'()').length===2));
 return {object,create,remove,combined,inventory};
}
export function detachedLifecycleScope(family,name){
 check(arguments.length===1||arguments.length===2&&family==='fps'&&['F5BIGIP1','F5BIGIP2'].includes(name));
 if(family==='request')return requestLifecycleScope();
 const {create,remove,combined,inventory}=fixture(family,name);
 if(family==='link')return hash(JSON.stringify(['107/link-lifecycle',routingProfile,create,remove,
  hash(inventory),hash(fileBody),hash(guestBody),hash(linkGuest.toString())]));
 if(isFile(family))return hash(JSON.stringify(['107/merge-lifecycle',family,create,remove,
  hash(inventory),hash(fileBody),hash(guestBody)]));
 return hash(JSON.stringify(['107/detached-lifecycle',trialProfile,family,create,remove,combined,
  hash(inventory),hash(guestBody)]));
}
function part(program,first,last){
 const start=program.indexOf(first),end=program.indexOf(last,start);
 check(start>=0&&end>start&&program.lastIndexOf(first)===start);
 return program.slice(start,end);
}
export function detachedLifecycleProgram(ref,family){
 check(arguments.length===2&&ref?.disposableCopy===true&&
  ref.modules===(family==='request'?'apm,ltm':family==='link'?routingProfile:carrier(family)?'cgnat,ltm':family==='fps'?'fps,ltm':isFile(family)?(ref.name==='F5BIGIP1'?'asm,ltm':'apm,ltm'):trialProfile)&&
  ['F5BIGIP1','F5BIGIP2'].includes(ref.name)&&same(Object.keys(ref).sort(),
   ['boot','config','disposableCopy','modules','name','point','running','saved','target'])&&
  [ref.boot,ref.config,ref.point,ref.running,ref.saved,ref.target].every(hex));
 const {create,remove,object,combined,inventory}=fixture(family,ref.name);
 const {boot,running,saved,modules}=ref;
 const levels=family==='link'||family==='request'?'':family==='fps'?'\nlevels(){ fps_projection levels; }\n':carrier(family)?'\nlevels(){ cgnat_projection levels; }\n':
  part(isFile(family)?originalProgram({boot,running,saved,modules}):combinedSurveyProgram(ref),'\nlevels(){','\nunchanged(){');
 // Drain failover output. An early grep -q match can close a pipe while
 // tmsh is still writing and turn a successful guard into SIGPIPE.
 const lock=read('../lib/live-guard.sh').replace(/commit_current\(\)\{[\s\S]*?\n\}\n/,'')
  .replace('guard_submission(){','guard_snapshot(){')
  .replace("|grep -q 'Failover active'","| grep 'Failover active' >/dev/null");
 let validate=validatedProbe()
  .replace('coproc LAB { /bin/script','coproc LAB { timeout -k 2 35 /bin/script')
  .replace('stty cols 2048; tmsh -q','stty cols 2048; timeout --foreground -k 1 30 tmsh -q');
 const count=family==='request'?4:family==='linked'||family==='link'?2:1;
 const [first,second='']=isFile(family)?[hash(create)]:create.split('\n'),[del,delSecond='',delThird='',delLast='']=remove.split('\n');
 const commit=submitProgram().replace('(( $# == 1 ))','(( $# == '+count+' ))').replace('commit_priority() (','commit_detached() (')
  .replace('guard_submission && send_line','guard_submission "$@" && send_line');
 check(lock.includes('guard_snapshot(){')&&!lock.includes('commit_current')&&
  lock.includes("tmsh -q show sys failover | grep 'Failover active' >/dev/null")&&
  validate.includes('timeout -k 2 35')&&validate.includes('timeout --foreground')&&
  commit.includes('commit_detached() (\n  (( $# == '+count+' ))')&&
  commit.includes('guard_submission "$@" && send_line \'submit cli transaction\''));
 let body=isFile(family)?
  part(guestBody,'unset LC_ALL','forward=(')+'payload='+Buffer.from(create).toString('base64')+'\n'+fileBody+
  guestBody.slice(guestBody.indexOf('expected=$(snapshot) && retained')):guestBody;
 check(!isFile(family)||body.includes('echo RESTORED'));
 if(family==='link')body=linkGuest(body);
 if(family==='request')body=requestGuest(body);
 if(family==='template'){
  // The root recursive listing omits installed application templates.
  // Bind their full namespace separately. The root and network portions
  // must remain identical even during retention. owned() also proves that
  // removing the single observed template restores the namespace digest.
  const digestLine='ltm=$(scoped_ltm | digest) || return 1';
  check(validate.split(digestLine).length===2);
  validate=validate.replace(digestLine,digestLine+String.raw`
  templates=$(tmsh -q -c 'cd /; list sys application template recursive' | digest) || return 1
  ltm=$(printf '%s %s' "$ltm" "$templates" | digest) || return 1`);
  const retained=String.raw`
retained(){
 local now prior net preNet part
 read -r part part part part part now net <<< "$expected"
 read -r part part part part part prior preNet <<< "$first"
 [[ "$expected" = "17.5.1.6 0.0.25 nominal Standalone $running $now $net" &&
    "$first" = "17.5.1.6 0.0.25 nominal Standalone $running $prior $preNet" &&
    "$now" =~ ^[a-f0-9]{64}$ && "$now" != "$prior" && "$net" = "$preNet" ]] &&
  environment && owned && guard_snapshot
}
`;
  body=body.replace(part(body,'\nretained(){','\npreimage(){'),()=>retained);
 }
 return ['set -o pipefail','exec 3<&0 4>&1 </dev/null','boot='+ref.boot,'running='+ref.running,
  'saved='+ref.saved,"create='"+first+"'","remove='"+del+"'","object='"+object+"'",
  "next_create='"+second+"'","next_remove='"+delSecond+"'",
  ...(family==='request'?["third_remove='"+delThird+"'","last_remove='"+delLast+"'"]:[]),
  "combined='"+combined+"'",lock,validate,commit,levels,inventory,body].join('\n');
}

function transport(guest,ref){
 const code='DETACHED_LIFECYCLE_TRANSPORT';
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
export async function detachedLifecycle(guest,confirm,reference,family){
 check(arguments.length===4&&typeof confirm==='function'&&process.platform==='linux'&&!busy);
 const args=structuredClone(guest),ref=structuredClone(reference);
 const program=detachedLifecycleProgram(ref,family),scope=family==='fps'?detachedLifecycleScope(family,ref.name):detachedLifecycleScope(family);
 const socket=transport(args,ref),id=hash(JSON.stringify([ref.target,ref.point,ref.boot,scope]));
 check(!used.has(id),'DETACHED_LIFECYCLE_REPLAY');
 const authorize=async()=>{
  let timer;
  try{
   const timeout=new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('DETACHED_LIFECYCLE_ISOLATION')),10000)});
   check(await Promise.race([timeout,confirm()])===true&&same(guest,args)&&same(reference,ref)&&
    same(socket,transport(args,ref)),'DETACHED_LIFECYCLE_ISOLATION');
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
  let missingDelete,missingDatacenter;
  const controlResults=[];
  try{
   const first=(await lines.next()).value;
   check(typeof first==='string'&&/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [a-f0-9]{64}){3}$/.test(first)&&
    first.split(' ')[5]===ref.running,'DETACHED_LIFECYCLE_BASELINE');
   const control=(await lines.next()).value;
   check(typeof control==='string'&&/^MISSING REJECTED 01[0-9a-fA-F]{6}:3$/.test(control),'DETACHED_LIFECYCLE_CONTROL');
   missingDelete=control.slice(8);
   if(family==='request'){
    controlResults.push(missingDelete);
    for(const i of [1,2,3]){
     const line=(await lines.next()).value,prefix='MISSING_'+i+' ';
     check(typeof line==='string'&&line.startsWith(prefix)&&/^REJECTED 01[0-9a-fA-F]{6}:3$/.test(line.slice(prefix.length)),
      'DETACHED_LIFECYCLE_CONTROL');
     controlResults.push(line.slice(prefix.length));
    }
    check((await lines.next()).value==='MISSING_AGENT REJECTED 01020036:3','DETACHED_LIFECYCLE_CONTROL');
   }
   if(family==='link'){
    const other=(await lines.next()).value;
    check(typeof other==='string'&&/^MISSING_DC REJECTED 01[0-9a-fA-F]{6}:3$/.test(other),'DETACHED_LIFECYCLE_CONTROL');
    missingDatacenter=other.slice(11);
   }
   for(const event of ['READY CREATE','READBACK','INVERSE_VALIDATED','READY DELETE','RESTORED']){
    check((await lines.next()).value===event,'DETACHED_LIFECYCLE_SEQUENCE');
    events.push(event);
    if(event.startsWith('READY ')){
     await authorize();
     dispatched=true;
     child.stdin.write('SUBMIT '+event.slice(6)+'\n');
    }
   }
   child.stdin.end();
   check((await lines.next()).done&&(await closed)[0]===0,'DETACHED_LIFECYCLE_EXIT');
   await authorize();
  }finally{
   if(!child.stdin.writableEnded)child.stdin.end();
   const [status]=await closed;
   if(status!==0||events.at(-1)!=='RESTORED'){
    // Only fixed state identifiers. Never log the guest stream or host.
    const code=Number.isInteger(status)&&status>=81&&status<=90?status:'UNKNOWN';
    console.error('Qualification step detached lifecycle',family,events.length,code);
   }
  }
  const {create,remove,combined}=fixture(family);
  return {result:'OBSERVED',status:'RESTORED',family,scope,version:'17.5.1.6',build:'0.0.25',
   modules:ref.modules,disposableCopy:true,proposal:hash(create),inverse:hash(remove),events,
   missingDelete,...(family==='link'?{missingDatacenter}:{}),
   ...(family==='request'?{missingObjects:controlResults,missingAgent:'REJECTED 01020036:3',sessionVerified:false,attached:false}:{}),combined,postStateInverse:'CLEAN',cleanup:true,trafficVerified:false,
   productionApproved:false,deploymentEnabled:false};
 }catch(error){
  // After the first permit, only a verified restore and clean channel exit
  // may clear the supervisor's recovery hold. Never retry a blind deletion.
  if(dispatched)throw Error('DETACHED_LIFECYCLE_RECOVERY_REQUIRED');
  throw Error(/^DETACHED_LIFECYCLE_[A-Z_]+$/.test(error?.message)?error.message:'DETACHED_LIFECYCLE_UNCONFIRMED');
 }finally{busy=false}
}
