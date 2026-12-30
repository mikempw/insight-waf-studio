// Attended lab only. The supervisor owns the durable one-shot grant,
// reserves the VE, verifies clone origin and original disk counters, and
// confirms management isolation. Recheck that binding before every SUBMIT.
// Acknowledgement does not establish startup, entitlement or restoration.
import {lstatSync,realpathSync,readFileSync} from 'node:fs';
import {once} from 'node:events';
import process from 'node:process';
import {isIPv4} from 'node:net';
import {createInterface} from 'node:readline';
import {isDeepStrictEqual as same} from 'node:util';
import {hash,submitProgram} from '../lib/live-verify.mjs';
import {openGuest} from '../lib/plan-runtime.mjs';

const read=name=>readFileSync(new URL('../'+name,import.meta.url),'utf8').replaceAll('\r\n','\n');
const check=(ok,code='MODULE_COPY_SCOPE')=>{if(!ok)throw Error(code)};
const hex=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
import {trialProfile,provisioningVectors} from './profile107.mjs';
import {routingCommands,routingProfile} from './link107-inventory.mjs';
const apm=mode=>mode==='apm-provision'||mode==='apm-restore';
export const apmProfile='apm,ltm';
const asm=mode=>mode==='asm-provision'||mode==='asm-restore';
export const asmProfile='asm,ltm';
const routing=mode=>mode==='routing-provision'||mode==='routing-restore';
const requested='afm,asm,avr,gtm,ltm';
const families='afm apm asm avr cgnat dos fps gtm ilx lc ltm pem sslo swg urldb'.split(' ');
const consumed=new Set();
const batch=lines=>"('"+lines.join("' '")+"')";
const command=(name,level)=>'modify sys provision '+name+' level '+level;

// Only the isolated, disposable VE profile. No PEM or SWG dependency.
// Reversal restores the original slot-specific allocation in reverse order.
export const carrierProfile='cgnat,ltm';
const carrier=mode=>mode==='carrier-provision'||mode==='carrier-restore';
export const fraudProfile='fps,ltm';
const fraud=mode=>mode==='fraud-provision'||mode==='fraud-restore';
// Fixed counterpart of the earlier attended F5BIGIP2 APM-to-ASM copy
// exercise. Both directions require a separate isolated copy grant.
export function asmCommands(side,step){
 check(arguments.length===2&&side==='2'&&asm(step));
 const forward=[command('apm','none'),command('asm','nominal')];
 const inverse=[command('asm','none'),command('apm','nominal')];
 return step==='asm-provision'?{forward,inverse}:{forward:inverse,inverse:forward};
}
// Fixed reverse profile for an isolated F5BIGIP1 copy. Do not use the
// other slot's credentials, references or provisioning grant.
export function apmCommands(side,step){
 check(arguments.length===2&&side==='1'&&apm(step));
 const forward=[command('asm','none'),command('apm','nominal')];
 const inverse=[command('apm','none'),command('asm','nominal')];
 return step==='apm-provision'?{forward,inverse}:{forward:inverse,inverse:forward};
}
function scope(ref,combined=false){
 check(ref?.disposableCopy===true&&
  ['F5BIGIP1','F5BIGIP2'].includes(ref.name)&&
  ref.modules===(combined==='apm-restore'?apmProfile:combined==='asm-restore'?asmProfile:combined==='routing-restore'?routingProfile:combined==='carrier-restore'?carrierProfile:combined==='fraud-restore'?fraudProfile:ref.name==='F5BIGIP1'?'asm,ltm':'apm,ltm')&&
  [ref.target,ref.running,ref.saved,ref.boot,ref.config,ref.point].every(hex));
 const current=ref.modules.split(',');
 const levels=families.map(m=>m+' '+(current.includes(m)?'nominal':'none')).join('\n');
 if(apm(combined)){
  check(ref.name==='F5BIGIP1'&&same(Object.keys(ref).sort(),['boot','config','disposableCopy','modules','name','point','running','saved','target']));
  return {levels,...apmCommands('1',combined)};
 }
 if(asm(combined)){
  check(ref.name==='F5BIGIP2'&&same(Object.keys(ref).sort(),['boot','config','disposableCopy','modules','name','point','running','saved','target']));
  return {levels,...asmCommands('2',combined)};
 }
 if(routing(combined))return {levels,...routingCommands(ref.name.slice(-1),combined)};
 if(carrier(combined)||fraud(combined)){
  const next=fraud(combined)?'fps':'cgnat';
  const previous=ref.name==='F5BIGIP1'?'asm':'apm';
  const add=[command(previous,'none'),command(next,'nominal')];
  const undo=[command(next,'none'),command(previous,'nominal')];
  return combined.endsWith('-restore')?{levels,forward:undo,inverse:add}:{levels,forward:add,inverse:undo};
 }
 if(combined){
  const [,forward,inverse]=provisioningVectors(ref.modules).find(([id])=>id==='access');
  return {forward,inverse,levels};
 }
 const changes=ref.name==='F5BIGIP2'?['apm','asm','afm','avr','gtm']:['afm','avr','gtm'];
 const forward=changes.map(m=>command(m,m==='apm'?'none':'nominal'));
 const inverse=changes.toReversed().map(m=>command(m,current.includes(m)?'nominal':'none'));
 return {forward,inverse,levels};
}

export function provisionProgram(ref){
 check(arguments.length===1);
 return program(ref,false);
}
export function combinedProgram(ref){
 check(arguments.length===1);
 return program(ref,true);
}
export function carrierProgram(ref,step){
 check(arguments.length===2&&carrier(step));
 return program(ref,step);
}
export function carrierFixture(ref,step){
 return hash(carrierProgram(ref,step));
}
export async function provisionCarrier(guest,confirm,reference,step){
 check(arguments.length===4&&carrier(step)&&typeof confirm==='function'&&process.platform==='linux');
 return apply(guest,confirm,reference,step);
}
export function fraudProgram(ref,step){
 check(arguments.length===2&&fraud(step));
 return program(ref,step);
}
export function fraudFixture(ref,step){
 return hash(fraudProgram(ref,step));
}
export async function provisionFraud(guest,confirm,reference,step){
 check(arguments.length===4&&fraud(step)&&typeof confirm==='function'&&process.platform==='linux');
 return apply(guest,confirm,reference,step);
}
export function apmProgram(ref,step){
 check(arguments.length===2&&apm(step));
 return program(ref,step);
}
export function apmFixture(ref,step){
 check(arguments.length===2);
 return hash(apmProgram(ref,step));
}
export async function provisionApm(guest,confirm,reference,step){
 check(arguments.length===4&&apm(step)&&typeof confirm==='function'&&process.platform==='linux');
 return apply(guest,confirm,reference,step);
}
export function asmProgram(ref,step){
 check(arguments.length===2&&asm(step));
 return program(ref,step);
}
export function asmFixture(ref,step){
 check(arguments.length===2);
 return hash(asmProgram(ref,step));
}
export async function provisionAsm(guest,confirm,reference,step){
 check(arguments.length===4&&asm(step)&&typeof confirm==='function'&&process.platform==='linux');
 return apply(guest,confirm,reference,step);
}
export function routingProgram(ref,step){
 check(arguments.length===2&&routing(step));
 return program(ref,step);
}
export function routingFixture(ref,step){
 check(arguments.length===2);
 return hash(routingProgram(ref,step));
}
export async function provisionRouting(guest,confirm,reference,step){
 check(arguments.length===4&&routing(step)&&typeof confirm==='function'&&process.platform==='linux');
 return apply(guest,confirm,reference,step);
}
function program(ref,combined){
 const {forward,inverse,levels}=scope(ref,combined);
 const interactive=read('offline/src/interactive.sh')
  .replace('coproc LAB { /bin/script','coproc LAB { timeout -k 2 35 /bin/script')
  .replace('stty cols 2048; tmsh -q','stty cols 2048; timeout --foreground -k 1 30 tmsh -q');
 const length='(( $# == '+forward.length+' ))';
 const commit=submitProgram().replace('commit_priority() (','commit_copy() (').replace('(( $# == 1 ))',length);
 const lock=read('lib/live-guard.sh').replace('guard_submission(){','check_baseline(){')
  .replace("|grep -q 'Failover active'","| grep 'Failover active' >/dev/null");
 check(interactive.includes('timeout -k 2 35')&&interactive.includes('timeout --foreground')&&
  commit.includes('commit_copy() (')&&commit.includes(length)&&lock.includes('check_baseline(){')&&
  commit.includes("guard_submission && send_line 'submit cli transaction'"));
 return [read('offline/src/probe.sh'),interactive,commit,'exec 3<&0 4>&1 </dev/null',
  'boot='+ref.boot,'saved='+ref.saved,'running='+ref.running,lock,read('offline/src/transport-probe.sh'),
  'unset LC_ALL','expected=$first',"levels='"+levels+"'",
  'forward='+batch(forward),'inverse='+batch(inverse),`
same(){ local now; now=$(snapshot) && [[ "$now" = "$1" ]]; }
baseline(){
 local empty active stored
 check_baseline || return 1
 stored=$(sha256sum /config/bigip.conf /config/bigip_base.conf | digest) && [[ "$stored" = "$saved" ]] || return 1
 tmsh -q list cm device one-line | awk 'END{exit NR!=1 || $1!="cm" || $2!="device" || NF<4}' || return 1
 tmsh -q show sys mcp-state | grep -w full-config-load-succeed >/dev/null || return 1
 active=$(tmsh -q list sys provision level | LC_ALL=C awk '
  $1=="sys" && $2=="provision" && NF==4 && $3~/^[a-z][a-z0-9-]*$/ && $4=="{" {
   if(module || seen[$3]++)bad=1
   module=$3; next
  }
  $1=="level" && NF==2 && ($2=="nominal" || $2=="none") {
   if(!module || level)bad=1
   level=$2; next
  }
  $1=="}" && NF==1 {
   if(!module || !level)bad=1
   print module,level
   module=""; level=""; next
  }
  NF{bad=1}
  END{if(module || level || bad)exit 1}
 ' | LC_ALL=C sort) && [[ "$active" = "$levels" ]] || return 1
 empty=$(tmsh -q -c 'cd /; list net vlan recursive; list net self recursive; list ltm node recursive; list ltm pool recursive; list ltm virtual recursive; list ltm virtual-address recursive') &&
 [[ -z "$empty" ]]
}
guard_submission(){
 local action
 baseline && echo VALIDATED >&4 &&
 IFS= read -r -t 10 -u 3 action && [[ "$action" = SUBMIT ]] && baseline
}
discard(){
 local report
 report=$(interactive_check "$@") && [[ "$report" = CLEAN ]] && baseline
}
[[ "$mode" = PTY ]] || exit 80
[[ "$first" = "17.5.1.6 0.0.25 nominal Standalone $running "* ]] && baseline || exit 81
discard "\${forward[@]}" || exit 82
discard "\${inverse[@]}" || exit 83
discard "\${forward[@]}" "\${inverse[@]}" || exit 84
result=$(commit_copy "\${forward[@]}") && [[ "$result" = CLEAN ]] || exit 85
echo REQUESTED
`].join('\n');
}

function transport(guest,ref){
 check(Array.isArray(guest)&&typeof guest.at(-1)==='string');
 const host=guest.at(-1).slice(5),socket=guest[4];
 check(isIPv4(host)&&hash(host)===ref.target&&typeof socket==='string'&&
  same(guest,['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes','-oProxyCommand=false','--','root@'+host]));
 const stat=lstatSync(socket);
 check(realpathSync(socket)===socket&&stat.isSocket()&&stat.uid===process.getuid()&&(stat.mode&0o077)===0);
 return [stat.dev,stat.ino];
}

export async function provision(guest,confirm,reference){
 check(arguments.length===3&&typeof confirm==='function'&&process.platform==='linux');
 return apply(guest,confirm,reference,false);
}
export async function provisionCombined(guest,confirm,reference){
 check(arguments.length===3&&typeof confirm==='function'&&process.platform==='linux');
 return apply(guest,confirm,reference,true);
}
async function apply(guest,confirm,reference,combined){
 const ref=structuredClone(reference),args=structuredClone(guest);
 const script=program(ref,combined),{forward,inverse}=scope(ref,combined);
 const socket=transport(args,ref),id=ref.target+ref.point+ref.boot;
 const authorize=async()=>{
  let timer;
  try{
   const expiry=new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('MODULE_COPY_ISOLATION')),10000)});
   check(await Promise.race([expiry,confirm()])===true,'MODULE_COPY_ISOLATION');
   check(same(guest,args)&&same(reference,ref)&&same(socket,transport(args,ref)));
  }finally{clearTimeout(timer)}
 };
 check(!consumed.has(id),'MODULE_COPY_REPLAY');
 consumed.add(id);
 await authorize();
 const child=openGuest(args,"exec timeout -k 3 180 /bin/bash -c '"+script.replaceAll("'","'\\''")+"'");
 const closed=once(child,'close');
 const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 let submitted=false;
 try{
  const first=await lines.next();
  check(!first.done&&/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [a-f0-9]{64}){3}$/.test(first.value)&&
   first.value.split(' ')[5]===ref.running,'MODULE_COPY_BASELINE');
  check((await lines.next()).value==='VALIDATED','MODULE_COPY_VALIDATION');
  await authorize();
  submitted=true;
  child.stdin.end('SUBMIT\n');
  check((await lines.next()).value==='REQUESTED'&&(await lines.next()).done&&(await closed)[0]===0,'MODULE_COPY_SUBMISSION_UNKNOWN');
 }finally{
  child.stdin.end();
  const [code]=await closed;
  if(code!==0)console.error('Module copy exit',code,submitted?'after dispatch':'before dispatch');
 }
 return {result:'REQUESTED',version:'17.5.1.6',build:'0.0.25',prior:ref.modules,
  requested:apm(combined)?(combined==='apm-provision'?apmProfile:'asm,ltm'):
   asm(combined)?(combined==='asm-provision'?asmProfile:'apm,ltm'):
   routing(combined)?(combined==='routing-provision'?routingProfile:ref.name==='F5BIGIP1'?'asm,ltm':'apm,ltm'):
   carrier(combined)||fraud(combined)?(combined==='carrier-provision'?carrierProfile:combined==='fraud-provision'?fraudProfile:
   ref.name==='F5BIGIP1'?'asm,ltm':'apm,ltm'):combined?trialProfile:requested,
  forward:hash(forward.join('\n')),inverse:hash(inverse.join('\n')),validatedAndDiscarded:3,
  provisioningVerified:false,rollbackVerified:false,productionApproved:false,deploymentEnabled:false};
}
