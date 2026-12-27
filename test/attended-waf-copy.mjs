// Attended clone only. The enclosing scope owns the Studio reservation,
// verifies the original remains untouched, checks the clone origin and
// snapshot GUID and maintains management isolation on every confirmation.
// Removing the copy and checking the restored original are separate steps.
import {lstatSync,readFileSync,realpathSync} from 'node:fs';
import {isIPv4} from 'node:net';
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {isDeepStrictEqual as same} from 'node:util';
import {hash,submitProgram} from '../lib/live-verify.mjs';
import {openGuest} from '../lib/plan-runtime.mjs';

const read=name=>readFileSync(new URL('../'+name,import.meta.url),'utf8').replaceAll('\r\n','\n');
const check=(ok,reason='WAF_COPY_SCOPE')=>{if(!ok)throw Error(reason)};
const hex=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const forward=['modify sys provision apm level none','modify sys provision asm level nominal'];
const inverse=['modify sys provision asm level none','modify sys provision apm level nominal'];
const batch=lines=>"('"+lines.join("' '")+"')";

export function provisionProgram(ref){
 check(arguments.length===1&&ref?.name==='F5BIGIP2'&&ref.disposableCopy===true&&ref.modules==='apm,ltm'&&
  [ref.target,ref.running,ref.saved,ref.boot,ref.config,ref.point].every(hex));
 const interactive=read('offline/src/interactive.sh')
  .replace('coproc LAB { /bin/script','coproc LAB { timeout -k 2 35 /bin/script')
  .replace('stty cols 2048; tmsh -q','stty cols 2048; timeout --foreground -k 1 30 tmsh -q');
 const commit=submitProgram().replace('commit_priority() (','commit_copy() (')
  .replace('(( $# == 1 ))','(( $# == 2 ))');
 const lock=read('lib/live-guard.sh').replace('guard_submission(){','check_baseline(){');
 check(interactive.includes('timeout -k 2 35')&&interactive.includes('timeout --foreground')&&
  commit.includes('commit_copy() (')&&commit.includes('(( $# == 2 ))')&&
  commit.includes("guard_submission && send_line 'submit cli transaction'")&&lock.includes('check_baseline(){'));
 return [read('offline/src/probe.sh'),interactive,commit,'exec 3<&0 4>&1 </dev/null',
  'boot='+ref.boot,'saved='+ref.saved,'running='+ref.running,lock,
  read('offline/src/transport-probe.sh'),'unset LC_ALL','expected=$first',
  'forward='+batch(forward),'inverse='+batch(inverse),`
same(){ local now; now=$(snapshot) && [[ "$now" = "$1" ]]; }
baseline(){
 local empty
 check_baseline || return 1
 [[ "$(sha256sum /config/bigip.conf /config/bigip_base.conf | digest)" = "$saved" ]] || return 1
 tmsh -q list cm device one-line | awk 'END{exit NR!=1}' || return 1
 tmsh -q show sys mcp-state | grep -q full-config-load-succeed || return 1
 tmsh -q list sys provision level | awk '
  $1=="sys"&&$2=="provision"&&NF==4&&$4=="{"{if(module)bad=1;module=$3;next}
  $1=="level"{
   if(!module || seen[module]++ || NF!=2 || $2!=((module=="apm"||module=="ltm")?"nominal":"none"))bad=1
   module="";next
  }
  NF && !($1=="}"&&NF==1){bad=1}
  END{exit (module || bad || seen["apm"]!=1 || seen["ltm"]!=1 || seen["asm"]!=1)}
 ' || return 1
 empty=$(tmsh -q -c 'cd /; list net vlan recursive; list net self recursive; list ltm node recursive; list ltm pool recursive; list ltm virtual recursive; list ltm virtual-address recursive') &&
 [[ -z "$empty" ]]
}
# Called by the PTY submitter after its own final validate-only. Keep the
# confirmation channel separate from transaction output.
guard_submission(){
 local action
 baseline && echo VALIDATED >&4 &&
 IFS= read -r -t 10 -u 3 action && [[ "$action" = SUBMIT ]] && baseline
}
discard(){
 local report
 report=$(interactive_check "$@") && [[ "$report" = CLEAN ]] && baseline
}
# Only the literal arrays defined above are ever staged or submitted.
[[ "$mode" = PTY && "$first" = "17.5.1.6 0.0.25 nominal Standalone $running "* ]] && baseline || exit 81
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
async function confirmed(confirm){
 let timer;
 try{
  const timeout=new Promise((_,reject)=>{timer=setTimeout(()=>reject(Error('WAF_COPY_ISOLATION')),10000)});
  check(await Promise.race([timeout,confirm()])===true,'WAF_COPY_ISOLATION');
 }finally{clearTimeout(timer)}
}
export async function provision(guest,confirm,reference){
 check(arguments.length===3&&typeof confirm==='function'&&process.platform==='linux');
 const ref=structuredClone(reference),args=structuredClone(guest);
 const script=provisionProgram(ref);
 const socket=transport(args,ref);
 const authorize=async()=>{
  await confirmed(confirm);
  check(same(guest,args)&&same(reference,ref)&&same(socket,transport(args,ref)));
 };
 await authorize();
 const child=openGuest(args,"exec timeout -k 3 180 /bin/bash -c '"+script.replaceAll("'","'\\''")+"'");
 const closed=once(child,'close');
 const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 let submitted=false;
 try{
  const first=await lines.next();
  check(!first.done&&/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [a-f0-9]{64}){3}$/.test(first.value)&&
   first.value.split(' ')[5]===ref.running,'WAF_COPY_BASELINE');
  check((await lines.next()).value==='VALIDATED','WAF_COPY_VALIDATION');
  await authorize();
  submitted=true;
  child.stdin.end('SUBMIT\n');
  check((await lines.next()).value==='REQUESTED'&&(await lines.next()).done&&(await closed)[0]===0,'WAF_COPY_SUBMISSION_UNKNOWN');
 }finally{
  child.stdin.end();
  const [code]=await closed;
  if(code!==0)console.error('WAF copy exit',code,submitted?'after dispatch':'before dispatch');
 }
 return {result:'REQUESTED',version:'17.5.1.6',build:'0.0.25',prior:ref.modules,requested:'asm,ltm',
  forward:hash(forward.join('\n')),inverse:hash(inverse.join('\n')),validatedAndDiscarded:3,
  provisioningVerified:false,rollbackVerified:false,productionApproved:false,deploymentEnabled:false};
}
