// Row 29. Observe discarded GTM transactions only on an enrolled,
// supervisor-isolated GTM/LTM copy. No merge, listener activation,
// DNS query, retained state, provisioning change or automatic retry.
import {once} from 'node:events';
import {createInterface} from 'node:readline';
import {isIPv4} from 'node:net';
import {isDeepStrictEqual as same} from 'node:util';
import {lstatSync,readFileSync,realpathSync} from 'node:fs';
import {hash} from '../lib/live-verify.mjs';
import {openGuest} from '../lib/plan-runtime.mjs';
import {extendedOperation} from '../public/extended-operations.mjs';
import {dual,dualUndo} from './rc29-network.mjs';
import {dnsStages,dnsUndo} from './rc29-dns-lab.mjs';
import {linkInventory,link107,routingProfile,routingCommands} from './link107-inventory.mjs';
import {stageDiagnostics} from './stage106-cases.mjs';
import {validatedProbe} from '../lib/validation-probe107.mjs';

const check=ok=>{if(!ok)throw Error('LISTENER_SURVEY_UNCONFIRMED')};
const digest=s=>typeof s==='string'&&/^[0-9a-f]{64}$/.test(s);
const op=extendedOperation('gtm','DNS listener');
const wizard=op.compile(op);
const vlan='create net vlan /Common/studio_client tag 71';
const network=[dual[0].replace(' tag 3290 ', ' '),dual[2]];
const minimal='create gtm listener /Common/qa_dns_listener address 198.51.100.25 port 53';
const probes=[
 ['minimal',minimal],
 ['udp-profiles',wizard.split(' vlans add ')[0]],
 ['missing-vlan',wizard],
 ['wizard',vlan,wizard],
 ['missing-dns-profile',vlan,wizard.replace('/Common/dns ','/Common/qa_missing ')],
 ['duplicate',vlan,wizard,wizard],
 ['lab-network',...network],
 ['lab-fallback',...dnsStages.slice(0,2)],
 ['lab-udp',...network,...dnsStages.slice(0,3)],
 ['lab-tcp',...network,...dnsStages.slice(0,2),dnsStages[3]],
 ['lab-both',...network,...dnsStages]
];
function inverse(command){
 const key=/^create ((?:net (?:vlan|self)|gtm (?:listener|pool a|wideip a)) \/Common\/[a-z._]+) /.exec(command);
 check(key&&/^create [A-Za-z0-9_./:{} -]{1,320}$/.test(command));
 return 'delete '+key[1];
}
export function listenerVectors(){
 check(!arguments.length&&wizard==='create gtm listener /Common/studio_dns_udp address 192.0.2.53 port 53 ip-protocol udp profiles add { /Common/dns { } /Common/udp { } } vlans add { /Common/studio_client } vlans-enabled');
 const rows=probes.map(([id,...commands])=>({id,commands,undo:commands.map(inverse).reverse()}));
 check(same(rows.at(-1).undo,[...dnsUndo,dualUndo[5],dualUndo[6]]));
 return rows;
}
export function listenerFixture(){
 check(!arguments.length);
 return hash(JSON.stringify(['107/listener-survey',routingProfile,listenerVectors(),hash(linkInventory())]));
}

// Keep the pinned PTY and explicit discard on errors. Report only the
// closed failure category and 1-based command number, never device text.
const guard=String.raw`
exec 3<&0 </dev/null
unset LC_ALL
expected=$first
same(){ local current; current=$(snapshot) && [[ "$current" = "$1" ]]; }
unchanged(){
 local stored
 guard_submission && levels &&
  stored=$(sha256sum /config/bigip.conf /config/bigip_base.conf | digest) && [[ "$stored" = "$saved" ]]
}
[[ "$mode" = PTY && "$first" = "17.5.1.6 0.0.25 nominal Standalone $running "* ]] || exit 90
tmsh -q show sys mcp-state | grep -w full-config-load-succeed >/dev/null || exit 91
listener_inputs(){
 local objects profile kind query
 empty_objects || return 1
 for profile in dns udp tcp;do
  tmsh -q -c "cd /Common; list ltm profile $profile $profile" 2>&1 |
   awk -v p="$profile" 'NR==1&&$1=="ltm"&&$2=="profile"&&$3==p&&$4==p&&$5=="{"{found=1} END{exit !found}' || return 1
 done
 for kind in 'net vlan' 'net self' 'ltm virtual' 'ltm virtual-address' 'gtm listener' 'gtm pool a' 'gtm wideip a';do
  # On GTM the extra token is parsed as an object name.
  query="cd /; list $kind recursive"
  if [[ $kind == gtm* ]];then query="cd /Common; list $kind";fi
  objects=$(tmsh -q -c "$query" 2>&1) && [[ -z "$objects" ]] || return 1
 done
 tmsh -q -c 'cd /; list recursive' | LC_ALL=C awk '
  /^gtm (listener|wideip a|pool a) / {used=1}
  {s=tolower($0)}
  s~/qa_(dns|front|client|missing)|studio_(client|dns_udp)|qa[.]example[.]invalid|192[.]0[.]2[.]53|198[.]51[.]100[.]25|198[.]18[.]77[.][136]/ {used=1}
  END{exit (!NR||used)}'
}
listener_inputs && unchanged || exit 92
probe(){
 local id=$1 n=$2 permit result
 shift 2
 (( $#==n )) || exit 93
 IFS= read -r -u 3 -t 45 permit && [[ $permit == "CHECK $id" ]] || exit 94
 unchanged || exit 95
 result=$(interactive_check "$@") || exit 96
 [[ "$result" =~ ^(CLEAN|REJECTED[[:space:]]01[[:xdigit:]]{6}:3|INCONCLUSIVE|STAGE_(SYNTAX(_UNEXPECTED|_INVALID)?|AMBIGUOUS|ERROR|OTHER)@[1-9][0-9]?|SUBMIT_(WARNING|UNAVAILABLE|SYNTAX|UNSUPPORTED|SCRIPT|ERROR|FAILURE|OTHER|WHITESPACE))$ ]] || exit 97
 unchanged || exit 98
 printf '%s|%s\n' "$id" "$result"
}
`;
export function listenerProgram(ref){
 check(arguments.length===1&&['F5BIGIP1','F5BIGIP2'].includes(ref.name)&&
  [ref.boot,ref.point,ref.running,ref.saved,ref.target,ref.config].every(digest)&&
  ref.modules===routingProfile&&routingProfile==='gtm,ltm'&&ref.disposableCopy===true);
 routingCommands(ref.name.slice(-1),'routing-provision');
 const lock=readFileSync(new URL('../lib/live-guard.sh',import.meta.url),'utf8').replaceAll('\r\n','\n')
  .replace(/commit_current\(\)\{[\s\S]*?\n\}\n/,'')
  .replace("|grep -q 'Failover active'","| grep 'Failover active' >/dev/null");
 const start=stageDiagnostics(validatedProbe())
  .replace('local staged=0 failure=','local staged=0 failure= ordinal=0')
  .replace('for cmd in "$@"; do','for cmd in "$@"; do\n      ((++ordinal))')
  .replace('        decision=INCONCLUSIVE\n        break','        failure="$failure@$ordinal"\n        decision=INCONCLUSIVE\n        break');
 check(start.includes('ordinal=0')&&start.includes('((++ordinal))')&&start.includes('failure="$failure@$ordinal"')&&
  start.includes('delete cli transaction')&&lock.includes("grep 'Failover active' >/dev/null"));
 const calls=[];
 for(const {id,commands,undo} of listenerVectors()){
  const line=(label,rows)=>'probe '+id+'-'+label+' '+rows.length+' '+rows.map(c=>"'"+c+"'").join(' ');
  calls.push(line('create',commands),line('paired',[...commands,...undo]));
 }
 const script=['set -o pipefail','boot='+ref.boot,'running='+ref.running,'saved='+ref.saved,
  "object='"+link107.object+"'",lock,start,linkInventory(),guard,...calls,'listener_inputs && unchanged && echo UNCHANGED'].join('\n');
 check(!/submit cli transaction(?! validate-only)|\bcommit(?:_\w+)?\b|\b(?:load|save) sys config/.test(script));
 return script;
}

const verdict=/^(?:CLEAN|REJECTED 01[0-9a-fA-F]{6}:3|INCONCLUSIVE|STAGE_(?:SYNTAX(?:_UNEXPECTED|_INVALID)?|AMBIGUOUS|ERROR|OTHER)@[1-9][0-9]?|SUBMIT_(?:WARNING|UNAVAILABLE|SYNTAX|UNSUPPORTED|SCRIPT|ERROR|FAILURE|OTHER|WHITESPACE))$/;
function parse(line,id,count){
 check(typeof line==='string'&&line.length<=96&&!/[\r\n]/.test(line));
 const [name,result,...extra]=line.split('|');
 check(!extra.length&&name===id&&verdict.test(result));
 if(result.startsWith('STAGE_'))check(Number(result.split('@')[1])<=count);
 return result;
}
export async function listenerSurvey(guest,confirm,ref){
 check(arguments.length===3&&typeof confirm==='function');
 const [args,copy]=structuredClone([guest,ref]);
 const socket=args[4],host=args[8]?.slice(5);
 check(isIPv4(host)&&hash(host)===copy.target&&typeof socket==='string'&&/^\/[a-zA-Z0-9_./-]+$/.test(socket)&&
  same(args,['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes','-oProxyCommand=false','--','root@'+host]));
 const identity=()=>{
  const info=lstatSync(socket);
  check(realpathSync(socket)===socket&&info.isSocket()&&info.uid===process.getuid()&&(info.mode&0o077)===0);
  return [info.dev,info.ino];
 };
 const original=identity();
 const permit=async id=>check(await confirm(id)===true&&same(guest,args)&&same(ref,copy)&&same(identity(),original));
 const program=listenerProgram(copy);
 await permit('begin');
 const child=openGuest(args,program),closed=once(child,'close');
 const lines=createInterface({input:child.stdout,crlfDelay:Infinity})[Symbol.asyncIterator]();
 const next=async()=>(await lines.next()).value;
 const checks=[];
 try{
  const first=await next();
  check(typeof first==='string'&&/^PTY 17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [a-f0-9]{64}){3}$/.test(first)&&
   first.split(' ')[5]===copy.running);
  for(const {id,commands} of listenerVectors()){
   const run=async(phase,n)=>{
    const key=id+'-'+phase;
    await permit(key);
    child.stdin.write('CHECK '+key+'\n');
    return parse(await next(),key,n);
   };
   const forward=await run('create',commands.length);
   const combined=await run('paired',commands.length*2);
   checks.push({id,forward,combined});
  }
  child.stdin.end();
  check(await next()==='UNCHANGED'&&(await lines.next()).done&&(await closed)[0]===0);
  await permit('complete');
  return {version:'17.5.1.6',build:'0.0.25',result:'OBSERVED',status:'DISCARDED',scope:listenerFixture(),
   modules:copy.modules,disposableCopy:true,checks,validationOnly:true,cleanup:true,rollbackVerified:false,
   trafficVerified:false,productionApproved:false,deploymentEnabled:false};
 }finally{
  if(!child.stdin.writableEnded)child.stdin.end();
  await closed;
 }
}
