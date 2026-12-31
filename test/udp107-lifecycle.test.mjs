// No appliance, controller or DNS requests. Exercise the guest shell with
// a synthetic running state and a disposable GTM persistence fixture.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,writeFileSync,readFileSync,rmSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {hash} from '../lib/live-verify.mjs';
import {udpLifecycleFixture,udpLifecycleProgram,udpGuards} from './udp107-lifecycle.mjs';
import {routingScope,routingTarget} from './module106-grant.mjs';
import {listenerFixture,listenerVectors} from './listener107-survey.mjs';

const bash=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const step='udp-lifecycle';
const references=['asm,ltm','apm,ltm'].map((modules,i)=>({name:'F5BIGIP'+(i+1),modules,
 target:hash('192.0.2.'+(i+1)),boot:hash('boot'+i),saved:hash('saved'+i),running:hash('run'+i),
 config:hash('cfg'+i),point:hash('point'+i)}));
const trial=i=>({...references[i],disposableCopy:true,modules:'gtm,ltm',
 boot:hash('copy'+i),config:hash('disk'+i),point:hash('snapshot'+i),running:hash('live'+i)});
const script=udpLifecycleProgram(trial(0));
const fixture=udpLifecycleFixture();
const {commands,undo}=listenerVectors().find(v=>v.id==='wizard');
const read=name=>readFileSync(new URL(name,import.meta.url),'utf8').replaceAll('\r\n','\n');
test('only a fresh isolated GTM/LTM copy grant can exercise the exact one-command wizard proposal',()=>{
 for(const i of [0,1]){
  const ref=trial(i),side=String(i+1);
  const grant={scope:'workflow94',references,deploymentEnabled:false,disposableCopies:false,
   moduleTrial:ref,wizardFixture:routingScope(side,step,ref,fixture)};
  assert.equal(routingTarget(grant,side,step,fixture),ref);
  for(const other of ['listener-lifecycle','listener-survey','routing-restore','link-lifecycle'])
   assert.throws(()=>routingTarget(grant,side,other,fixture));
  assert.throws(()=>routingTarget(grant,side,step,listenerFixture()));
  for(const patch of [{disposableCopy:false},{modules:'gtm,lc,ltm'},{modules:'asm,ltm'},{boot:'x'},{command:'text'}]){
   assert.throws(()=>udpLifecycleProgram({...ref,...patch}));
   assert.throws(()=>routingTarget({...grant,moduleTrial:{...ref,...patch}},side,step,fixture));
  }
 }
 assert.equal(udpGuards.length,6);
 assert.ok(script.includes('commit_udp() (\n  (( $# == 1 ))')&&script.includes('guard_submission "$@" && send_line'));
 for(const [key,cmd] of [['vlan',udp107.vlan],['change',commands[1]],['remove',undo[0]],['unvlan',undo[1]]])
  assert.ok(script.includes(key+"='"+cmd+"'"));
 assert.doesNotMatch(script,/modify sys provision|save sys config|load sys config|commit_priority|^probe /m);
 assert.equal((script.match(/send_line 'submit cli transaction'/g)??[]).length,1);
});

import {udp107,udpInventory107} from './udp107-inventory.mjs';
assert.match(script,/stable\(\)\{\n unchanged && tmsh -q show sys mcp-state[^\n]*\n tmsh -q list cm device one-line/);
const projection=udpInventory107().split("/usr/bin/python -E -S -B -c '")[1].split("' \"$@\"")[0];
const gtm='#TMSH-VERSION: 17.5.1.6\n\ngtm global-settings general {\n    synchronization no\n}\n';
const vlan='net vlan Common/studio_client {\n    tag 71\n}\n';
const listing='gtm listener Common/studio_dns_udp {\n    address 192.0.2.53\n    ip-protocol udp\n    port domain\n'+
 '    profiles {\n        Common/dns { }\n        Common/udp { }\n    }\n    translate-address disabled\n'+
 '    translate-port disabled\n    vlans {\n        Common/studio_client\n    }\n    vlans-enabled\n}\n';
const generated=listing.replace('gtm listener','ltm virtual')
 .replace('address 192.0.2.53','destination Common/192.0.2.53:domain')
 .replace('    port domain',[
 '    creation-time 2026-12-30:00:01:02','    last-modified-time 2026-12-30:00:01:02',
 '    mask 255.255.255.255','    serverssl-use-sni disabled','    source 0.0.0.0/0','    vs-index 2'].join('\n'));
function project(view,mode,baseline,data){
 const result=spawnSync(process.platform==='win32'?'python':'python3',['-E','-S','-B','-c',projection,view,mode,hash(baseline)],
  {input:data,encoding:'utf8',windowsHide:true,timeout:7500});
 assert.ifError(result.error);
 assert.equal(result.stderr,'');
 return result.status;
}
test('only the exact UDP stanza can be removed from the retained inventory and GTM autosave',()=>{
 assert.equal(project('local','empty','',''),0);
 assert.equal(project('local','owned','',listing.replaceAll('Common/','')),0);
 assert.equal(project('root','empty',vlan,vlan),0);
 assert.equal(project('root','owned',vlan,vlan+listing+generated),0);
 for(const bad of ['',generated+generated,generated.replace('domain','https'),generated.replace('0.0.0.0/0','1.0.0.0/8'),
  generated.replace('serverssl-use-sni disabled','serverssl-use-sni enabled'),generated.replace('vs-index 2','vs-index 2 extra')])
  assert.notEqual(project('root','owned',vlan,vlan+listing+bad),0);
 assert.equal(project('saved','owned',gtm,gtm+listing.replaceAll('Common/','/Common/')),0);
 assert.equal(project('saved','empty',gtm,gtm),0);
 for(const bad of [listing+listing,listing.slice(0,-1),listing.replace('port domain','port 54'),
  listing.replace('address 192.0.2.53','address 192.0.2.54'),listing.replace('ip-protocol udp','ip-protocol tcp'),
  listing.replace('Common/udp','Common/tcp'),listing.replace('Common/udp','Common/dns'),
  listing.replace('Common/studio_client','Common/other'),listing.replace('translate-address disabled','translate-address enabled'),
  listing.replace('    translate-port disabled\n',''),listing.replace('vlans-enabled','vlans-disabled'),
  listing.replace('vlans-enabled','vlans-enabled extra'),listing.replace('Common/studio_dns_udp','Common/other'),
  listing+'ltm virtual Common/unexpected { }\n','\n'+listing])
  assert.notEqual(project('saved','owned',gtm,gtm+bad),0);
 assert.notEqual(project('root','owned',vlan,vlan.replace('71','72')+listing+generated),0);
 assert.notEqual(project('root','empty',vlan,vlan+listing),0);
});

const stubs=String.raw`
set -uo pipefail
exec 3<&0 </dev/null
printf '' > events
echo EMPTY > stage
echo original > file
sleep(){
 if [[ $fault = delayed && $1 = 2 && -f removed ]];then echo original >file;fi
 if [[ $fault = late && $1 = 15 && -f removed ]];then echo drift >file;fi
}
snapshot(){
 case "$(<stage)" in
  EMPTY) echo "$first" ;;
  BASE) echo "$base" ;;
  LIVE) echo "$live" ;;
 esac
}
unchanged(){ [[ "$expected" = "$(snapshot)" && ( "$fault" != drift || ! -f live ) ]]; }
listener_inputs(){ [[ "$fault" != occupied && "$(<stage)" = EMPTY ]]; }
udp_gtm(){
 case "$(<file)" in
  original) echo "$normal" ;;
  active) echo "$changed" ;;
  drift) echo "$other" ;;
 esac
}
udp_read(){
 case "$1" in
  local) [[ "$2" != owned || "$fault" != local ]] ;;
  root) [[ "$2" != owned || "$fault" != root ]] ;;
  saved) [[ "$3" = "$normal" && ( ! -f live || "$fault" != saved ) ]] ;;
  *) return 1 ;;
 esac
}
udp_address(){ [[ "$1" != owned || ( -f live && $fault != address ) ]]; }
udp_vlan(){ [[ "$fault" != vlan && "$(<stage)" != EMPTY ]]; }
interactive_check(){
 if [[ "$1" = "$vlan" && $# -gt 1 ]];then
  [[ $# = 2 && "$2" = "$unvlan" ]] || return 1
  if [[ $fault = fixture ]];then echo 'REJECTED 01020036:3';return;fi
 fi
 if [[ "$1" = 'create gtm listener /Common/studio_dns_udp address 192.0.2.53 port 53 ip-protocol udp profiles add { /Common/qa_missing { } /Common/udp { } } vlans add { /Common/studio_client } vlans-enabled' ]];then
  if [[ $fault = missing ]];then echo CLEAN;else echo 'REJECTED 01020036:3';fi
  return
 fi
 if [[ "$1" = "$remove" ]];then
  if [[ -f live ]];then
   if [[ $fault = inverse ]];then echo INCONCLUSIVE;else echo CLEAN;fi
  else return 1
  fi
  return
 fi
 if [[ "$1" = "$change" && $fault = validate ]];then echo FAILED;return;fi
 [[ "$1" = "$vlan" || "$1" = "$unvlan" || "$1" = "$change" ]] || return 1
 echo CLEAN
}
commit_udp(){
 local line=$1
 if [[ $fault = changed && $phase = CREATE ]];then line="$1 ";fi
 guard_submission "$line" || return 1
 echo "$phase" >>events
 case $phase in
  VLAN) [[ "$1" = "$vlan" ]] && echo BASE >stage ;;
  CREATE)
   [[ "$1" = "$change" ]] || return 1
   echo LIVE >stage; : >live
   if [[ $fault = unexpected_save ]];then echo active >file;fi
   if [[ $fault = uncertain ]];then return 1;fi ;;
  DELETE)
   [[ "$1" = "$remove" && -f live ]] || return 1
   echo BASE >stage; : >removed
   if [[ $fault = stuck ]];then echo drift >file;else echo original >file;fi ;;
  UNVLAN)
   [[ "$1" = "$unvlan" && -f removed ]] || return 1
   if [[ $fault != leftover ]];then echo EMPTY >stage;fi ;;
  *) return 1 ;;
 esac
 echo CLEAN
}
`;
function runShell(fault,status,expected){
 const cwd=mkdtempSync(join(tmpdir(),'udp107-model-'));
 try{
  const ltm=hash('ltm'),net=hash('net');
  const ref='17.5.1.6 0.0.25 nominal Standalone ';
  const values={fault,running:hash('start'),normal:hash('normal'),changed:hash('active'),other:hash('other'),
   first:ref+hash('start')+' '+ltm+' '+hash('net0'),
   base:ref+hash('base')+' '+ltm+' '+net,
   live:ref+hash('live')+' '+(fault==='ltm'?ltm:hash('generated'))+' '+net,
   change:udp107.change,remove:udp107.undo,vlan:udp107.vlan,unvlan:udp107.unvlan};
  const sequence=['VLAN','CREATE','DELETE','UNVLAN'].map(x=>'SUBMIT '+x).join('\n')+'\n';
  const input=Object.entries(values).map(([key,v])=>key+"='"+v+"'").join('\n')+
   '\nexpected=$first\n'+stubs+'\n'+read('udp107-lifecycle.sh').replace(/stable\(\)\{[\s\S]*?\n\}/,'stable(){ unchanged; }');
  // Keep the entire shell program off the Windows command line. Only
  // the private synthetic permit sequence travels on standard input.
  writeFileSync(join(cwd,'fixture.sh'),input,{flag:'wx',mode:0o600});
  const r=spawnSync(bash,['--noprofile','--norc','fixture.sh'],{cwd,encoding:'utf8',timeout:20000,windowsHide:true,
   input:fault==='permit'?sequence.replace('SUBMIT DELETE','SUBMIT CREATE'):sequence});
  assert.ifError(r.error);
  assert.equal(r.status,status,fault+' '+r.stdout+r.stderr);
  assert.equal(r.stderr,'');
  assert.deepEqual(readFileSync(join(cwd,'events'),'utf8').trim().split('\n').filter(Boolean),expected);
  if(status===0)assert.deepEqual(r.stdout.trim().split('\n'),['READY VLAN','BASELINE','MISSING REJECTED 01020036:3',
   'READY CREATE','READBACK','INVERSE_VALIDATED','READY DELETE','BASELINE_RESTORED','READY UNVLAN','RESTORED']);
  else assert.ok(!r.stdout.endsWith('\nRESTORED\n'));
 }finally{rmSync(cwd,{recursive:true,force:true})}
}
test('fixture, independent proposal and both separate inverses must restore their own baseline',{skip},()=>{
 assert.equal(spawnSync(bash,['-n'],{input:script,encoding:'utf8'}).status,0);
 for(const fault of ['clean','delayed'])runShell(fault,0,['VLAN','CREATE','DELETE','UNVLAN']);
});
test('wrong ownership, changed arguments, drift, stale permits and ambiguous writes stop the trial',{skip},()=>{
 for(const [fault,status,count] of [['occupied',102,0],['fixture',136,0],['vlan',106,1],['missing',118,1],['validate',108,1],
  ['changed',109,1],['uncertain',109,2],['ltm',110,2],['drift',120,2],['root',123,2],['saved',124,2],
  ['address',121,2],['local',122,2],['unexpected_save',124,2],['inverse',112,2],['permit',113,2],['stuck',114,3],['late',114,3],['leftover',117,4]])
  runShell(fault,status,['VLAN','CREATE','DELETE','UNVLAN'].slice(0,count));
});

// Verify the full controller framing without any SSH calls.
import {registerHooks} from 'node:module';
import {PassThrough,Writable} from 'node:stream';
import {EventEmitter} from 'node:events';
const target=new URL('udp107-lifecycle.mjs?synthetic',import.meta.url).href;
let run;
const mock={
 spawn(binary,argv){
  assert.equal(binary,'/usr/bin/ssh');
  assert.match(argv.at(-1),/^exec timeout -k 5 790 \/bin\/bash -c '/);
  run.started=true;
  const child=new EventEmitter();
  const stream=child.stdout=new PassThrough();
  const emit=()=>{
   while(run.queue.length){
    const event=run.queue.shift();
    stream.write(event+'\n');
    if(event.startsWith('READY '))break;
   }
  };
  stream.write('PTY 17.5.1.6 0.0.25 nominal Standalone '+[run.ref.running,hash('ltm'),hash('net')].join(' ')+'\n');
  emit();
  child.stdin=new Writable({write(data,_,cb){
   run.writes.push(data.toString().trim());
   if(run.queue.length)emit();
   cb();
  },final(cb){
   stream.end(run.trailing?'extra\n':'');
   setImmediate(()=>child.emit('close',run.exit??0));
   cb();
  }});
  return child;
 },
 stat(path){return {uid:9,dev:1,ino:path,mode:384,isSocket:()=>true}}
};
const mocks={
 'node:child_process':'export const {spawn}=globalThis.udpLifecycleMock',
 'node:fs':'export {readFileSync} from "node:fs";export const lstatSync=globalThis.udpLifecycleMock.stat,realpathSync=x=>x'
};
globalThis.udpLifecycleMock=mock;
const hooks=registerHooks({
 resolve(name,ctx,next){
  if(ctx.parentURL===target&&Object.hasOwn(mocks,name))return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent(mocks[name])};
  return next(name,ctx);
 },
 load(url,ctx,next){
  const out=next(url,ctx);
  return url===target?{...out,source:"const process={platform:'linux',getuid:()=>9};const console={error(){}};\n"+out.source}:out;
 }
});
const {udpLifecycle}=await import('./udp107-lifecycle.mjs?synthetic').finally(()=>{
 hooks.deregister();delete globalThis.udpLifecycleMock;
});
const guest=n=>['-T','-F','/dev/null','-S','/fixture/'+n,'-oBatchMode=yes','-oProxyCommand=false','--','root@192.0.2.'+n];
let round=0;
function execute(options={}){
 run={writes:[],guards:[],ref:{...trial(0),point:hash('test'+(++round))},
  queue:['READY VLAN','BASELINE','MISSING REJECTED 01020036:3','READY CREATE','READBACK','INVERSE_VALIDATED','READY DELETE','BASELINE_RESTORED','READY UNVLAN','RESTORED'],
  ...options};
 return udpLifecycle(guest(1),async action=>{
  run.guards.push(action);
  return action!==run.deny;
 },run.ref);
}
test('the isolated transport requires six ordered grants and exact VLAN and listener events',async()=>{
 const report=await execute();
 assert.deepEqual(run.guards,udpGuards);
 assert.deepEqual(run.writes,['SUBMIT VLAN','SUBMIT CREATE','SUBMIT DELETE','SUBMIT UNVLAN']);
 assert.equal(report.proposal,hash(commands[1]));
 assert.equal(report.inverse,hash(undo[0]));
 assert.equal(report.fixtureProposal,hash(udp107.vlan));
 assert.equal(report.fixtureInverse,hash(undo[1]));
 assert.equal(report.gtmSavedRestored,true);
 assert.equal(report.trafficVerified,false);
 assert.equal(report.productionApproved,false);
 assert.equal(report.deploymentEnabled,false);
 assert.doesNotMatch(JSON.stringify(report),/studio_client|192\.0\.2/);
 await assert.rejects(execute({ref:run.ref}));
 assert.ok(!run.started);
 for(const patch of [...udpGuards.map(deny=>({deny})),{trailing:true},{exit:114},
  {queue:['READY VLAN','BASELINE','MISSING CLEAN']},{queue:['READY VLAN','READY CREATE']}]){
  await assert.rejects(execute(patch));
  if(patch.deny)assert.ok(!run.writes.includes('SUBMIT '+patch.deny));
 }
});

test('the disposable fixture has exactly one VLAN with a valid tag and no attached interfaces',{skip},()=>{
 const code=udpInventory107().split('udp_read()')[0].split('udp_vlan(){')[1];
 assert.ok(code.endsWith('}\n'));
 const input=`set -o pipefail
timeout(){
 [[ "$*" = "-k 1 15 tmsh -q -c cd /; list net vlan recursive" ]] || return 1
 printf '%s\\n' "$listing"
}
udp_vlan(){${code}
listing='net vlan Common/studio_client {
    if-index 23
    tag 71
}'
udp_vlan || exit 1
listing='net vlan /Common/studio_client {
    interfaces none
    tag 71
}'
udp_vlan || exit 2
for extra in 'interfaces { 1.1 { } }' 'if-index a' 'tag 71' 'interfaces { listener }' 'failsafe enabled';do
 listing="net vlan Common/studio_client {
    tag 71
    $extra
}"
 if udp_vlan;then exit 3;fi
done
listing='net vlan Common/studio_client {
    tag 4095
}'
if udp_vlan;then exit 4;fi
listing='net vlan Common/studio_client {
    tag 71
}
net vlan Common/other {
    tag 1
}'
if udp_vlan;then exit 5;fi
exit 0
`;
 const result=spawnSync(bash,['--noprofile','--norc'],{input,windowsHide:true,timeout:10000,encoding:'utf8'});
 assert.ifError(result.error);
 assert.equal(result.status,0,result.stderr);
});
