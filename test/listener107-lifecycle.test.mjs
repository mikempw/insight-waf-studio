// No appliance, controller or DNS requests. Exercise the guest shell with
// a synthetic running state and a disposable GTM persistence fixture.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,readFileSync,rmSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {hash} from '../lib/live-verify.mjs';
import {listenerLifecycleFixture,listenerLifecycleProgram,listenerGuards} from './listener107-lifecycle.mjs';
import {routingScope,routingTarget} from './module106-grant.mjs';
import {listenerFixture,listenerVectors} from './listener107-survey.mjs';

const bash=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const step='listener-lifecycle';
const references=['asm,ltm','apm,ltm'].map((modules,i)=>({name:'F5BIGIP'+(i+1),modules,
 target:hash('192.0.2.'+(i+1)),boot:hash('boot'+i),saved:hash('saved'+i),running:hash('run'+i),
 config:hash('cfg'+i),point:hash('point'+i)}));
const trial=i=>({...references[i],disposableCopy:true,modules:'gtm,ltm',
 boot:hash('copy'+i),config:hash('disk'+i),point:hash('snapshot'+i),running:hash('live'+i)});
const script=listenerLifecycleProgram(trial(0));
const fixture=listenerLifecycleFixture();
const {commands,undo}=listenerVectors().at(-1);
const read=name=>readFileSync(new URL(name,import.meta.url),'utf8').replaceAll('\r\n','\n');
test('only a fresh isolated GTM/LTM copy grant can submit the exact surveyed pairs',()=>{
 for(const i of [0,1]){
  const ref=trial(i),side=String(i+1);
  const grant={scope:'workflow94',references,deploymentEnabled:false,disposableCopies:false,
   moduleTrial:ref,wizardFixture:routingScope(side,step,ref,fixture)};
  assert.equal(routingTarget(grant,side,step,fixture),ref);
  for(const other of ['listener-survey','routing-restore','link-lifecycle'])
   assert.throws(()=>routingTarget(grant,side,other,fixture));
  assert.throws(()=>routingTarget(grant,side,step,listenerFixture()));
  for(const patch of [{disposableCopy:false},{modules:'gtm,lc,ltm'},{modules:'asm,ltm'},{boot:'x'},{command:'text'}]){
   assert.throws(()=>listenerLifecycleProgram({...ref,...patch}));
   assert.throws(()=>routingTarget({...grant,moduleTrial:{...ref,...patch}},side,step,fixture));
  }
 }
 assert.equal(listenerGuards.length,14);
 assert.ok(script.includes('commit_dns() (\n  (( $# == 2 ))')&&script.includes('guard_submission "$@" && send_line'));
 assert.ok(script.includes("forward=("+commands.map(c=>"'"+c+"'").join(' ')+")"));
 assert.ok(script.includes("undo=("+undo.map(c=>"'"+c+"'").join(' ')+")"));
 assert.match(script,/guard_snapshot && link_read levels empty &&/);
 assert.doesNotMatch(script,/modify sys provision|save sys config|load sys config|commit_priority|^probe /m);
 assert.equal((script.match(/send_line 'submit cli transaction'/g)??[]).length,1);
});

const stubs=String.raw`
set -o pipefail
exec 3<&0 </dev/null
first='17.5.1.6 0.0.25 nominal Standalone EMPTY'
expected=$first
echo EMPTY >state
echo original >gtm
touch events
link_checkpoint=initial
link_saved(){ printf initial; }
sleep(){
 echo "WAIT $1" >>events
 if [[ $1 = 15 && $fault = drift && -f done ]];then echo changed >gtm;fi
 if [[ $1 = 3 && $fault = delayed ]];then echo original >gtm;fi
}
snapshot(){ echo "17.5.1.6 0.0.25 nominal Standalone $(<state)"; }
unchanged(){ [[ "$expected" = "$(snapshot)" ]] && [[ "$fault" != readiness || ! -f live ]]; }
listener_inputs(){ [[ $(<state) = EMPTY && "$fault" != occupied ]]; }
timeout(){
 [[ "$1 $2 $3 $4" = '-k 1 15 tmsh' ]] || return 1
 shift 4
 tmsh "$@"
}
tmsh(){
 case "$*" in
  '-q show sys mcp-state') echo full-config-load-succeed ;;
  '-q list cm device one-line') echo 'cm device example { }' ;;
  '-q -c cd /Common; list net vlan; list net self')
   if [[ $fault = vlan ]];then return 1;fi
   printf 'net vlan qa_client {\n    interfaces {\n        1.1 { }\n    }\n}\nnet self qa_front {\n    address 198.18.77.1/29\n    vlan qa_client\n}\n' ;;
  '-q -c cd /Common; list gtm pool a; list gtm wideip a') [[ $(<state) = NET ]] ;;
  '-q -c cd /Common; list gtm pool a')
   printf 'gtm pool a qa_dnspool { fallback-ip 198.18.77.3 load-balancing-mode fallback-ip }\n' ;;
  '-q -c cd /Common; list gtm wideip a')
   if [[ $fault = wide ]];then return 1;fi
   printf 'gtm wideip a qa.example.invalid { pools { qa_dnspool { order 0 } } }\n' ;;
  '-q -c cd /Common; list gtm listener')
   [[ $(<state) = LIVE ]] || return 0
   for proto in udp tcp;do
    name=$proto
    if [[ $fault = duplicate ]];then name=udp;fi
    echo "gtm listener qa_dns_$name {"
    if [[ $fault = address ]];then echo '    address 198.18.77.7';else echo '    address 198.18.77.6';fi
    echo "    ip-protocol $proto"
    echo "    port domain"
    echo "    profiles {"
    echo "        dns { }"
    echo "        $proto { }"
    echo "    }"
    echo "    mask 255.255.255.255"
    if [[ $fault = translation ]];then echo '    translate-address enabled';else echo '    translate-address disabled';fi
    if [[ $fault != omitted ]];then echo '    translate-port disabled';fi
    if [[ $fault = repeated ]];then echo '    translate-port disabled';fi
    echo "    vlans {"
    echo "        qa_client"
    echo "    }"
    if [[ $fault != disabled ]];then echo "    vlans-enabled";fi
    echo "}"
   done ;;
   *) return 1 ;;
 esac
}
interactive_check(){
 echo "VALIDATE $(<state) $#" >>events
 if [[ $fault = inverse && $(<state) = LIVE ]];then echo SUBMIT_FAILURE;else echo CLEAN;fi
}
commit_dns(){
 [[ $# = 2 ]] || return 1
 if [[ $fault = wrong && $action = LISTEN ]];then guard_submission "$2" "$1" || return 1;fi
 guard_submission "$@" || return 1
 echo "$action" >>events
 case "$action" in
  NETWORK) echo NET >state ;;
  FALLBACK) echo POOL >state;echo autosaved >gtm ;;
  LISTEN) echo LIVE >state;touch live ;;
  UNLISTEN) echo POOL >state ;;
  UNFALLBACK)
   echo NET >state
   if [[ $fault != persist && $fault != delayed ]];then echo original >gtm;fi ;;
  UNNETWORK) echo EMPTY >state;touch done ;;
  *) return 1 ;;
 esac
 if [[ $fault = ambiguous && $action = LISTEN ]];then return 1;fi
 echo CLEAN
}
`;
function runShell(fault,status){
 const dir=mkdtempSync(join(tmpdir(),'listener107-'));
 try{
  const fragment=script.slice(script.indexOf('\nforward=(')).replaceAll('/config/bigip_gtm.conf','gtm');
  assert.ok(fragment.startsWith('\nforward=(')&&!fragment.includes('/config/'));
  const body='fault='+fault+'\n'+stubs+'\n'+read('../lib/gtm-inventory106.sh')+fragment;
  const replies=['PASSED BEFORE','SUBMIT NETWORK','SUBMIT FALLBACK','SUBMIT LISTEN',
   fault==='traffic'?'FAILED ACTIVE':'PASSED ACTIVE',fault==='reservation'?'NO':'SUBMIT UNLISTEN',
   'SUBMIT UNFALLBACK','SUBMIT UNNETWORK','PASSED AFTER'];
  const result=spawnSync(bash,['--noprofile','--norc'],{cwd:dir,
   input:body.replace('exec 3<&0 </dev/null','exec 3<<END\n'+replies.join('\n')+'\nEND'),
   windowsHide:true,timeout:25000,encoding:'utf8'});
  assert.ifError(result.error);
  assert.equal(result.status,status,fault+' '+result.stdout+' '+result.stderr);
  const events=readFileSync(join(dir,'events'),'utf8').trim().split('\n');
  assert.equal(result.stdout.includes('RESTORED'),status===0);
  if([0,122,124].includes(status)){
   assert.ok(events.includes('VALIDATE LIVE 2'));
   assert.deepEqual(events.filter(x=>!x.startsWith('WAIT')&&!x.startsWith('VALIDATE')),
    ['NETWORK','FALLBACK','LISTEN','UNLISTEN','UNFALLBACK','UNNETWORK']);
   assert.equal(readFileSync(join(dir,'state'),'utf8').trim(),'EMPTY');
  }else assert.ok(!events.includes('UNLISTEN'));
  if(!status)assert.equal(events.filter(line=>line==='WAIT 15').length,2);
 }finally{rmSync(dir,{recursive:true,force:true})}
}
test('GTM autosave may move during the trial but must settle to exact original bytes after deletion',{skip},()=>{
 assert.equal(spawnSync(bash,['-n'],{input:script,encoding:'utf8'}).status,0);
 for(const [fault,status] of [['clean',0],['delayed',0],['persist',122],['drift',122],['traffic',124]])runShell(fault,status);
});
test('bad inventory, swapped bytes, unconfirmed writes, lost reservations and rejected inverses block the trial',{skip},()=>{
 for(const [fault,status] of [['occupied',101],['vlan',107],['wide',110],['wrong',113],['ambiguous',113],
  ['address',114],['translation',114],['omitted',114],['repeated',114],['duplicate',114],['disabled',114],['readiness',114],['inverse',115],['reservation',117]])runShell(fault,status);
});

// Verify the full controller framing without any SSH calls.
import {registerHooks} from 'node:module';
import {PassThrough,Writable} from 'node:stream';
import {EventEmitter} from 'node:events';
const target=new URL('listener107-lifecycle.mjs?synthetic',import.meta.url).href;
let run;
const mock={
 spawn(binary,argv){
  assert.equal(binary,'/usr/bin/ssh');
  assert.match(argv.at(-1),/^exec timeout -k 5 790 \/bin\/bash -c '/);
  run.started=true;
  const child=new EventEmitter();
  const stream=child.stdout=new PassThrough();
  const emit=()=>stream.write(run.queue.shift()+'\n');
  stream.write('PTY 17.5.1.6 0.0.25 nominal Standalone '+[run.ref.running,hash('ltm'),hash('net')].join(' ')+'\n');
  emit();
  child.stdin=new Writable({write(data,_,cb){
   run.writes.push(data.toString().trim());
   if(run.queue.length)emit();
   cb();
  },final(cb){
   stream.end('RESTORED\n'+(run.trailing?'extra\n':''));
   setImmediate(()=>child.emit('close',run.exit??0));
   cb();
  }});
  return child;
 },
 async listenerSamples(client,phase){
  assert.deepEqual(client,guest(3));
  run.probes.push(phase);
  if(run.dns===phase)throw Error('synthetic DNS failure');
  return phase==='ACTIVE'?'A'.repeat(16):'SILENT';
 },
 stat(path){return {uid:9,dev:1,ino:path,mode:384,isSocket:()=>true}}
};
const mocks={
 'node:child_process':'export const {spawn}=globalThis.listenerLifecycleMock',
 'node:fs':'export {readFileSync} from "node:fs";export const lstatSync=globalThis.listenerLifecycleMock.stat,realpathSync=x=>x',
 './listener107-dns.mjs':'export const {listenerSamples}=globalThis.listenerLifecycleMock'
};
globalThis.listenerLifecycleMock=mock;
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
const {listenerLifecycle}=await import('./listener107-lifecycle.mjs?synthetic').finally(()=>{
 hooks.deregister();delete globalThis.listenerLifecycleMock;
});
const guest=n=>['-T','-F','/dev/null','-S','/fixture/'+n,'-oBatchMode=yes','-oProxyCommand=false','--','root@192.0.2.'+n];
let round=0;
function execute(options={}){
 run={writes:[],probes:[],guards:[],ref:{...trial(0),point:hash('test'+(++round))},
  queue:['DNS BEFORE','READY NETWORK','READY FALLBACK','READY LISTEN','DNS ACTIVE','READY UNLISTEN','READY UNFALLBACK','READY UNNETWORK','DNS AFTER'],
  ...options};
 return listenerLifecycle(guest(1),run.observer??guest(3),async action=>{
  run.guards.push(action);
  return action!==run.deny;
 },run.ref);
}
test('framed controller requires 14 current guards and both DNS transports, replay and cross-target calls fail',async()=>{
 const report=await execute();
 assert.deepEqual(run.guards,listenerGuards);
 assert.deepEqual(run.probes,['BEFORE','ACTIVE','AFTER']);
 assert.deepEqual(run.writes,['PASSED BEFORE','SUBMIT NETWORK','SUBMIT FALLBACK','SUBMIT LISTEN','PASSED ACTIVE',
  'SUBMIT UNLISTEN','SUBMIT UNFALLBACK','SUBMIT UNNETWORK','PASSED AFTER']);
 assert.equal(report.proposal,hash(commands.join('\n')));
 assert.equal(report.inverse,hash(undo.join('\n')));
 assert.equal(report.gtmSavedRestored,true);
 assert.equal(report.productionApproved,false);
 assert.equal(report.deploymentEnabled,false);
 assert.doesNotMatch(JSON.stringify(report),/qa_|fixture|192\.0\.2/);
 await assert.rejects(execute({ref:run.ref}));
 assert.ok(!run.started);
 await assert.rejects(execute({observer:guest(1)}));
 assert.ok(!run.started);
 for(const patch of [{deny:'BEGIN'},{deny:'LISTEN'},{deny:'UNLISTEN'},{deny:'RESTORED'},{dns:'BEFORE'},{dns:'AFTER'},
  {trailing:true},{exit:122},{queue:['DNS BEFORE','READY LISTEN']}]){
  await assert.rejects(execute(patch));
  if(patch.deny)assert.ok(!run.writes.includes('SUBMIT '+patch.deny));
 }
 await assert.rejects(execute({dns:'ACTIVE'}));
 assert.ok(run.writes.includes('FAILED ACTIVE')&&run.writes.includes('SUBMIT UNNETWORK'));
});
