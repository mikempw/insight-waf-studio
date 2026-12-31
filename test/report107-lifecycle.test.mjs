// No appliance, controller or mail requests. Exercise the guest shell with
// a synthetic running state and a disposable report scheduler fixture.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {mkdtempSync,readFileSync,rmSync,existsSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {hash} from '../lib/live-verify.mjs';
import {reportLifecycleFixture,reportLifecycleProgram,reportGuards} from './report107-lifecycle.mjs';
import {moduleScope,moduleTarget} from './module106-grant.mjs';
import {reportFixture,reportVectors} from './report107-survey.mjs';

const bash=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const step='report-lifecycle';
const references=['asm,ltm','apm,ltm'].map((modules,i)=>({name:'F5BIGIP'+(i+1),modules,
 target:hash('192.0.2.'+(i+1)),boot:hash('boot'+i),saved:hash('saved'+i),running:hash('run'+i),
 config:hash('cfg'+i),point:hash('point'+i)}));
const trial=i=>({...references[i],disposableCopy:true,modules:'afm,asm,avr,gtm,ltm',
 boot:hash('copy'+i),config:hash('disk'+i),point:hash('snapshot'+i),running:hash('live'+i)});
const script=reportLifecycleProgram(trial(0));
const fixture=reportLifecycleFixture();
import {reportInventory107} from './report107-inventory.mjs';
const [mail,create,change,restore,remove,unmail]=Object.fromEntries(reportVectors()).cleanup;
const read=name=>readFileSync(new URL(name,import.meta.url),'utf8').replaceAll('\r\n','\n');
test('only the isolated copy profile qualifies for this fixed six-step exercise',()=>{
 for(const i of [0,1]){
  const ref=trial(i),side=String(i+1);
  const grant={scope:'workflow94',references,deploymentEnabled:false,disposableCopies:false,
   moduleTrial:ref,wizardFixture:moduleScope(side,step,ref,fixture)};
  assert.equal(moduleTarget(grant,side,step,fixture),ref);
  for(const other of ['module-provision','module-survey','report-survey','link-lifecycle'])
   assert.throws(()=>moduleTarget(grant,side,other,fixture));
  assert.throws(()=>moduleTarget(grant,side,step,reportFixture()));
  for(const patch of [{disposableCopy:false},{modules:'gtm,lc,ltm'},{modules:'asm,ltm'},{boot:'x'},{command:'text'}]){
   assert.throws(()=>reportLifecycleProgram({...ref,...patch}));
   assert.throws(()=>moduleTarget({...grant,moduleTrial:{...ref,...patch}},side,step,fixture));
  }
 }

 assert.equal(reportGuards.length,8);
 assert.match(script,/commit_report\(\) \(\n  \(\( \$# == 1 \)\)/);
 assert.ok(script.includes('guard_submission "$@" && send_line'));
 for(const [key,cmd] of Object.entries({mail,create,change,restore,remove,unmail}))
  assert.ok(script.includes(key+"='"+cmd+"'"));
 assert.doesNotMatch(script,/modify sys provision|save sys config|load sys config|commit_priority|^probe /m);
 assert.equal((script.match(/send_line 'submit cli transaction'/g)??[]).length,1);
});

const projection=reportInventory107().split("/usr/bin/python -E -S -B -c '")[1].split("' \"$@\"")[0];
const root='sys provision ltm { }\n';
const smtp='sys smtp-server Common/mail {\n    from-address studio@example.invalid\n    smtp-server-host-name 127.0.0.1\n    smtp-server-port 65252\n}\n';
const initial=root+smtp;
const baseline=initial+'\0analytics http scheduled-report studio_http {\n'+
 '    predefined-report-name "Top blocked URLs"\n    first-time 2026-12-31:11:00:00\n    next-time 2026-12-31:12:00:00\n    frequency every-24-hours\n'+
 '    include-total enabled\n    email-addresses { review@example.invalid }\n    smtp-config mail\n}\n';
const changed=baseline.replace('every-24-hours','every-6-hours');
function project(mode,data,raw=data){
 const result=spawnSync(process.platform==='win32'?'python':'python3',['-E','-S','-B','-c',projection,
  mode,hash(root),hash(raw.split('\0')[0]),hash(mode==='EMPTY'?root:initial),hash(baseline.split('\0')[1]),'2026123111'],
  {input:data.includes('\0')?data:data+'\0',encoding:'utf8',windowsHide:true,timeout:7500});
 assert.ifError(result.error);
 assert.equal(result.stderr,'');
 return result.status;
}
test('no message sink, existing object, sibling drift, extra detail or changed time can be covered',()=>{
 for(const [mode,s] of Object.entries({EMPTY:root,MAIL:initial,REPORT:baseline,CHANGED:changed}))
  assert.equal(project(mode,s),0);
 for(const s of [initial,root+smtp+smtp,root+'\n',baseline])assert.notEqual(project('EMPTY',s),0);
 for(const s of [baseline+smtp,baseline+baseline,baseline.replace('Common/mail','Common/other'),
  baseline.replace('65252','25'),baseline.replace('127.0.0.1','192.0.2.1'),baseline.replace('review@','user@'),
  baseline.replace('enabled','disabled'),baseline.replace('include-total','    something unknown\n    include-total'),
  baseline.replace('URLs','URLs; bad'),baseline.replace('first-time','frequency every-24-hours\n    first-time'),
  baseline.replace('12:00:00','13:00:00'),baseline.replace('11:00:00','10:59:59'),baseline.replace('studio_http','other'),baseline.slice(0,-1),baseline.replace('24-hours','6-hours')])
   assert.notEqual(project('REPORT',s),0);
 assert.notEqual(project('CHANGED',changed.replace('11:00','12:00')),0);
 assert.notEqual(project('CHANGED',changed,root),0);
});

const stub=String.raw`
set -uo pipefail
exec 3<&0 </dev/null
date(){
 case $1 in
  +%Y%m%d%H) echo 2026123100 ;;
  +%M) if [[ "$fault" = late ]];then echo 32;else echo 08;fi ;;
  +%Y%m%d%H%M) echo 202612310008 ;;
  *) return 1 ;;
 esac
}
echo EMPTY > stage
printf '' > steps
running=__RUNNING__
original_gtm=__SAVED__
mail=mail
create=create
change=change
restore=restore
remove=remove
unmail=unmail
snapshot(){
 local value
 case "$(<stage)" in
  EMPTY) value=$running ;;
  MAIL) value=__MAIL__ ;;
  REPORT|CHANGED) value=__MAIL__ ;;
  *) return 1 ;;
 esac
 echo "17.5.1.6 0.0.25 nominal Standalone $value __LTM__ __NET__"
}
first=$(snapshot)
expected=$first
sleep(){ if [[ "$1" = 15 && "$fault" = retained ]];then echo MAIL > stage;fi; }
gtm_bytes(){ if [[ "$fault" = gtm && "$(<stage)" = REPORT ]];then echo wrong;else echo "$original_gtm";fi; }
unchanged(){ [[ "$(snapshot)" = "$expected" && ( "$fault" != saved || "$(<stage)" != CHANGED ) ]]; }
report_digest(){ echo __REPORT__; }
report_inventory(){ [[ "$1" = "$(<stage)" && ( "$fault" != drift || "$1" != CHANGED ) ]]; }
report_closed(){ [[ "$fault" != listening ]]; }
clean_report(){ [[ "$(<stage)" = EMPTY ]]; }
interactive_check(){
 case "$(<stage)-$*" in
  EMPTY-create) [[ "$fault" != missing ]] && { echo "REJECTED 01020036:3";return; } ;;
  REPORT-create) [[ "$fault" != duplicate ]] && { echo "REJECTED 01020066:3";return; } ;;
  CHANGED-restore) [[ "$fault" = inverse ]] && { echo INCONCLUSIVE;return; } ;;
  "EMPTY-mail create change restore remove unmail") [[ "$fault" = cleanup ]] && { echo SUBMIT_FAILURE;return; } ;;
 esac
 echo CLEAN
}
commit_report(){
 [[ $# = 1 ]] && guard_submission "$@" || return 1
 case "$(<stage)-$1" in
  EMPTY-mail) echo MAIL > stage ;;
  MAIL-create) echo REPORT > stage ;;
  REPORT-change) echo CHANGED > stage ;;
  CHANGED-restore) [[ "$fault" = restore ]] || echo REPORT > stage ;;
  REPORT-remove) echo MAIL > stage ;;
  MAIL-unmail) echo EMPTY > stage ;;
  *) return 1 ;;
 esac
 echo "$phase" >> steps
 [[ "$fault" != uncertain || "$phase" != CREATE ]] || return 1
 echo CLEAN
}
`.replace(/__(\w+)__/g,(_,name)=>hash(name));
const testBody=read('report107-lifecycle.sh').replace(/  tmsh -q show sys mcp-state .*\n  tmsh -q list cm device one-line .* \|\| return 1/,'  true || return 1');
function shellCase(fault,status,count){
 const dir=mkdtempSync(join(tmpdir(),'test-report-lifecycle-'));
 try{
  const phases=reportGuards.slice(1,-1);
  const permits=phases.map(x=>'SUBMIT '+x).join('\n')+'\n';
  const r=spawnSync(bash,['--noprofile','--norc','-c',stub+testBody],{cwd:dir,
    env:{...process.env,fault},input:fault==='permit'?permits.replace('SUBMIT CHANGE','SUBMIT wrong'):permits,
    timeout:45000,encoding:'utf8',windowsHide:true});
  assert.ifError(r.error);
  assert.equal(r.status,status,fault+': '+r.stderr+' '+r.stdout);
  assert.equal(readFileSync(join(dir,'steps'),'utf8'),phases.slice(0,count).map(x=>x+'\n').join(''));
 }finally{rmSync(dir,{recursive:true,force:true});}
}
test('shell enforces the scheduler boundary, pinned inverse and saved restoration on both sides of the rollback',{skip},()=>{
 const result=spawnSync(bash,['--noprofile','--norc','-n'],{input:script,encoding:'utf8',windowsHide:true});
 assert.ifError(result.error);
 assert.equal(result.status,0,result.stderr);
 assert.ok(!testBody.includes('tmsh'));
 for(const item of [['none',0,6],['late',102,0],['listening',103,0],['missing',104,0],['cleanup',107,0],
  ['uncertain',112,2],['gtm',115,2],['duplicate',116,2],['permit',118,2],['drift',120,3],
  ['saved',120,3],['inverse',121,3],['restore',123,4],['retained',127,6]])
   shellCase(...item);
});

test('guard refuses listener sockets on either family, including wildcard binds and malformed listings',{skip},()=>{
 const code=reportInventory107().split('report_inventory(){')[0].replace('/proc/net/tcp /proc/net/tcp6','ipv4 ipv6');
 assert.doesNotMatch(code,/\/proc\//);
 const input=code+`
headrow='sl local_address rem_address st tx_queue rx_queue'
echo "$headrow" > ipv4
echo "$headrow" > ipv6
report_closed || exit 1
echo '0: 0100007F:0001 00000000:0000 0A 0 0 0 0 0 0' >> ipv4
report_closed || exit 2
echo '0: 00000000:FEE4 00000000:0000 0A 0 0 0 0 0 0' >> ipv4
if report_closed;then exit 3;fi
echo "$headrow" > ipv4
echo '0: 00000000000000000000000000000000:fee4 00000000:0000 0A 0 0 0 0 0 0' >> ipv6
if report_closed;then exit 4;fi
echo unknown > ipv6
if report_closed;then exit 5;fi
exit 0
`;
 const dir=mkdtempSync(join(tmpdir(),'test-report-ports-'));
 try{
  const r=spawnSync(bash,['--noprofile','--norc'],{cwd:dir,input,encoding:'utf8',windowsHide:true,timeout:12000});
  assert.ifError(r.error);
  assert.equal(r.status,0,r.stderr);
 }finally{rmSync(dir,{recursive:true,force:true});}
});

// Verify the full controller framing without any SSH calls.
import {registerHooks} from 'node:module';
import {PassThrough,Writable} from 'node:stream';
import {EventEmitter} from 'node:events';
const target=new URL('report107-lifecycle.mjs?synthetic',import.meta.url).href;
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
 'node:child_process':'export const {spawn}=globalThis.reportLifecycleMock',
 'node:fs':'export {readFileSync} from "node:fs";export const lstatSync=globalThis.reportLifecycleMock.stat,realpathSync=x=>x'
};
globalThis.reportLifecycleMock=mock;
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
const {reportLifecycle}=await import('./report107-lifecycle.mjs?synthetic').finally(()=>{
 hooks.deregister();delete globalThis.reportLifecycleMock;
});
const guest=n=>['-T','-F','/dev/null','-S','/fixture/'+n,'-oBatchMode=yes','-oProxyCommand=false','--','root@192.0.2.'+n];
let round=0;
function execute(options={}){
 run={writes:[],guards:[],ref:{...trial(0),point:hash('test'+(++round))},
  queue:['MISSING REJECTED 01020036:3','READY MAIL','MAIL_VALIDATED','READY CREATE','DUPLICATE REJECTED 01020066:3',
   'BASELINE','READY CHANGE','READBACK','INVERSE_VALIDATED','READY RESTORE','BASELINE_RESTORED',
   'READY DELETE','MAIL_RESTORED','READY UNMAIL','RESTORED'],...options};
 return reportLifecycle(guest(1),async action=>{
  run.guards.push(action);
  return action!==run.deny;
 },run.ref);
}
test('the guarded PTY requires a distinct grant for every submit and both rejections',async()=>{
 const report=await execute();
 assert.deepEqual(run.guards,reportGuards);
 assert.deepEqual(run.writes,reportGuards.slice(1,-1).map(x=>'SUBMIT '+x));
 assert.equal(report.proposal,hash(change));
 assert.equal(report.inverse,hash(restore));
 assert.equal(report.fixtureProposal,hash([mail,create].join('\n')));
 assert.equal(report.fixtureInverse,hash([remove,unmail].join('\n')));
 assert.equal(report.gtmSavedRestored,true);
 assert.equal(report.trafficVerified,false);
 assert.equal(report.deliveryVerified,false);
 assert.equal(report.productionApproved,false);
 assert.equal(report.deploymentEnabled,false);
 assert.doesNotMatch(JSON.stringify(report),/studio_http|127\.0\.0|@example/);
 await assert.rejects(execute({ref:run.ref}));
 assert.ok(!run.started);
 for(const patch of [...reportGuards.map(deny=>({deny})),{trailing:true},{exit:115},
  {queue:['MISSING CLEAN']},{queue:['MISSING REJECTED 01020036:3','READY MAIL','READY CREATE']}]) {
  await assert.rejects(execute(patch));
  if(patch.deny)assert.ok(!run.writes.includes('SUBMIT '+patch.deny));
 }
});
