// Synthetic journal and PTY checks only. No live sockets or device access.
import test from 'node:test';
import assert from 'node:assert/strict';
import {registerHooks} from 'node:module';
import {spawnSync} from 'node:child_process';
import {existsSync} from 'node:fs';
import {EventEmitter} from 'node:events';
import {PassThrough,Writable} from 'node:stream';
import {hash} from '../lib/live-verify.mjs';
import {moduleTarget,moduleScope} from './module106-grant.mjs';
const routingProfile='afm,asm,avr,gtm,ltm';
import {reportProgram,reportVectors,reportFixture} from './report107-survey.mjs';
import {comparisonFor} from '../public/task-comparison.mjs';

const step='report-survey';
const references=['asm,ltm','apm,ltm'].map((modules,i)=>({name:'F5BIGIP'+(i+1),modules,
 target:hash('192.0.2.'+(i+1)),boot:hash('boot'+i),saved:hash('saved'+i),running:hash('run'+i),
 config:hash('cfg'+i),point:hash('point'+i)}));
const trial=i=>({...references[i],disposableCopy:true,modules:routingProfile,
 boot:hash('copy'+i),config:hash('disk'+i),point:hash('snapshot'+i),running:hash('live'+i)});
const vectors=reportVectors(),script=reportProgram(trial(0));
const messages=vectors.map(([id])=>id);
const bash=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/bin/bash';
test('each generation requires its own disposable copy reference and reporting-only grant',()=>{
 for(const [i,original] of references.entries()){
  const ref=trial(i),side=String(i+1);
  const grant={scope:'workflow94',deploymentEnabled:false,disposableCopies:false,references,
   moduleTrial:ref,wizardFixture:moduleScope(side,step,ref,reportFixture())};
  assert.deepEqual(moduleTarget(grant,side,step,reportFixture()),ref);
  for(const other of ['module-provision','module-survey'])assert.throws(()=>moduleTarget(grant,side,other,reportFixture()));
  assert.throws(()=>moduleTarget(grant,side,step,hash('other')));
  for(const patch of [{disposableCopy:false},{modules:original.modules},{boot:original.boot},{target:references[1-i].target},
   {point:original.point},{config:original.config},{modules:'gtm,ltm'},{modules:'avr,ltm'}])
   assert.throws(()=>moduleTarget({...grant,moduleTrial:{...ref,...patch}},side,step,reportFixture()));
  assert.throws(()=>reportProgram(original));
  assert.throws(()=>reportProgram({...ref,modules:'gtm,ltm'}));
  assert.throws(()=>reportProgram({...ref,command:'unknown'}));
  assert.throws(()=>reportProgram(ref,'command'));
 }
});
test('the exact wizard before and after stay separate from standalone SMTP, prerequisite, duplicate and cleanup controls',()=>{
 const {before,after}=comparisonFor('avr','Reporting settings').example;
 const cases=Object.fromEntries(vectors);
 const [mail,generate]=cases.baseline;
 assert.ok(before.includeTotal&&after.includeTotal&&before.smtp===after.smtp);
 assert.equal(mail,'create sys smtp-server '+before.smtp+' smtp-server-host-name 127.0.0.1 smtp-server-port 65252 from-address studio@example.invalid');
 assert.ok(generate.endsWith('smtp-config '+before.smtp));
 assert.ok(generate.includes('frequency '+before.frequency+' include-total enabled'));
 assert.deepEqual(cases['missing-mail'],[generate]);
 assert.deepEqual(cases.duplicate,[mail,generate,generate]);
 const key='analytics http scheduled-report /Common/studio_http';
 assert.deepEqual(cases.change,[mail,generate,'modify '+key+' frequency '+after.frequency]);
 assert.deepEqual(cases.restore,[...cases.change,'modify '+key+' frequency '+before.frequency]);
 assert.deepEqual(cases.cleanup,[...cases.restore,'delete '+key,'delete sys smtp-server '+before.smtp]);
 assert.doesNotMatch(script,/submit cli transaction(?! validate-only)|save sys config|load sys config|modify sys provision|\b(password|username)\b/);
 assert.match(script,/list sys smtp-server; list analytics http scheduled-report/);
 assert.match(script,/snapshot_gtm.*original_gtm/);
 assert.equal((script.match(/^probe /gm)??[]).length,8);
 const bad=reportVectors();bad[0][1][0]='wrong';assert.equal(reportVectors()[0][1][0],mail);
 assert.throws(()=>reportVectors(bad));
});
test('generated guest syntax and every probe require the same clean report inventory and saved state',
 {skip:!existsSync(bash)&&'Requires Bash'},()=>{
 const r=spawnSync(bash,['--noprofile','--norc','-n'],{input:script,encoding:'utf8',windowsHide:true});
 assert.ifError(r.error);
 assert.equal(r.status,0,r.stderr);
 const part=script.slice(script.indexOf('original_gtm=$(gtm_bytes)'));
 assert.ok(part.startsWith('original_gtm='));
 assert.doesNotMatch(part,/submit cli transaction|\/bin\/script|\/config\//);
 const stub=`
set -o pipefail
exec 3<&0 </dev/null
gtm_bytes(){ if [[ $fault = saved && $calls = 1 ]];then echo $other;else echo $base;fi; }
unchanged(){ [[ $fault != changed ]]; }
tmsh(){
 case "$*" in
  '-q show sys mcp-state') echo full-config-load-succeed ;;
  '-q list cm device one-line') echo 'cm device example { }' ;;
  '-q -c cd /Common; list sys smtp-server; list analytics http scheduled-report')
   if [[ $fault = collision ]];then echo 'sys smtp-server mail { }';fi ;;
  *) return 1 ;;
 esac
}
interactive_check(){ echo CLEAN; }
`;
 for(const fault of ['collision','changed','wrong','clean','saved']){
  const input=messages.map(id=>'CHECK '+id).join('\n')+'\n';
  const code='fault='+fault+'\nbase='+hash('a')+'\nother='+hash('b')+'\ncalls=0\n'+stub+
   part.replace('result=$(interactive_check','calls=1\n result=$(interactive_check');
  const run=spawnSync(bash,['--noprofile','--norc','-c',code],{input:fault==='wrong'?'CHECK different\n':input,
   windowsHide:true,encoding:'utf8',timeout:30000});
  assert.ifError(run.error);
  if(fault==='clean'){
   assert.equal(run.status,0,run.stderr);
   assert.deepEqual(run.stdout.trim().split('\n'),[...messages.map(id=>id+'|CLEAN'),'UNCHANGED']);
  }else{
   assert.notEqual(run.status,0);
   assert.equal(run.stdout,'');
  }
 }
});
test('mock PTY discards partial batches and reports the 1-based stage without forwarding the parser text',
 {skip:!existsSync(bash)&&'Requires Bash'},()=>{
 const probe=script.slice(script.indexOf('interactive_check()'),script.indexOf('# This diagnostic'))
  .replace(/coproc LAB \{ [^\n]+/,'coproc LAB { mock_pty; }');
 assert.doesNotMatch(probe,/\/bin\/script|tmsh -q|submit cli transaction(?! validate-only)/);
 const mock=String.raw`
sleep(){ :; }
mock_pty(){
 local p='tester@(ve)(cfg-sync Standalone)(Active)(/Common)(tmos)' count=0 queued=0 msg cmd reply
 printf '%s# ' "$p"
 while IFS= read -r cmd; do
  printf '%s\r\n' "$cmd"
  msg=''
  case "$cmd" in
   'create cli transaction') ;;
   'create sys smtp-server '*|'create analytics http scheduled-report '*)
    (( ++count ))
    if (( count == fault ));then msg='Syntax Error: unexpected private text'
    else msg=$'Command added to the current transaction\r\n';queued=1;fi ;;
   'submit cli transaction validate-only')
    (( count==2 && fault>2 )) || return 1
    if (( fault==3 ));then msg='01020036:3: missing test object';fi ;;
   'delete cli transaction')
    if (( queued ));then
     printf 'Batch mode transaction is not empty, it will be lost, delete it? (y/n) '
     IFS= read -r -N 1 reply && [[ "$reply" = y ]] || return 1
     printf 'y\r\n'
    fi
    printf '%s# ' "$p";continue ;;
   quit) return 0 ;;
   *) return 1 ;;
  esac
  printf '%s[batch mode]%s# ' "$msg" "$p"
 done
 return 1
}
`;
 const args=Object.fromEntries(vectors).baseline.map(cmd=>"'"+cmd+"'").join(' ');
 const body=mock+probe+'\nfor fault in 1 2 3 4;do interactive_check '+args+' || exit 1;done\n';
 const run=spawnSync(bash,['--noprofile','--norc'],{input:body,encoding:'utf8',timeout:20000,windowsHide:true});
 assert.equal(run.status,0,run.stderr);
 assert.deepEqual(run.stdout.trim().split(/\r?\n/),['STAGE_SYNTAX_UNEXPECTED@1','STAGE_SYNTAX_UNEXPECTED@2','REJECTED 01020036:3','CLEAN']);
});

let state;
function openGuest(){
 state.opened++;
 const child=new EventEmitter();
 child.stdout=new PassThrough();
 child.stdin=new Writable({write(chunk,_,done){
  const id=chunk.toString().trim().slice(6);
  state.writes.push(id);
  const result=id==='missing-mail'?'REJECTED 01020036:3':id==='change'?'STAGE_SYNTAX_UNEXPECTED@3':'CLEAN';
  child.stdout.write((state.reply??id+'|'+result)+'\n');
  done();
 },final(done){
  child.stdout.end(state.trailer??'UNCHANGED\n');
  setImmediate(()=>child.emit('close',state.code??0));
  done();
 }});
 child.stdout.write('PTY 17.5.1.6 0.0.25 nominal Standalone '+[trial(0).running,hash('ltm'),hash('net')].join(' ')+'\n');
 return child;
}
const subject=new URL('report107-survey.mjs?mock',import.meta.url).href;
globalThis.reportMocks={openGuest};
const mocks={
 '../lib/plan-runtime.mjs':'export const {openGuest}=globalThis.reportMocks',
 'node:fs':'export {readFileSync} from "node:fs";export const lstatSync=()=>({uid:9,mode:384,dev:1,ino:2,isSocket:()=>true}),realpathSync=x=>x'
};
const hooks=registerHooks({
 resolve(name,ctx,next){
  if(ctx.parentURL===subject&&Object.hasOwn(mocks,name))
   return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent(mocks[name])};
  return next(name,ctx);
 },
 load(url,ctx,next){
  const result=next(url,ctx);
  return url===subject?{...result,source:'const process={platform:"linux",getuid:()=>9};\n'+result.source}:result;
 }
});
const {reportSurvey}=await import('./report107-survey.mjs?mock').finally(()=>{hooks.deregister();delete globalThis.reportMocks});
const guest=['-T','-F','/dev/null','-S','/fixture/controller','-oBatchMode=yes','-oProxyCommand=false','--','root@192.0.2.1'];
function run(patch={},args=guest){
 state={opened:0,writes:[],guards:[],...patch};
 return reportSurvey(args,async id=>{state.guards.push(id);return id!==state.denied},trial(0));
}
test('each discarded transaction requires a current confirmation. Staging remains distinct from an MCPD rejection',async()=>{
 const report=await run();
 assert.deepEqual(state.writes,messages);
 assert.deepEqual(state.guards,['begin',...messages,'complete']);
 assert.equal(report.status,'DISCARDED');
 assert.equal(report.checks[1].verdict,'REJECTED 01020036:3');
 assert.equal(report.checks[5].verdict,'STAGE_SYNTAX_UNEXPECTED@3');
 for(const key of ['deploymentEnabled','productionApproved','deliveryVerified','rollbackVerified'])
  assert.equal(report[key],false);
 assert.doesNotMatch(JSON.stringify(report),/192\.0\.2\.1|qa_client|controller/);
});
test('wrong transport, failed reservation, impossible stage, raw output or missing closure yield no receipt',async()=>{
 for(const args of [guest.with(8,'root@192.0.2.2'),guest.with(6,'-oProxyCommand=other'),[...guest,'text']]){
  await assert.rejects(run({},args));
  assert.equal(state.opened,0);
 }
 for(const change of [{denied:'begin'},{denied:'change'},{denied:'complete'},{code:1},
  {trailer:''},{trailer:'UNCHANGED\nextra\n'},{reply:'unexpected|CLEAN'},{reply:'mail|STAGE_OTHER@2'},
  {reply:'mail|CLEAN|extra'},{reply:'mail|internal object text'}])
  await assert.rejects(run(change),/REPORT_SURVEY_UNCONFIRMED/);
});
