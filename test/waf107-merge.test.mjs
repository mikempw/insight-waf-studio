// Synthetic references, no transport. The shell tests run the guarded guest
// tail in a sandbox with fixed fake TMSH and only a local temporary file.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {createHash} from 'node:crypto';
import {registerHooks} from 'node:module';
import {existsSync,mkdtempSync,readFileSync,readdirSync,rmSync} from 'node:fs';
import {join} from 'node:path';
import {tmpdir} from 'node:os';
import {nativePath} from '../lib/plan-runtime.mjs';
import {mode107Fixture,mode107Readback} from './waf107-mode.mjs';
import {wafMergeFixture,wafMergeScope,wafMergeTarget,wafMergeProgram,wafMergePreflight} from './waf107-merge.mjs';

const digest=s=>createHash('sha256').update(s).digest('hex');
const references=['asm,ltm','apm,ltm'].map((modules,i)=>({
 name:'F5BIGIP'+(i+1),modules,target:digest('target'+i),boot:digest('boot'+i),point:digest('point'+i),
 config:digest('config'+i),running:digest('running'+i),saved:digest('saved'+i)
}));
const ref={...references[0],disposableCopy:true,boot:digest('copy-boot'),point:digest('copy-point'),config:digest('copy-config')};
const step='waf-mode',scope=ref=>wafMergeScope('1',step,ref);
const grant={references,scope:'workflow94',moduleTrial:ref,wizardFixture:scope(ref),deploymentEnabled:false,disposableCopies:false};
const bash=process.platform==='win32'?join(process.env.ProgramFiles,'Git/bin/bash.exe'):'/bin/bash';
const options={skip:!existsSync(bash)&&'Requires bash'};
const {proposal,change}=mode107Fixture();
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');

test('only the matching original-profile enrolled F5BIGIP1 copy is eligible',()=>{
 assert.equal(wafMergeTarget(grant,'1',step),ref);
 assert.match(wafMergeFixture(),/^[a-f0-9]{64}$/);
 for(const patch of [{scope:'waf94'},{moduleWorker:null},{platformTrial:null},{cleanup:false},
   {deploymentEnabled:true},{disposableCopies:true},{wizardFixture:wafMergeFixture()},
   {references:[references[1],references[0]]},{moduleTrial:{...ref,boot:digest('another copy')}}])
  assert.throws(()=>wafMergeTarget({...grant,...patch},'1',step));
 for(const patch of [{saved:digest('edited')},{target:references[1].target},{config:references[0].config},
   {point:references[1].point},{boot:references[0].boot}]){
  const copy={...ref,...patch};
  assert.throws(()=>wafMergeTarget({...grant,moduleTrial:copy,wizardFixture:scope(copy)},'1',step));
 }
 for(const patch of [{modules:'apm,ltm'},{disposableCopy:false},{name:'F5BIGIP2'},{change:'other'}])
  assert.throws(()=>scope({...ref,...patch}));
 assert.throws(()=>wafMergeTarget(grant,'2',step));
 assert.throws(()=>wafMergeTarget(grant,'1','attachment-lifecycle'));
 assert.throws(()=>wafMergeProgram(ref,'other'));
});

test('the guarded guest contains one fixed merge and one scoped inverse',options,()=>{
 const script=wafMergeProgram(ref),checked=spawnSync(bash,['-n'],{input:script,encoding:'utf8',windowsHide:true});
 assert.equal(checked.status,0,checked.stderr);
 assert.ok(script.length<64000&&!script.endsWith('\n'));
 assert.ok(script.includes('payload='+Buffer.from(change).toString('base64')));
 assert.ok(script.includes(mode107Readback()));
 assert.equal(script.match(/tmsh -q load sys config merge file/g).length,1);
 assert.match(script,/approved LOAD && baseline && nominal && fixed_file/);
 assert.match(script,/interactive_check 'delete asm policy \/Common\/qa_guard'/);
 assert.match(script,/approved REMOVE && retained/);
 assert.doesNotMatch(script,/save sys config|modify sys provision|delete security bot-defense|create ltm|modify ltm/);
});
test('strict WASM plus native preflight confirms exact bytes and inverse',
 {skip:!existsSync(nativePath)&&'Requires native reviewer'},async()=>await wafMergePreflight());

const mock=String.raw`
set -uo pipefail
umask 077
levels=asm,ltm
detached=yes
expected=old
levels_actual=nominal
mode_now=disabled
full=no
body=none
reversed=no
modified=no
digest(){ sha256sum | awk '{print $1}'; }
snapshot(){ echo "$body"; }
unchanged_files(){ [[ ! -e drift ]]; }
owned(){ [[ -e merged && ! -e removed && ! -e drift ]]; }
baseline(){ [[ ! -e merged || -e removed ]] && unchanged_files; }
guard_submission(){ [[ "$expected" = "$body" ]] && unchanged_files; }
no_policies(){ [[ -e removed ]]; }
reconcile_asm(){ return 1; }
sleep(){ :; }
stat(){ echo "$EUID:600:1"; }
approved(){
 case "$1" in
  LOAD) [[ "$fault" != no-load ]] || return 1; if [[ "$fault" = substitute ]];then echo bad >> "$tmp";fi;;
  REMOVE) [[ "$fault" != no-remove ]] || return 1; if [[ "$fault" = drift ]];then touch drift;fi;;
  *) return 1;;
 esac
}
interactive_check(){
 [[ "$*" = 'delete asm policy /Common/qa_guard' && "$fault" != bad-inverse ]] && echo CLEAN
}
check_export(){
 [[ "$1" = "$mode_now" && "$fault" != export ]] || return 1
 if [[ "$fault" = unstable ]];then mode_now=enabled;fi
}
tmsh(){
 case "$*" in
  '-q list sys provision level') printf 'sys provision asm {\n level %s\n}\nsys provision ltm {\n level nominal\n}\n' "$levels_actual";;
  '-q load sys config verify merge file '*) [[ "$fault" != verify ]];;
  '-q load sys config merge file '*) echo wrote >> merged; [[ "$fault" != partial ]];;
  '-q list asm policy /Common/qa_guard blocking-mode') printf 'asm policy qa_guard {\n blocking-mode %s\n}\n' "$mode_now";;
  '-q delete asm policy /Common/qa_guard') echo undo >> removed; [[ "$fault" != lost-delete ]];;
  *) return 99;;
 esac
}
if [[ "$fault" = profile ]];then levels_actual=minimum;fi
if [[ "$fault" = mismatch ]];then mode_now=enabled;fi
`;
function run(fault){
 const dir=mkdtempSync(join(tmpdir(),'waf-merge-'));
 try{
  const input=['fault='+fault,'declaration='+proposal,'payload='+Buffer.from(change).toString('base64'),
   mock,mode107Readback(),read('waf107-merge.sh').replace('/var/tmp/studio-guard.','./studio-guard.')].join('\n');
  const r=spawnSync(bash,['--noprofile','--norc','-s'],{input,cwd:dir,encoding:'utf8',windowsHide:true,timeout:5000});
  assert.ifError(r.error);
  assert.equal(r.stderr,'',fault);
  const files=readdirSync(dir);
  assert.ok(files.every(file=>['merged','removed','drift'].includes(file)),fault);
  for(const [name,data] of [['merged','wrote\n'],['removed','undo\n']])
   if(files.includes(name))assert.equal(readFileSync(join(dir,name),'utf8'),data,fault);
  return [r.status,r.stdout,files.includes('merged'),files.includes('removed')];
 }finally{rmSync(dir,{recursive:true,force:true})}
}

test('synthetic effective modes are both observations, with exactly one reversal and cleanup',options,()=>{
 for(const [fault,reading] of [['ok','disabled transparent'],['mismatch','enabled blocking']])
  assert.deepEqual(run(fault),[0,'VERIFIED\nMODE '+reading+'\nINVERSE CLEAN\nRESTORED no\n',true,true]);
});
test('synthetic denial, drift, failed validation, lost acknowledgement and interruption fail closed',options,()=>{
 for(const [fault,wrote,removed] of [
  ['profile',false,false],['verify',false,false],['no-load',false,false],['substitute',false,false],
  ['partial',true,true],['unstable',true,true],['export',true,true],['no-remove',true,true],
  ['bad-inverse',true,false],['drift',true,false],['lost-delete',true,true]
 ]){
  const [code,out,...files]=run(fault);
  assert.notEqual(code,0,fault);
  assert.doesNotMatch(out,/RESTORED/,fault);
  assert.deepEqual(files,[wrote,removed],fault);
 }
});

test('workflow94 checks the current grant throughout isolation and journals the result after release',async()=>{
 const subject=new URL('rc94-attended.mjs?waf-merge-test',import.meta.url).href;
 const state={digest,wafMergeFixture,wafMergeTarget,files:[]};
 const fake={
  'node:fs':'export const readFileSync=x=>{s.files.push(x.pathname);return x.pathname},lstatSync=()=>{},writeFileSync=()=>{throw Error()}',
  'node:os':'export const userInfo=()=>({homedir:"/test"})',
  '../lib/rc91-studio-policy.mjs':'export const trialGrant=()=>structuredClone(s.grant)',
  '../lib/rc88-saved-config.mjs':'export const sha=s.digest,verifyDirectory=()=>{},syncDir=()=>{},writePrivate=(f,b)=>s.log.push([f,JSON.parse(b).value])',
  '../scripts/rc94-audit.mjs':'export const sandboxClosure=()=>({activeSandboxHolds:0})',
  '../lib/rc94-admission.mjs':'export const poolImplementation=()=>"test"',
  './rc94-live.mjs':'export const recoveryCode=()=>"test"',
  './rc94-isolated.mjs':'export const connect=(_a,_b,_c,i)=>i,isolatedModule=(...args)=>s.guard(...args),isolated=()=>{throw Error()},isolatedCopy=isolated,observe=isolated',
  './waf107-merge.mjs':'export const wafMergeFixture=s.wafMergeFixture,wafMergeTarget=s.wafMergeTarget,wafMergeTrial=(...args)=>s.exercise(...args)'
 };
 globalThis.waf107MergeMock=state;
 const hooks=registerHooks({resolve(name,ctx,next){
  if(ctx.parentURL===subject&&Object.hasOwn(fake,name))
   return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent('const s=globalThis.waf107MergeMock;'+fake[name])};
  return next(name,ctx);
 }});
 try{
  const {exercise,trialCode}=await import(subject);
  const code=trialCode();
  for(const file of ['waf107-merge.mjs','waf107-merge.sh','waf107-mode.mjs','waf107-split.mjs','attended-waf-export.sh'])
   assert.ok(state.files.some(name=>name.endsWith('/'+file)));
  const actions=['BEGIN','LOAD','MODE enabled blocking','REMOVE','RESTORED no'];
  state.guard=async(link,index,copy,phase,work)=>{
   assert.deepEqual([link,index,copy,phase],[0,0,ref,'guard']);
   const result=await work('mock','client',async()=>{
    if(state.fault==='lost')state.grant.code=digest('changed');
   });
   assert.ok(state.log.every(([name])=>!name.endsWith('-result.json')));
   if(state.fault==='release')throw Error('release');
   return result;
  };
  state.exercise=async(guest,permit,copy)=>{
   assert.deepEqual([guest,copy],['mock',ref]);
   for(const action of actions)assert.equal(await permit(action),true);
   return {scope:wafMergeFixture(),status:'RESTORED',observed:'enabled',enforcementMode:'blocking',reconciled:false,
    postStateInverse:'CLEAN',cleanup:state.fault!=='dirty',disposableCopy:true,productionApproved:false,
    deploymentEnabled:false,serviceAttached:false,trafficVerified:false};
  };
  function run(fault,side='1'){
   state.grant=structuredClone({...grant,code,expires:Date.now()+(fault==='expired'?500:1200000)});
   state.log=[];state.fault=fault;
   return exercise('workflow94',null,null,null,step,side);
  }
  await run();
  assert.deepEqual(state.log.slice(1,-1).map(([,row])=>row.action),actions);
  assert.match(state.log.at(-1)[0],/-result\.json$/);
  for(const fault of ['expired','lost','dirty','release']){
   await assert.rejects(run(fault));
   assert.ok(state.log.every(([name])=>!name.endsWith('-result.json')));
  }
  await assert.rejects(run(null,'2'));
  assert.equal(state.log.length,0);
 }finally{hooks.deregister();delete globalThis.waf107MergeMock}
});

test('recorded isolated merge left blocking enabled and restored the full copy without a listener',()=>{
 const record=JSON.parse(readFileSync(new URL('../evidence/waf-107-detached-merge.json',import.meta.url)));
 assert.equal(record.slot,1);
 assert.equal(record.version,'1.07');
 assert.equal(record.guards.length,5);
 let previous=0;
 for(const at of [record.started,...record.guards,record.finished]){
  assert.ok(Number.isSafeInteger(at)&&at>previous);
  previous=at;
 }
 for(const key of ['grantClosed','managementRestored','baselineMatched'])assert.equal(record[key],true);
 const spec=mode107Fixture();
 assert.deepEqual(record.result,{
  result:'OBSERVED',status:'RESTORED',scope:wafMergeFixture(),version:spec.version,build:spec.build,modules:spec.modules,
  proposal:spec.proposal,inverse:createHash('sha256').update(spec.rollback).digest('hex'),requested:'disabled',
  observed:'enabled',enforcementMode:'blocking',matched:false,postStateInverse:'CLEAN',reconciled:false,
  cleanup:true,disposableCopy:true,serviceAttached:false,trafficVerified:false,productionApproved:false,deploymentEnabled:false
 });
});
