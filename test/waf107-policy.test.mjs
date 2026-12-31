// Offline only. Simulated appliance state, private export checks and
// controller frames cannot produce a live receipt.
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {existsSync,mkdtempSync,readFileSync,readdirSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import {registerHooks} from 'node:module';
import {EventEmitter} from 'node:events';
import {PassThrough,Writable} from 'node:stream';
import {hash} from '../lib/live-verify.mjs';
import {nativePath} from '../lib/plan-runtime.mjs';
import {splitWaf107} from './waf107-split.mjs';
import {mode107Readback} from './waf107-mode.mjs';
import {wafPolicyFixture,wafPolicyScope,wafPolicyProgram,wafPolicyTarget,wafPolicyPreflight} from './waf107-policy.mjs';
const step='waf-policy';
const references=['asm,ltm','apm,ltm'].map((modules,i)=>({name:'F5BIGIP'+(i+1),modules,
 target:hash('192.0.2.'+(i+1)),boot:hash('boot'+i),saved:hash('saved'+i),running:hash('run'+i),
 config:hash('cfg'+i),point:hash('point'+i)}));
const copy=i=>({...references[i],disposableCopy:true,modules:'asm,ltm',
 boot:hash('copy'+i),config:hash('disk'+i),point:hash('snapshot'+i),running:hash('copy running'+i),
 saved:i===1?hash('post provisioning'):references[0].saved});
const {detached}=splitWaf107();
const {change,rollback,declaration}=detached;
const fixture=wafPolicyFixture();
const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git/bin/bash.exe'):'/bin/bash';
const options={skip:!existsSync(bash)&&'Requires bash'};
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
test('direct control matches the recorded create and inverse but not the failed declaration merge',()=>{
 const merge=JSON.parse(read('../evidence/waf-107-detached-merge.json')).result;
 assert.equal(merge.proposal,hash(declaration));
 assert.equal(merge.matched,false);
 assert.equal(merge.observed,'enabled');
 for(const slot of ['first','second']){
  const record=JSON.parse(read('../evidence/waf-lifecycle-'+slot+'.json'));
  assert.equal(record.detachedCreate,hash(change));
  assert.equal(record.detachedDelete,hash(rollback));
  assert.deepEqual(record.events.slice(6,9),['VERIFIED create','READBACK disabled','RESTORED create']);
  assert.equal(record.trafficVerified,false);
 }
});
for(const i of [0,1])test('slot '+(i+1)+' only accepts a bound disposable ASM/LTM copy, never an origin or merge permit',()=>{
 const side=String(i+1),ref=copy(i);
 const grantFor=r=>({scope:'workflow94',deploymentEnabled:false,disposableCopies:false,references,
  moduleTrial:r,wizardFixture:wafPolicyScope(side,step,r)});
 const grant=grantFor(ref);
 assert.equal(wafPolicyTarget(grant,side,step),ref);
 for(const other of ['waf-mode','waf-split','listener-lifecycle'])assert.throws(()=>wafPolicyTarget(grant,side,other));
 for(const patch of [{scope:'wafcopy94'},{moduleWorker:null},{platformTrial:null},{cleanup:false},
  {deploymentEnabled:true},{disposableCopies:true},{wizardFixture:fixture},{references:references.toReversed()},
  {moduleTrial:{...ref,saved:hash('substituted')}}])assert.throws(()=>wafPolicyTarget({...grant,...patch},side,step));
 for(const patch of [{target:references[1-i].target},{point:references[1-i].point},{boot:references[i].boot},
  {config:references[i].config},i?{running:references[i].running}:{saved:hash('other')}])
  assert.throws(()=>wafPolicyTarget(grantFor({...ref,...patch}),side,step));
 for(const patch of [{modules:'apm,ltm'},{modules:'apm,asm,ltm'},{disposableCopy:false},{mode:'enabled'}])
  assert.throws(()=>wafPolicyProgram({...ref,...patch}));
 assert.throws(()=>wafPolicyProgram(ref,change));
});
test('strict native and WASM preflight reject wrong-target rollback', {skip:!existsSync(nativePath)&&'Requires native engine'},
 async()=>await wafPolicyPreflight());

const script=wafPolicyProgram(copy(1));
test('the guest uses verify-only syntax preflight, then one explicit create and a post-state delete validation',options,()=>{
 const parsed=spawnSync(bash,['-n'],{input:script,encoding:'utf8',windowsHide:true});
 assert.equal(parsed.status,0,parsed.stderr);
 assert.ok(script.includes("create='"+change+"'")&&script.includes("payload="+Buffer.from(declaration).toString('base64')));
 assert.ok(script.includes(mode107Readback())&&script.includes("interactive_check '"+rollback+"'"));
 assert.equal(script.match(/tmsh -q -c "\$create"/g).length,1);
 assert.match(script,/tmsh -q load sys config verify merge file/);
 assert.doesNotMatch(script,/load sys config merge file|save sys config|modify sys provision|delete security bot-defense|interactive_check .*create/);
});

const mock=String.raw`
set -uo pipefail
umask 077
levels=asm,ltm
detached=yes
expected=old
mode_now=disabled
digest(){ sha256sum | awk '{print $1}'; }
snapshot(){ if [[ -e created && ! -e removed ]];then echo new;else echo old;fi; }
unchanged_files(){ [[ ! -e drift ]]; }
owned(){ [[ -e created && ! -e removed && ! -e drift ]]; }
baseline(){ [[ ! -e created || -e removed ]] && unchanged_files && [[ ! -e residue ]]; }
guard_submission(){ [[ "$expected" = "$(snapshot)" ]] && unchanged_files; }
no_policies(){ [[ -e removed ]]; }
reconcile_asm(){ [[ $fault = residue ]] && rm -- residue; }
sleep(){ :; }
stat(){ echo "$EUID:600:1"; }
approved(){
 case "$1" in
  CREATE) [[ "$fault" != denied ]] || return 1; if [[ "$fault" = substitute ]];then echo bad >>"$tmp";fi ;;
  REMOVE) [[ "$fault" != interrupted ]] || return 1; if [[ "$fault" = drift ]];then touch drift;fi ;;
  *) return 1 ;;
 esac
}
interactive_check(){
 [[ $# = 1 && "$1" = 'delete asm policy /Common/qa_guard' && -f created && ! -e removed && $fault != inverse ]] || return 1
 echo CLEAN
}
readback(){ [[ "$1" = "$mode_now" && "$fault" != read ]] && owned; }
check_export(){
 [[ "$1" = "$mode_now" && "$fault" != export ]] || return 1
 if [[ "$fault" = unstable ]];then mode_now=enabled;fi
}
tmsh(){
 case "$*" in
  '-q list sys provision level')
   printf 'sys provision asm {\n level nominal\n}\nsys provision ltm {\n level nominal\n}\n'
   if [[ $fault != missing ]];then
    if [[ $fault = extra ]];then echo 'sys provision apm {';echo ' level nominal';echo '}'
    else printf 'sys provision apm {\n level none\n}\n';fi
   fi ;;
  '-q load sys config verify merge file '*) [[ "$fault" != verify && $(digest <"$tmp") = "$declaration" ]] ;;
  "-q -c $create") [[ ! -e created ]] || return 1;echo created >>created;[[ "$fault" != lost-create ]] ;;
  '-q list asm policy /Common/qa_guard blocking-mode')
   printf 'asm policy qa_guard {\n blocking-mode %s\n}\n' "$mode_now" ;;
  '-q delete asm policy /Common/qa_guard')
   echo removed >>removed;if [[ $fault = residue ]];then touch residue;fi;[[ "$fault" != lost-delete ]] ;;
  *) return 99 ;;
 esac
}
if [[ "$fault" = blocking ]];then mode_now=enabled;fi
`;
function exercise(fault){
 const cwd=mkdtempSync(join(tmpdir(),'waf-policy-'));
 try{
  const start=script.indexOf('\nnominal(){'),end=script.indexOf('\n# One standalone row 10');
  assert.ok(start>0&&start<end);
  const input=['fault='+fault,'create="'+change+'"','declaration='+hash(declaration),'payload='+Buffer.from(declaration).toString('base64'),
   mock,mode107Readback(),script.slice(start,end),read('waf107-policy.sh').replace('/var/tmp/studio-guard.','./studio-guard.')].join('\n');
  const r=spawnSync(bash,['--noprofile','--norc','-s'],{input,cwd,encoding:'utf8',windowsHide:true,timeout:18000});
  assert.ifError(r.error);
  assert.equal(r.stderr,'',fault);
  const files=readdirSync(cwd);
  assert.ok(files.every(f=>['created','removed','drift'].includes(f)),fault);
  for(const name of ['created','removed'])if(files.includes(name))assert.equal(readFileSync(join(cwd,name),'utf8'),name+'\n');
  return [r.status,r.stdout,files.includes('created'),files.includes('removed')];
 }finally{rmSync(cwd,{recursive:true,force:true})}
}
test('both mode outcomes are preserved, and extra recovery is distinguished from a direct rollback',options,()=>{
 for(const [fault,mode,reconciled] of [['none','disabled transparent','no'],['blocking','enabled blocking','no'],['residue','disabled transparent','yes']])
  assert.deepEqual(exercise(fault),[0,'VERIFIED POLICY\nMODE '+mode+'\nINVERSE CLEAN\nRESTORED '+reconciled+'\n',true,true]);
});
test('unsafe input and unconfirmed or stale post-state cannot produce a restoration receipt',options,()=>{
 for(const fault of ['denied','substitute','verify','missing','extra','export','unstable','read','interrupted','lost-create','lost-delete','drift','inverse']){
  const [status,output,created,removed]=exercise(fault);
  const wrote=!['denied','substitute','verify','missing','extra'].includes(fault);
  assert.notEqual(status,0,fault);
  assert.doesNotMatch(output,/RESTORED/);
  assert.equal(created,wrote,fault);
  assert.equal(removed,wrote&&!['drift','inverse'].includes(fault),fault);
 }
});

// Only synthetic streams are reachable from this module instance.
let frame;
const bindings={
 stat:path=>({dev:1,ino:path,uid:9,mode:384,isSocket:()=>true}),
 openGuest(args,program){
  assert.equal(program,wafPolicyProgram(frame.ref));
  frame.started=true;
  const child=new EventEmitter();
  child.stdout=new PassThrough();
  child.stdout.write('VERIFIED POLICY\n');
  child.stdin=new Writable({write(chunk,_,cb){
   const action=chunk.toString().trim();
   frame.writes.push(action);
   if(action==='CREATE')child.stdout.write((frame.mode??'MODE disabled transparent')+'\n'+(frame.inverse??'INVERSE CLEAN')+'\n');
   cb();
  },final(cb){
   child.stdout.end('RESTORED '+(frame.reconciled?'yes':'no')+'\n'+(frame.trailing?'unexpected\n':''));
   setImmediate(()=>child.emit('close',frame.status??0));
   cb();
  }});
  return child;
 }
};
const target=new URL('waf107-policy.mjs?synthetic',import.meta.url).href;
const responses={
 'node:fs':'export {readFileSync} from "node:fs";export const realpathSync=x=>x,lstatSync=globalThis.waf107Frames.stat',
 '../lib/plan-runtime.mjs':'export const openGuest=globalThis.waf107Frames.openGuest',
 './attended-waf-explicit.mjs':'export const explicitScope="mock";export const explicitGuardPreflight=async()=>('+JSON.stringify({
  status:'OFFLINE_ONLY',scope:'mock',proposal:hash(change),inverse:hash(rollback),modeledRollback:true,
  existingPolicyMerge:'BLOCK',productionApproved:false,deploymentEnabled:false})+')'
};
globalThis.waf107Frames=bindings;
const hooks=registerHooks({
 resolve(name,ctx,next){
  if(ctx.parentURL===target&&Object.hasOwn(responses,name))
   return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent(responses[name])};
  return next(name,ctx);
 },
 load(url,ctx,next){
  const out=next(url,ctx);
  return url===target?{...out,source:"const process={platform:'linux',getuid:()=>9};const console={error(){}};\n"+out.source}:out;
 }
});
const {wafPolicyTrial}=await import('./waf107-policy.mjs?synthetic').finally(()=>{
 hooks.deregister();delete globalThis.waf107Frames;
});
let sequence=0;
function simulate(i,options={}){
 frame={guards:[],writes:[],ref:{...copy(i),point:hash('trial'+(++sequence))},...options};
 const args=['-T','-F','/dev/null','-S','/fixture/control','-oBatchMode=yes','-oProxyCommand=false','--','root@192.0.2.'+(i+1)];
 return wafPolicyTrial(args,async action=>{
  frame.guards.push(action);
  if(frame.swap===action)args[4]='/fixture/other';
  return frame.deny!==action;
 },frame.ref);
}
test('controller binds mode and inverse confirmations, never infers a disabled match or direct delete on mismatch',async()=>{
 for(const i of [0,1]){
  const summary=await simulate(i);
  assert.deepEqual(frame.guards,['BEGIN','CREATE','MODE disabled transparent','REMOVE','RESTORED no']);
  assert.deepEqual(frame.writes,['CREATE','REMOVE']);
  assert.equal(summary.matched,true);
  assert.equal(summary.inverseOnly,true);
  assert.equal(summary.proposal,hash(change));
  assert.equal(summary.inverse,hash(rollback));
  assert.equal(summary.enforcementMode,'transparent');
  assert.equal(summary.postStateInverse,'CLEAN');
  for(const flag of ['policyContentVerified','trafficVerified','productionApproved','deploymentEnabled','serviceAttached'])
   assert.equal(summary[flag],false);
  assert.doesNotMatch(JSON.stringify(summary),/qa_guard|fixture|192\.0\.2/);
  await assert.rejects(simulate(i,{ref:frame.ref}));
  assert.ok(!frame.started);
 }
 const negative=await simulate(1,{mode:'MODE enabled blocking',reconciled:true});
 assert.equal(negative.matched,false);
 assert.equal(negative.inverseOnly,false);
 assert.equal(negative.reconciled,true);
 assert.equal(negative.enforcementMode,'blocking');
 for(const patch of [{mode:'MODE enabled transparent'},{inverse:'INVERSE FAILED'},{deny:'BEGIN'},
  {deny:'CREATE'},{deny:'REMOVE'},{deny:'MODE disabled transparent'},{deny:'RESTORED no'},
  {swap:'CREATE'},{swap:'REMOVE'},{status:97},{trailing:true}]){
  await assert.rejects(simulate(1,patch));
  if(patch.deny||patch.swap)assert.ok(!frame.writes.includes(patch.deny??patch.swap));
 }
});
