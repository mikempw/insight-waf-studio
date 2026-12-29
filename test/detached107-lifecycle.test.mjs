// No appliance, sockets or controller state. Only the generated shell
// syntax, a stubbed guest and an in-memory supervisor are exercised.
import assert from 'node:assert/strict';
import {spawn,spawnSync} from 'node:child_process';
import {EventEmitter} from 'node:events';
import {existsSync,readFileSync,mkdtempSync,rmSync} from 'node:fs';
import {tmpdir} from 'node:os';
import {registerHooks} from 'node:module';
import {join} from 'node:path';
import {PassThrough,Writable} from 'node:stream';
import test from 'node:test';
import {hash} from '../lib/live-verify.mjs';
import {vectors} from './module106-survey.mjs';
import {accessVectors} from './access107.mjs';
import {linkedInventory} from './linked107-inventory.mjs';
import {detachedInventory} from './detached107-inventory.mjs';
import survey from '../evidence/module-106-survey.json' with {type:'json'};
import {detachedLifecycleProgram,detachedLifecycleScope} from './detached107-lifecycle.mjs';
import {trialProfile} from './profile107.mjs';

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const ref={name:'F5BIGIP1',modules:trialProfile,disposableCopy:true,target:hash('192.0.2.91'),
 config:hash('configuration'),point:hash('isolated-copy'),boot:hash('boot'),saved:hash('saved'),running:hash('running')};
const events=['READY CREATE','READBACK','INVERSE_VALIDATED','READY DELETE','RESTORED'];
const codes={app:'REJECTED 01020036:3',dos:'REJECTED 01070295:3'};
const missing='MISSING REJECTED 01020036:3'; // synthetic control, not a claim about the disposable copies
const pair=family=>{
 const [create,remove]=vectors().find(([id])=>id===family).slice(1).flat();
 return [create,family==='app'?'delete sys application service /Common/qa_app.app/qa_app':remove];
};
const body=readFileSync(new URL('detached107-lifecycle.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
test('two detached shapes bind the measured combined rejection, exact inverse, inventory and guard bytes',()=>{
 for(const [family,combined] of Object.entries(codes)){
  const [create,remove]=pair(family);
  const inventory=detachedInventory(family);
  assert.equal(detachedLifecycleScope(family),hash(JSON.stringify(['107/detached-lifecycle',trialProfile,family,
   create,remove,combined,hash(inventory),hash(body)])));
  assert.equal(survey.reports.length,2);
  // Historical combined evidence used a flat service name. Never transfer it to the nested inverse.
  if(family==='dos')for(const {result} of survey.reports)
   assert.deepEqual(result.checks.find(c=>c.id===family),{id:family,forward:'CLEAN',combined});
  for(const name of ['F5BIGIP1','F5BIGIP2']){
   const code=detachedLifecycleProgram({...ref,name},family);
   assert.ok(code.includes("create='"+create+"'\nremove='"+remove+"'"));
   assert.ok(code.includes("next_create=''\nnext_remove=''"));
   assert.ok(code.includes("combined='"+combined+"'"));
   assert.ok(code.includes(inventory));
   assert.equal(code.match(/send_line 'submit cli transaction'/g)?.length,1);
   assert.equal(code.match(/result=\$\(commit_detached /g)?.length,2);
   assert.match(code,/commit_detached\(\) \(\n  \(\( \$# == 1 \)\)/);
   assert.match(code,/guard_submission "\$@" && send_line 'submit cli transaction'/);
   assert.match(code,/environment && retained_object && owned && guard_snapshot/);
   assert.match(code,/environment && empty_objects && guard_snapshot/);
   assert.doesNotMatch(code,/load sys config|save sys config|commit_current|commit_priority|reboot|probe_pair/);
   assert.ok(!code.includes(family==='app'?'qa_dos':'qa_app'));
  }
 }
 for(const key of Object.keys(ref))assert.throws(()=>detachedLifecycleProgram({...ref,[key]:undefined},'app'));
 for(const patch of [{name:'other'},{disposableCopy:false},{modules:'asm,ltm'},{modules:'apm,ltm'},
  {saved:'x'.repeat(64)},{boot:ref.boot+'\n'},{inverse:'delete arbitrary object'}])
  assert.throws(()=>detachedLifecycleProgram({...ref,...patch},'dos'));
 for(const family of [null,{},'cache','app\n','dos; command','__proto__']){
  assert.throws(()=>detachedLifecycleScope(family));
  assert.throws(()=>detachedLifecycleProgram(ref,family));
 }
 assert.throws(()=>detachedLifecycleProgram(ref,'app','other'));
});
test('both complete scripts parse under Bash without executing',{skip},()=>{
 for(const family of Object.keys(codes)){
  const code=detachedLifecycleProgram(ref,family);
  const s=spawnSync(bash,['--noprofile','--norc','-n'],{input:code,encoding:'utf8',timeout:10000});
  assert.ifError(s.error);
  assert.equal(s.status,0,s.stderr);
 }
});

const stub=[
 'set -o pipefail','exec 3<&0 4>&1 </dev/null','mode=PTY','state=empty',
 'first="17.5.1.6 0.0.25 nominal Standalone $running ltm network"',
 'sleep(){ :; }','check_lock(){ [[ $fault != lost ]]; }','levels(){ [[ $fault != levels ]]; }',
 'guard_snapshot(){ [[ $fault != drift || ${permit:-} != "SUBMIT $phase" ]] && same "$expected"; }',
 'snapshot(){',
 ' if [[ $state == held ]];then',
 '  if [[ $fault == changed-network ]]; then echo "17.5.1.6 0.0.25 nominal Standalone $changed ltm other"',
 '  else echo "17.5.1.6 0.0.25 nominal Standalone $changed ltm network"; fi',
 ' elif [[ $state == restored && $fault == residue ]];then echo other;else echo "$first";fi',
 '}',
 'empty_objects(){ [[ $state != held && $fault != conflict ]]; }',
 'retained_object(){ [[ $state == held && $fault != misread ]]; }',
 'owned(){ [[ $fault != sibling ]]; }',
 'interactive_check(){',
 ' if [[ "$*" == "$create" ]];then [[ $fault != forward ]] || return 1; echo CLEAN',
 ' elif [[ "$*" == "$remove" && $state == held ]];then [[ $fault != inverse ]] || return 1; echo CLEAN',
 ' elif [[ "$*" == "$remove" ]];then',
 '  case "$fault" in absent) echo CLEAN;; stage) echo STAGE;; invalid) echo "REJECTED 01020036:2";; *) echo "REJECTED 01020036:3";; esac',
 ' elif [[ "$*" == "$create $remove" ]];then',
 '  if [[ $fault == mismatch ]]; then echo "REJECTED 01020066:3"; else echo "$combined";fi',
 ' else return 1;fi','}',
 'commit_detached(){',
 ' guard_submission "$@" || return 1; echo "DISPATCH $*" >&2',
 ' [[ $fault != "$phase" ]] || return 1; echo CLEAN','}'
].join('\n');
function simulate(family,fault='',input='SUBMIT CREATE\nSUBMIT DELETE\n'){
 const [create,remove]=pair(family);
 // The two state transitions model a successful submit; keep all
 // permission, preimage, observation and failure handling in the guest.
 const sequence=body.replace('\nexpected=$first\n','\nenvironment(){ check_lock && levels && [[ $fault != saved ]]; }\nexpected=$first\n')
  .replace('expected=$(snapshot) && retained','state=held\nexpected=$(snapshot) && retained')
  .replace('expected=$first\nbaseline && sleep','state=restored\nexpected=$first\nbaseline && sleep');
 const result=spawnSync(bash,['--noprofile','--norc','-c',// Some failure controls close stdin before a parent can write to it.
  // Feed the exact synthetic bytes inside Bash, preserving EOF and no-final-LF cases.
  'exec < <(printf "%s" "$SIMULATED_INPUT")\n'+stub+'\n'+sequence],{encoding:'utf8',timeout:30000,
  env:{...process.env,SIMULATED_INPUT:input,create,remove,next_create:'',next_remove:'',combined:codes[family],fault,running:ref.running,changed:hash('changed')}});
 assert.ifError(result.error);
 return result;
}
test('a clean inverse requires the retained post-image and two distinct submission permits',{skip},()=>{
 for(const family of Object.keys(codes)){
  const r=simulate(family);
  assert.equal(r.status,0,r.stdout+r.stderr);
  assert.deepEqual(r.stdout.trim().split('\n'),[missing,...events]);
  assert.deepEqual(r.stderr.trim().split('\n'),pair(family).map(cmd=>'DISPATCH '+cmd));
 }
});
test('missing controls, staging errors, changed snapshots and uncertain writes stop without retries',{skip},()=>{
 for(const [fault,dispatched,permit] of [
  ['lost',0],['levels',0],['conflict',0],['saved',0],['forward',0],['mismatch',0],['drift',0],
  ['absent',0],['stage',0],['invalid',0],['',0,'SUBMIT DELETE\n'],['CREATE',1],['sibling',1],['changed-network',1],
  ['misread',1],['inverse',1],['',1,'SUBMIT CREATE\n'],['DELETE',2],['residue',2]
 ]){
  const result=simulate('dos',fault,permit);
  assert.notEqual(result.status,0,fault);
  assert.doesNotMatch(result.stdout,/RESTORED/);
  assert.deepEqual(result.stderr.split('\n').filter(Boolean),pair('dos').slice(0,dispatched).map(cmd=>'DISPATCH '+cmd),fault);
 }
});

const subject=new URL('detached107-lifecycle.mjs?synthetic',import.meta.url).href;
let launch,inode;
globalThis.syntheticDetachedTransport={open:(...args)=>launch(...args),stat:()=>({uid:7,mode:0o600,dev:1,ino:inode,isSocket:()=>true})};
const mock={
 'node:process':'export default {platform:"linux",getuid:()=>7}',
 'node:fs':'export {readFileSync} from "node:fs";export const lstatSync=globalThis.syntheticDetachedTransport.stat,realpathSync=x=>x;',
 '../lib/plan-runtime.mjs':'export const openGuest=globalThis.syntheticDetachedTransport.open;'
};
const hooks=registerHooks({resolve(name,ctx,next){
 if(ctx.parentURL===subject&&Object.hasOwn(mock,name))return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent(mock[name])};
 return next(name,ctx);
}});
const {detachedLifecycle}=await import(subject).finally(()=>{hooks.deregister();delete globalThis.syntheticDetachedTransport});
let runNumber=0;
function supervisor({fail=0,drift=0,lines=events,control=missing,code=0,family="app"}={}){
 const refCopy={...ref,point:hash(String(++runNumber))};
 const socket='/synthetic/socket';
 const guest=['-T','-F','/dev/null','-S',socket,'-oBatchMode=yes','-oProxyCommand=false','--','root@192.0.2.91'];
 const sent=[];
 let confirms=0;
 inode=1;
 const approve=()=>{confirms++;if(confirms===drift)inode++;return confirms!==fail};
 launch=()=>{
  const child=new EventEmitter();
  child.stdout=new PassThrough();
  child.stdin=new Writable({write(chunk,enc,done){sent.push(String(chunk));done()}});
  child.stdin.on('finish',()=>child.emit('close',code));
  child.stdout.end(['PTY 17.5.1.6 0.0.25 nominal Standalone '+ref.running+' '+hash('ltm')+' '+hash('network'),control,...lines].join('\n')+'\n');
  return child;
 };
 return {sent,run:()=>detachedLifecycle(guest,approve,refCopy,family),count:()=>confirms};
}
test('supervisor permits are one-shot, bound to the same socket and mandatory before each write',async()=>{
 const ok=supervisor(),result=await ok.run();
 assert.deepEqual(ok.sent,['SUBMIT CREATE\n','SUBMIT DELETE\n']);
 assert.equal(ok.count(),4);
 assert.equal(result.status,'RESTORED');
 assert.equal(result.combined,codes.app);
 assert.equal(result.missingDelete,missing.slice(8));
 assert.deepEqual(result.events,events);
 for(const key of ['trafficVerified','deploymentEnabled','productionApproved'])assert.equal(result[key],false);
 await assert.rejects(ok.run(),/REPLAY/);
 const dos=await supervisor({family:'dos'}).run();
 assert.equal(dos.combined,codes.dos);
 assert.equal(dos.proposal,hash(pair('dos')[0]));
 assert.equal(dos.inverse,hash(pair('dos')[1]));
 for(const [patch,count] of [[{control:'MISSING CLEAN'},0],[{control:missing+' details'},0],[{fail:1},0],[{fail:2},0],[{fail:3},1],[{fail:4},2],
  [{drift:2},0],[{drift:3},1],[{lines:events.toReversed()},0],[{lines:events.toSpliced(2,1)},1],
  [{lines:[...events,'extra']},2],[{code:1},2]]){
  const controller=supervisor(patch);
  await assert.rejects(controller.run(),count?/RECOVERY_REQUIRED/:/LIFECYCLE/);
  assert.deepEqual(controller.sent,ok.sent.slice(0,count));
 }
});

// Simulate only appliance boundaries. Keep the actual PTY client,
// prompt/echo matcher, command substitution, file descriptors and guards.
const appliance=String.raw`
sleep(){ :; }
check_lock(){ return 0; }
sha256sum(){
 if (( $# == 0 ));then command sha256sum;return;fi
 [[ "$*" = "/config/bigip.conf /config/bigip_base.conf" ]] || return 1
 echo SAVED
}
empty_objects(){ [[ ! -e held ]]; }
retained_object(){ [[ -f held && ! -e partial ]]; }
owned(){ [[ -f held ]]; }
tmsh(){
 case "$*" in
  '-q show sys version') echo 'Version 17.5.1.6'; echo 'Build 0.0.25' ;;
  '-q show cm sync-status') echo 'Status Standalone' ;;
  '-q show sys mcp-state') echo full-config-load-succeed ;;
  '-q list cm device one-line') echo 'cm device one { }' ;;
  '-q show sys failover') echo 'Failover active' ;;
  '-q show sys ready') printf 'config yes\nlicense yes\nprovision yes\n' ;;
  '-q list sys provision ltm level') echo 'level nominal' ;;
  '-q list sys provision level')
   local m
   for m in ltm apm asm;do printf 'sys provision %s {\n    level nominal\n}\n' "$m";done ;;
  '-q -c cd /; list recursive') echo 'sys provision ltm { }'; if [[ -e held ]]; then echo "$object { }";fi ;;
  '-q -c cd /; list ltm node recursive; list ltm pool recursive; list ltm virtual recursive') ;;
  '-q list sys global-settings hostname') echo 'sys global-settings { hostname test.invalid }' ;;
  '-q -c cd /; list net vlan recursive; list net route-domain recursive; list net self recursive') ;;
  '-q -c create cli transaction; delete cli transaction') echo 'Batch mode transactions are only available in interactive mode';return 1 ;;
  *) return 99 ;;
 esac
}
fake_pty(){
 local normal='user@(ve)(cfg-sync Standalone)(Active)(/Common)(tmos)' cmd body='' answer validated=no
 local proposal="$create" inverse_batch="$remove"
 if [[ -n "$next_create" ]];then proposal+="|$next_create";inverse_batch+="|$next_remove";fi
 printf '%s# ' "$normal"
 while IFS= read -r cmd; do
  printf '%s\r\n' "$cmd"
  case "$cmd" in
   'create cli transaction') ;;
   "$create"|"$remove"|"$next_create"|"$next_remove")
    [[ -n "$cmd" ]] || return 1
    # Refuse only command two of the actual guarded batch after the
    # validation-only control for that direction has already passed.
    if [[ ( "$SYNTHETIC_FAULT" = reject-profile && "$phase" = CREATE && "$cmd" = "$next_create" && "$body" = "$create" ) ||
          ( "$SYNTHETIC_FAULT" = reject-policy && "$phase" = DELETE && "$cmd" = "$next_remove" && "$body" = "$remove" ) ]];then
     printf '%s\n' "$cmd" >> rejected
     printf 'Syntax Error: simulated rejection\r\n[batch mode]%s# ' "$normal"
     continue
    fi
    if [[ -n "$body" ]];then body+='|';fi
    body+="$cmd"
    printf 'Command added to the current transaction\r\n' ;;
   'submit cli transaction validate-only')
    case "$body" in
     "$proposal|$inverse_batch")
      if [[ "$object" == *qa_app ]];then printf '01020036:3: object missing\r\n'
      else printf '01070295:3: combined refusal\r\n';fi ;;
     "$proposal") [[ ! -e held ]] || return 1;validated=yes ;;
     "$inverse_batch")
      if [[ ! -e held ]];then printf '01020036:3: missing\r\n'
      elif [[ "$SYNTHETIC_FAULT" = inverse-control ]];then printf '01070295:3: simulated refusal\r\n'
      else validated=yes;fi ;;
     "$remove") [[ ! -e held ]] || return 1; printf '01020036:3: missing\r\n' ;;
     *) return 1 ;;
    esac ;;
   'submit cli transaction')
    printf '%s\n' "$body" >> submissions
    [[ "$validated" = yes ]] || return 1
    if [[ "$body" = "$proposal" && ! -e held ]];then
     : > held
     if [[ "$SYNTHETIC_FAULT" = partial-create ]];then : > partial;fi
    elif [[ "$body" = "$inverse_batch" && -f held ]];then
     if [[ "$SYNTHETIC_FAULT" = partial-delete ]];then : > partial;else rm -- held || return 1;fi
    else return 1;fi
    printf '%s# ' "$normal";continue ;;
   'delete cli transaction')
    if [[ -n "$body" ]];then
     printf 'Batch mode transaction is not empty, it will be lost, delete it? (y/n) '
     IFS= read -r -N 1 answer && [[ "$answer" = y ]] || return 1
     printf 'y\r\n'
    fi
    printf '%s# ' "$normal";continue ;;
   quit) return 0 ;;
   *) return 1 ;;
  esac
  printf '[batch mode]%s# ' "$normal"
 done
 return 1
}
`;

const linked=accessVectors().find(([id])=>id==='access-pair').slice(1);
const scenarios=[
 ...[...Object.keys(codes),'linked'].map(family=>({family,exit:0,writes:2})),
 ...[['reject-profile',86,0],['partial-create',87,1],['inverse-control',88,1],
  ['reject-policy',89,1],['partial-delete',90,2]].map(([fault,exit,writes])=>({family:'linked',fault,exit,writes}))
];
for(const {family,fault='',exit,writes} of scenarios){
const id=family+(fault?'-'+fault:'');
test(id+(fault?' stops without replay or a restoration receipt':' full simulated guest exchanges both permissions and confirms restoration'),{skip,timeout:180000},async t=>{
 const cwd=mkdtempSync(join(tmpdir(),'studio-detached-synthetic-'));
 t.after(()=>rmSync(cwd,{recursive:true,force:true}));
 const entry=new URL('../lib/plan-runtime.mjs?simulated-'+id,import.meta.url).href;
 let child,stderr='';
 const spawnLocal=(_path,args)=>{
  const loader=args.at(-1);
  assert.ok(loader.startsWith("/bin/bash -c 'IFS= read -r frame"));
  child=spawn(bash,['--noprofile','--norc','--login','-c','export PATH=/usr/bin:/bin; '+loader],{
   cwd,stdio:['pipe','pipe','pipe'],windowsHide:true,timeout:150000,
   env:{HOME:cwd,PATH:'/usr/bin:/bin',SYNTHETIC_FAULT:fault,...(process.platform==='win32'?{SystemRoot:process.env.SystemRoot}:{})}});
  child.stderr.on('data',b=>stderr+=b.toString());
  return child;
 };
 let intercepted=false;
 globalThis.syntheticDetachedSpawn=spawnLocal;
 const loaderHook=registerHooks({resolve(name,ctx,next){
  if(name==='node:child_process'&&ctx.parentURL===entry){
   intercepted=true;
   return {shortCircuit:true,url:'data:text/javascript,export const spawn=globalThis.syntheticDetachedSpawn#'+id};
  }
  return next(name,ctx);
 }});
 const runtime=await import(entry).finally(()=>{loaderHook.deregister();delete globalThis.syntheticDetachedSpawn});
 assert.ok(intercepted);
 const reference={...ref,running:hash('sys provision ltm { }\n'),saved:hash('SAVED\n'),point:hash('guest-simulation'+id)};
 const guest=['-T','-F','/dev/null','-S','/synthetic/socket','-oBatchMode=yes','-oProxyCommand=false','--','root@192.0.2.91'];
 inode=1;
 let launchError;
 const simulateGuest=(args,frame)=>{
  const generated=detachedLifecycleProgram(reference,family);
  const escape=s=>s.replaceAll("'","'\\''");
  assert.ok(frame.includes(escape(generated)));
  const inventory=family==='linked'?linkedInventory():detachedInventory(family);
  assert.ok(generated.includes(inventory));
  const adapted=generated.replace(inventory,'').replace(/lock=\/var\/run\/insight-studio-priority94[\s\S]*?\nguard_snapshot\(\)\{/,
   ()=>appliance+'\nguard_snapshot(){').replace(/coproc LAB \{ [^\n]+/g,'coproc LAB { fake_pty; }')
   .replaceAll('/var/tmp','.');
  assert.doesNotMatch(adapted,/\/bin\/script|\/var\/run|flock |mkdir |rmdir /);
  assert.equal(adapted.match(/coproc LAB \{ fake_pty; \}/g)?.length,2);
  assert.ok(adapted.includes('tmsh(){'));
  return runtime.openGuest(args,frame.replace(escape(generated),()=>escape(adapted)));
 };
 launch=(...args)=>{
  try{return simulateGuest(...args)}catch(error){launchError=error;throw error}
 };
 let callbacks=0;
 try{
  const batches=family==='linked'?linked:pair(family).map(cmd=>[cmd]);
  const execute=()=>detachedLifecycle(guest,()=>{callbacks++;return true},reference,family);
  if(fault){
   await assert.rejects(execute(),{message:writes?'DETACHED_LIFECYCLE_RECOVERY_REQUIRED':'DETACHED_LIFECYCLE_SEQUENCE'});
   await assert.rejects(execute(),/REPLAY/);
  }else{
   const result=await execute();
   assert.deepEqual(result.events,events);
   assert.equal(result.missingDelete,missing.slice(8));
   assert.equal(result.combined,family==='linked'?'REJECTED 01070295:3':codes[family]);
   assert.equal(result.proposal,hash(batches[0].join('\n')));
   assert.equal(result.inverse,hash(batches[1].join('\n')));
   assert.equal(result.status,'RESTORED');
  }
  assert.equal(child.exitCode,exit);
  assert.equal(callbacks,fault?writes+1:4);
  const log=name=>existsSync(join(cwd,name))?readFileSync(join(cwd,name),'utf8').trimEnd().split('\n'):[];
  assert.deepEqual(log('submissions'),batches.slice(0,writes).map(batch=>batch.join('|')));
  assert.deepEqual(log('rejected'),fault.startsWith('reject-')?[batches[writes][1]]:[]);
  assert.equal(existsSync(join(cwd,'held')),!!fault&&writes>0);
  assert.equal(existsSync(join(cwd,'partial')),fault.startsWith('partial-'));
  assert.equal(stderr,'');
 }catch(error){
  if(launchError)throw launchError;
  assert.fail(error.message+' callbacks='+callbacks+' exit='+child?.exitCode+' '+stderr.slice(0,500));
 }
});
}
