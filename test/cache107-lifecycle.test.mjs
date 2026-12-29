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
import {cacheVectors} from './cache107.mjs';
import {cacheLifecycleProgram,cacheLifecycleScope} from './cache107-lifecycle.mjs';
import {trialProfile} from './profile107.mjs';

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const ref={name:'F5BIGIP1',modules:trialProfile,disposableCopy:true,target:hash('192.0.2.91'),
 config:hash('configuration'),point:hash('isolated-copy'),boot:hash('boot'),saved:hash('saved'),running:hash('running')};
const events=['READY CREATE','READBACK','INVERSE_VALIDATED','READY DELETE','RESTORED'];
const scopes={cache:'9ac1b80ca02527d906d19c3de66a83214b9c7ee08481f6090002739c735acb4c',
 resolver:'ec502c7e5814b79eebce0975a90f3e1c8063843f754a6403dd281d9056446b8c'};
const pair=family=>cacheVectors('empty').find(([id])=>id===family+'-exact').slice(1).flat();
test('a single fixed scope binds the original wizard command, its exact inverse and copy identity',()=>{
 for(const family of Object.keys(scopes)){
  const [create,remove]=pair(family);
  assert.equal(cacheLifecycleScope(family),scopes[family]);
  for(const name of ['F5BIGIP1','F5BIGIP2']){
   const code=cacheLifecycleProgram({...ref,name},family);
   assert.ok(code.includes("create='"+create+"'\nremove='"+remove+"'"));
   assert.equal(code.match(/send_line 'submit cli transaction'/g)?.length,1);
   assert.match(code,/commit_cache\(\) \(\n  \(\( \$# == 1 \)\)/);
   assert.match(code,/guard_submission "\$@" && send_line 'submit cli transaction'/);
   assert.equal(code.match(/result=\$\(commit_cache /g)?.length,2);
   assert.doesNotMatch(code,/load sys config|save sys config|commit_current|commit_priority|reboot|probe_pair/);
   assert.doesNotMatch(code,/list recursive ltm dns cache/);
   assert.equal(code.match(/tmsh -q -c "cd \/Common; list ltm dns cache \$kind"/g)?.length,2);
   assert.equal(code.match(/tmsh -q -c 'cd \/; list recursive' <\/dev\/null 2>&1/g)?.length,2);
   assert.match(code,/environment && retained_cache && owned && guard_snapshot/);
  }
 }
 for(const key of Object.keys(ref))assert.throws(()=>cacheLifecycleProgram({...ref,[key]:undefined},'cache'));
 for(const patch of [{disposableCopy:false},{name:'other'},{modules:'asm,ltm'},{modules:'apm,ltm'},
  {saved:'x'.repeat(64)},{boot:ref.boot+'\n'},{inverse:'other'}])
  assert.throws(()=>cacheLifecycleProgram({...ref,...patch},'resolver'));
 for(const family of [null,{},'app','cache-exact','resolver; command','__proto__']){
  assert.throws(()=>cacheLifecycleScope(family));
  assert.throws(()=>cacheLifecycleProgram(ref,family));
 }
 assert.throws(()=>cacheLifecycleProgram(ref,'cache','other'));
});
test('both complete programs parse under Bash without executing',{skip},()=>{
 for(const family of Object.keys(scopes)){
  const s=spawnSync(bash,['--noprofile','--norc','-n'],{input:cacheLifecycleProgram(ref,family),encoding:'utf8',timeout:10000});
  assert.ifError(s.error);
  assert.equal(s.status,0,s.stderr);
 }
});
test('readiness consumes the full failover response, preserving producer failures under pipefail',{skip},()=>{
 const generated=cacheLifecycleProgram(ref,'cache');
 const guard=generated.match(/guard_snapshot\(\)\{[\s\S]*?\n\}/)?.[0];
 assert.ok(guard);
 const synthetic=[
  'set -o pipefail','check_lock(){ :; }','same(){ :; }',guard,
  'tmsh(){',
  ' case "$*" in',
  '  "-q show sys failover")',
  '   echo "Failover $role"; printf "%262144s\\n" ""; return "$status" ;;',
  '  "-q show sys ready") printf "config yes\\nlicense yes\\nprovision yes\\n" ;;',
  '  *) return 1 ;;',' esac','}',
  'role=active; status=0; guard_snapshot || exit 1',
  'status=1; if guard_snapshot;then exit 2;fi',
  'status=0; role=standby; if guard_snapshot;then exit 3;fi'
 ].join('\n');
 const result=spawnSync(bash,['--noprofile','--norc'],{input:synthetic,encoding:'utf8',timeout:10000});
 assert.ifError(result.error);
 assert.equal(result.stdout,'');
 assert.equal(result.status,0,result.stderr);
});

// Exercise the production sequence and post-image filter alone. Model a
// transition only immediately after a successful mock submit. No lock,
// temporary files, SSH, PTY or appliance commands are run by this shell.
const body=readFileSync(new URL('cache107-lifecycle.sh',import.meta.url),'utf8').replaceAll('\r\n','\n');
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
 'empty_caches(){ [[ $state != held && $fault != conflict ]]; }',
 'retained_cache(){ [[ $state == held && $fault != misread ]]; }',
 'tmsh(){',
 ' case "$*" in',
 '  "-q show sys mcp-state") echo full-config-load-succeed ;;',
 '  "-q list cm device one-line") echo "cm device one { }" ;;',
 '  "-q -c cd /; list recursive")',
 '   echo BASE; echo "$object {"',
 '   if [[ $fault == wrong-description ]];then echo "    description Changed"; else echo "    description Regional";fi',
 '   if [[ $object == *studio_resolver && $fault != no-route ]];then',
 '    if [[ $fault == wrong-route ]];then echo "    route-domain Common/1";else echo "    route-domain Common/0";fi',
 '   elif [[ $fault == extra-route ]];then echo "    route-domain Common/0";fi',
 '   echo "}"',
 '   if [[ $fault == sibling ]]; then echo EXTRA; fi ;;',
 '  *) return 1 ;;',' esac','}',
 'sha256sum(){ echo FILES; }',
 'digest(){ local a b; read -r a; if read -r b;then return 1;fi',
 ' if [[ $a == FILES && $fault != saved ]];then echo "$saved";elif [[ $a == BASE ]];then echo "$running";fi',
 '}',
 'interactive_check(){',
 ' if [[ "$*" == "$create" ]];then [[ $fault != forward ]] || return 1;echo CLEAN',
 ' elif [[ "$*" == "$remove" && $state == held ]];then [[ $fault != inverse ]] || return 1;echo CLEAN',
 ' elif [[ "$*" == "$create $create" ]];then echo "REJECTED 01020066:3"',
 ' elif [[ "$*" == "$remove" || "$*" == "$create $remove" ]];then',
 '  [[ $fault != mismatch ]] || return 1;echo "REJECTED 01020036:3"',
 ' else return 1;fi','}',
 'commit_cache(){',
 ' guard_submission "$@" || return 1; echo "DISPATCH $*" >&2',
 ' [[ $fault != "$phase" ]] || return 1; echo CLEAN','}'
].join('\n');
function simulate(family,fault='',input='SUBMIT CREATE\nSUBMIT DELETE\n'){
 const [create,remove]=pair(family);
 // The inventory pipelines themselves have a separate test below. Keep
 // repeated protocol simulations free of expensive pipeline forks.
 const sequence=body.replace('\nexpected=$first\n',[
  '\nenvironment(){ check_lock && levels && [[ $fault != saved ]]; }',
  'owned(){ [[ $fault != wrong-description && $fault != sibling ]]; }',
  'same(){ [[ $state != restored || $fault != residue ]]; }',
  'expected=$first\n'
 ].join('\n')).replace('expected=$(snapshot) && retained','state=held\nexpected=$(snapshot) && retained')
  .replace('expected=$first\nbaseline && sleep','state=restored\nexpected=$first\nbaseline && sleep');
 const result=spawnSync(bash,['--noprofile','--norc','-c',// Some failure controls close stdin before a parent can write to it.
  // Feed the exact synthetic bytes inside Bash, preserving EOF and no-final-LF cases.
  'exec < <(printf "%s" "$SIMULATED_INPUT")\n'+stub+'\n'+sequence],{encoding:'utf8',timeout:30000,
  env:{...process.env,SIMULATED_INPUT:input,create,remove,object:remove.slice(7),fault,running:ref.running,saved:ref.saved,changed:hash('changed')}});
 assert.ifError(result.error);
 return result;
}
test('complete environment and untouched-object projections reject saved drift, unexpected fields and siblings',{skip},()=>{
 const definitions=body.slice(0,body.indexOf('\nexpected=$first\n'));
 const cases=[
  'environment && owned || exit 1',
  'for fault in lost levels saved; do if environment; then exit 2;fi;done',
  'for fault in sibling wrong-description extra-route; do if owned;then exit 3;fi;done',
  'object="'+pair('resolver')[1].slice(7)+'"; fault=; owned || exit 4',
  'for fault in sibling wrong-description no-route wrong-route; do if owned;then exit 5;fi;done'
 ].join('\n');
 const result=spawnSync(bash,['--noprofile','--norc','-c',[stub,definitions,cases].join('\n')],
  {encoding:'utf8',timeout:30000,env:{...process.env,object:pair('cache')[1].slice(7),fault:'',running:ref.running,saved:ref.saved}});
 assert.ifError(result.error);
 assert.equal(result.status,0,result.stderr);
});
test('synthetic guest confirms both phases and verifies clean removal',{skip},()=>{
 for(const family of Object.keys(scopes)){
  const r=simulate(family);
  assert.equal(r.status,0,r.stdout+r.stderr);
  assert.deepEqual(r.stdout.trim().split('\n'),events);
  assert.deepEqual(r.stderr.trim().split('\n'),pair(family).map(cmd=>'DISPATCH '+cmd));
 }
});
test('lost guards, changed snapshots and uncertain submits never lead to a blind retry',{skip},()=>{
 for(const [fault,dispatched,permit] of [
  ['lost',0],['levels',0],['conflict',0],['saved',0],['forward',0],['mismatch',0],['drift',0],
  ['',0,'SUBMIT DELETE\n'],['CREATE',1],['wrong-description',1],['sibling',1],['changed-network',1],
  ['misread',1],['inverse',1],['',1,'SUBMIT CREATE\n'],['DELETE',2],['residue',2]
 ]){
  const result=simulate('cache',fault,permit);
  assert.notEqual(result.status,0,fault);
  assert.doesNotMatch(result.stdout,/RESTORED/);
  assert.deepEqual(result.stderr.split('\n').filter(Boolean),pair('cache').slice(0,dispatched).map(cmd=>'DISPATCH '+cmd),fault);
 }
});

const subject=new URL('cache107-lifecycle.mjs?synthetic',import.meta.url).href;
let launch,inode;
globalThis.syntheticCacheTransport={open:(...args)=>launch(...args),stat:()=>({uid:7,mode:0o600,dev:1,ino:inode,isSocket:()=>true})};
const mock={
 'node:process':'export default {platform:"linux",getuid:()=>7}',
 'node:fs':'export {readFileSync} from "node:fs";export const lstatSync=globalThis.syntheticCacheTransport.stat,realpathSync=x=>x;',
 '../lib/plan-runtime.mjs':'export const openGuest=globalThis.syntheticCacheTransport.open;'
};
const hooks=registerHooks({resolve(name,ctx,next){
 if(ctx.parentURL===subject&&Object.hasOwn(mock,name))return {shortCircuit:true,url:'data:text/javascript,'+encodeURIComponent(mock[name])};
 return next(name,ctx);
}});
const {cacheLifecycle}=await import(subject).finally(()=>{hooks.deregister();delete globalThis.syntheticCacheTransport});
let runNumber=0;
function supervisor({fail=0,drift=0,lines=events,code=0}={}){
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
  child.stdout.end(['PTY 17.5.1.6 0.0.25 nominal Standalone '+ref.running+' '+hash('ltm')+' '+hash('network'),...lines].join('\n')+'\n');
  return child;
 };
 return {sent,run:()=>cacheLifecycle(guest,approve,refCopy,'cache'),count:()=>confirms};
}
test('supervisor permits are one-shot, bound to the same socket and mandatory before each write',async()=>{
 const ok=supervisor(),result=await ok.run();
 assert.deepEqual(ok.sent,['SUBMIT CREATE\n','SUBMIT DELETE\n']);
 assert.equal(ok.count(),4);
 assert.equal(result.status,'RESTORED');
 assert.equal(result.combined,'REJECTED 01020036:3');
 assert.deepEqual(result.events,events);
 for(const key of ['trafficVerified','deploymentEnabled','productionApproved'])assert.equal(result[key],false);
 await assert.rejects(ok.run(),/REPLAY/);
 for(const [patch,count] of [[{fail:1},0],[{fail:2},0],[{fail:3},1],[{fail:4},2],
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
cache_listing(){
 [[ -e held ]] || return 0
 if [[ $object == *studio_resolver ]];then
  echo "ltm dns cache resolver $1studio_resolver {"
  echo "    description Regional"
  echo "    route-domain $1""0"
 else
  echo "ltm dns cache transparent $1studio_cache {"
  echo "    description Regional"
 fi
 echo "}"
}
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
  '-q -c cd /; list recursive') echo 'sys provision ltm { }'; echo 'ltm dns cache global-settings { }'; cache_listing Common/ ;;
  '-q -c cd /Common; list ltm dns cache transparent') if [[ $object == *studio_cache ]];then cache_listing '';fi ;;
  '-q -c cd /Common; list ltm dns cache resolver') if [[ $object == *studio_resolver ]];then cache_listing '';fi ;;
  '-q -c cd /Common; list ltm dns cache validating-resolver') ;;
  '-q -c cd /; list recursive ltm dns cache transparent') return 0 ;;
  '-q -c cd /; list ltm node recursive; list ltm pool recursive; list ltm virtual recursive') ;;
  '-q list sys global-settings hostname') echo 'sys global-settings { hostname test.invalid }' ;;
  '-q -c cd /; list net vlan recursive; list net route-domain recursive; list net self recursive') ;;
  '-q -c create cli transaction; delete cli transaction') echo 'Batch mode transactions are only available in interactive mode';return 1 ;;
  *) return 99 ;;
 esac
}
fake_pty(){
 local normal='user@(ve)(cfg-sync Standalone)(Active)(/Common)(tmos)' cmd body='' answer validated=no
 printf '%s# ' "$normal"
 while IFS= read -r cmd; do
  printf '%s\r\n' "$cmd"
  case "$cmd" in
   'create cli transaction') ;;
   "$create"|"$remove")
    body="$body$cmd"
    printf 'Command added to the current transaction\r\n' ;;
   'submit cli transaction validate-only')
    case "$body" in
     "$create$create") printf '01020066:3: duplicate fixture\r\n' ;;
     "$create$remove") printf '01020036:3: object missing\r\n' ;;
     "$create") [[ ! -e held ]] || return 1;validated=yes ;;
     "$remove") if [[ -e held ]]; then validated=yes;else printf '01020036:3: missing\r\n';fi ;;
     *) return 1 ;;
    esac ;;
   'submit cli transaction')
    [[ "$validated" = yes ]] || return 1
    if [[ "$body" = "$create" && ! -e held ]];then
     : > held
    elif [[ "$body" = "$remove" && -f held ]];then
     rm -- held || return 1
    else return 1;fi
    echo "$body" >> submissions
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

for(const family of Object.keys(scopes))test(family+' full simulated guest exchanges both permissions and confirms restoration',{skip,timeout:180000},async t=>{
 const cwd=mkdtempSync(join(tmpdir(),'studio-cache-synthetic-'));
 t.after(()=>rmSync(cwd,{recursive:true,force:true}));
 const entry=new URL('../lib/plan-runtime.mjs?simulated-'+family,import.meta.url).href;
 let child,stderr='';
 const spawnLocal=(_path,args)=>{
  const loader=args.at(-1);
  assert.ok(loader.startsWith("/bin/bash -c 'IFS= read -r frame"));
  child=spawn(bash,['--noprofile','--norc','--login','-c','export PATH=/usr/bin:/bin; '+loader],{
   cwd,stdio:['pipe','pipe','pipe'],windowsHide:true,timeout:150000,
   env:{HOME:cwd,PATH:'/usr/bin:/bin',...(process.platform==='win32'?{SystemRoot:process.env.SystemRoot}:{})}});
  child.stderr.on('data',b=>stderr+=b.toString());
  return child;
 };
 let intercepted=false;
 globalThis.syntheticCacheSpawn=spawnLocal;
 const loaderHook=registerHooks({resolve(name,ctx,next){
  if(name==='node:child_process'&&ctx.parentURL===entry){
   intercepted=true;
   return {shortCircuit:true,url:'data:text/javascript,export const spawn=globalThis.syntheticCacheSpawn#'+family};
  }
  return next(name,ctx);
 }});
 const runtime=await import(entry).finally(()=>{loaderHook.deregister();delete globalThis.syntheticCacheSpawn});
 assert.ok(intercepted);
 const reference={...ref,running:hash('sys provision ltm { }\nltm dns cache global-settings { }\n'),saved:hash('SAVED\n'),point:hash('guest-simulation'+family)};
 const guest=['-T','-F','/dev/null','-S','/synthetic/socket','-oBatchMode=yes','-oProxyCommand=false','--','root@192.0.2.91'];
 inode=1;
 launch=(args,frame)=>{
  const generated=cacheLifecycleProgram(reference,family);
  const escape=s=>s.replaceAll("'","'\\''");
  assert.ok(frame.includes(escape(generated)));
  const adapted=generated.replace(/lock=\/var\/run\/insight-studio-priority94[\s\S]*?\nguard_snapshot\(\)\{/,
   ()=>appliance+'\nguard_snapshot(){').replace(/coproc LAB \{ [^\n]+/g,'coproc LAB { fake_pty; }')
   .replaceAll('/var/tmp','.');
  assert.doesNotMatch(adapted,/\/bin\/script|\/var\/run|flock |mkdir |rmdir /);
  assert.equal(adapted.match(/coproc LAB \{ fake_pty; \}/g)?.length,2);
  assert.ok(adapted.includes('tmsh(){'));
  return runtime.openGuest(args,frame.replace(escape(generated),()=>escape(adapted)));
 };
 let callbacks=0;
 try{
  const result=await cacheLifecycle(guest,()=>{callbacks++;return true},reference,family);
  assert.deepEqual(result.events,events);
  assert.equal(callbacks,4);
  assert.deepEqual(readFileSync(join(cwd,'submissions'),'utf8').trimEnd().split('\n'),pair(family));
  assert.equal(existsSync(join(cwd,'held')),false);
  assert.equal(stderr,'');
 }catch(error){
  assert.fail(error.message+' callbacks='+callbacks+' exit='+child?.exitCode+' '+stderr.slice(0,500));
 }
});
