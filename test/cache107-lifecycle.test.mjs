// No appliance, sockets or controller state. Only the generated shell
// syntax, a stubbed guest and an in-memory supervisor are exercised.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {EventEmitter} from 'node:events';
import {existsSync,readFileSync} from 'node:fs';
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
const scopes={cache:'d720612237d8dee4375b2f64c4ba359f8bd0e558a77a51eac31afdf65f83b033',
 resolver:'92acb18ece3bc96da5eaefa8c6f75c42b0abc9a3f353c09003633117b855b095'};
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
   assert.match(code,/tmsh -q -c "cd \/; list recursive ltm dns cache \$kind"/);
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
 const result=spawnSync(bash,['--noprofile','--norc','-c',stub+'\n'+sequence],{input,encoding:'utf8',timeout:30000,
  env:{...process.env,create,remove,object:remove.slice(7),fault,running:ref.running,saved:ref.saved,changed:hash('changed')}});
 assert.ifError(result.error);
 return result;
}
test('complete environment and untouched-object projections reject saved drift, unexpected fields and siblings',{skip},()=>{
 const definitions=body.slice(0,body.indexOf('\nexpected=$first\n'));
 const cases=[
  'environment && owned || exit 1',
  'for fault in lost levels saved; do if environment; then exit 2;fi;done',
  'for fault in sibling wrong-description; do if owned;then exit 3;fi;done'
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
