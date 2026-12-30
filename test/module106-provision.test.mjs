// Synthetic lab controller and guest only. No remote transport, actual
// lock, shell transaction submitter or BIG-IP command is executed.
import assert from 'node:assert/strict';
import test from 'node:test';
import {registerHooks} from 'node:module';
import {existsSync} from 'node:fs';
import {join} from 'node:path';
import {spawnSync} from 'node:child_process';
import {EventEmitter} from 'node:events';
import {PassThrough,Writable} from 'node:stream';
import {hash} from '../lib/live-verify.mjs';
import {provisionProgram} from './module106-provision.mjs';
import evidence from './rc91-ve-provision-check.json' with {type:'json'};

const bash=process.platform==='win32'?join(process.env.ProgramFiles||'','Git','bin','bash.exe'):'/bin/bash';
const skip=!existsSync(bash)&&'Requires Bash';
const references=['asm,ltm','apm,ltm'].map((modules,i)=>({
 name:'F5BIGIP'+(i+1),modules,disposableCopy:true,target:hash('192.0.2.'+(i+1)),
 point:hash('snapshot'),config:hash('config'),boot:hash('boot'),running:hash('running'),saved:hash('saved')
}));
const target='afm,asm,avr,gtm,ltm';
const common=['afm level nominal','avr level nominal','gtm level nominal'];
const reverse=['gtm level none','avr level none','afm level none'];
const commands=steps=>steps.map(step=>'modify sys provision '+step);
const forward=[commands(common),commands(['apm level none','asm level nominal',...common])];
const inverse=[commands(reverse),commands([...reverse,'asm level none','apm level nominal'])];

test('the three-module history does not cover swapping out APM or prove startup',()=>{
 assert.equal(evidence.validationOnly,true);
 assert.equal(evidence.provisioned,false);
 for(const [i,{modules}] of references.entries()){
  const report=evidence.reports.find(r=>r.modules===modules);
  assert.deepEqual(report.rows.find(r=>r[0]==='afm+avr+gtm'),['afm+avr+gtm','nominal','VALIDATED_DISCARDED']);
  assert.equal([...modules.split(','),'afm','avr','gtm'].sort().join(',')===target,i===0);
 }
});
test('immutable original slot, nominal profile and explicit disposable copy are mandatory',()=>{
 for(const [i,ref] of references.entries()){
  for(const key of Object.keys(ref)){
   const invalid=({name:references[1-i].name,modules:references[1-i].modules,disposableCopy:1})[key]??ref[key]+';x';
   for(const value of [invalid,undefined])assert.throws(()=>provisionProgram({...ref,[key]:value}),/MODULE_COPY_SCOPE/);
  }
  assert.throws(()=>provisionProgram(ref,'extra'),/MODULE_COPY_SCOPE/);
  const script=provisionProgram(ref);
  assert.equal(script.match(/send_line 'submit cli transaction'/g)?.length,1);
  assert.equal(script.match(/timeout --foreground -k 1 30 tmsh -q/g)?.length,2);
  assert.equal(script.match(/timeout -k 2 35 \/bin\/script/g)?.length,2);
  assert.ok(script.includes('commit_copy() (\n  (( $# == '+forward[i].length+' ))'));
  assert.match(script,/send_line 'submit cli transaction validate-only'[\s\S]+guard_submission && send_line 'submit cli transaction'/);
  assert.doesNotMatch(script,/save sys config|load sys config|reboot/);
 }
});

// These stubs feed the real baseline checks and decision sequence. Strip
// every transport and PTY function before invoking a local shell.
const stub=`
set -o pipefail
# Materialize the synthetic supervisor bytes in the child. A deliberate
# early exit must not race a parent writing to a closed stdin (EPIPE).
exec 3< <(printf %s "$permit") 4>&1 </dev/null
mode=PTY
running=running
saved=saved
first="17.5.1.6 0.0.25 nominal Standalone $running ltm network"
[[ $fault != version ]] || first="17.5.1.6 0.0.24 nominal Standalone $running ltm network"
[[ $fault != batch ]] || mode=BATCH
check_baseline(){ [[ $fault != drift || $action != SUBMIT ]]; }
sha256sum(){ echo mock; }
digest(){ read -r line; if [[ "$fault" == saved && "$action" == SUBMIT ]]; then echo changed; else echo saved; fi; }
tmsh(){
 case "$*" in
  '-q list cm device one-line') echo 'cm device local { }'; if [[ $fault == peer ]];then echo 'cm device peer { }';fi;;
  '-q show sys mcp-state') [[ $fault != unready ]] && echo full-config-load-succeed;;
  '-q list sys provision level')
   local mod lvl
   for mod in afm apm asm avr cgnat dos fps gtm ilx lc ltm pem sslo swg urldb;do
    if [[ $mod == afm && $fault == missing ]];then continue;fi
    lvl=none
    if [[ $mod == ltm || $mod == "$current" ]];then lvl=nominal;fi
    if [[ $mod == gtm && $fault == enabled ]];then lvl=nominal;fi
    printf 'sys provision %s {\n    level %s\n}\n' "$mod" "$lvl"
   done
   if [[ $fault == extra ]]; then echo 'sys provision other {'; fi
   if [[ $fault == duplicate ]]; then printf 'sys provision afm {\n    level none\n}\n';fi
   if [[ $fault == failed ]];then return 1;fi;;
  '-q -c cd /; list net vlan recursive;'*) if [[ $fault == populated ]];then echo populated;fi;;
  *) return 97;;
 esac
}
interactive_check(){
 echo "DISCARD $*" >&2
 [[ "$*" != "$reject" ]] || return 1
 echo CLEAN
}
commit_copy(){
 [[ $fault != final ]] && guard_submission || return 1
 echo "SUBMITTED $*" >&2
 [[ $fault != ambiguous ]] && echo CLEAN
}
`;
function simulate(index,fault='',reject='',input='SUBMIT\n'){
 const source=provisionProgram(references[index]);
 const body=source.slice(source.indexOf('\nexpected=$first\n'));
 assert.ok(body.startsWith('\nexpected=$first\n'));
 assert.doesNotMatch(body,/ssh|flock|send_line|submit cli transaction|\/bin\/script/);
 const r=spawnSync(bash,['--noprofile','--norc','-c',stub+body],{
  encoding:'utf8',timeout:30000,windowsHide:true,
  env:{...process.env,permit:input,fault,reject,current:index===0?'asm':'apm'}
 });
 assert.ifError(r.error);
 return r;
}
for(const [i,ref] of references.entries()){
 test(ref.name+' validates forward, inverse and both, then requests only the exact forward changes',{skip},()=>{
  // Git Bash can truncate long -c arguments. Syntax check the full script on stdin.
  const syntax=spawnSync(bash,['--noprofile','--norc','-n'],{input:provisionProgram(ref),encoding:'utf8',timeout:10000});
  assert.ifError(syntax.error);
  assert.equal(syntax.status,0,syntax.stderr);
  const result=simulate(i);
  assert.equal(result.status,0,result.stderr);
  assert.equal(result.stdout,'VALIDATED\nREQUESTED\n');
  const f=forward[i].join(' '),r=inverse[i].join(' ');
  assert.deepEqual(result.stderr.trim().split('\n'),['DISCARD '+f,'DISCARD '+r,'DISCARD '+f+' '+r,'SUBMITTED '+f]);
 });
}
test('incomplete, changed or ambiguous original state never reaches validation',{skip},()=>{
 for(const fault of ['version','batch','peer','unready','missing','duplicate','enabled','extra','failed','populated']){
  const r=simulate(1,fault);
  assert.equal(r.status,fault==='batch'?80:81,fault);
  assert.equal(r.stdout+r.stderr,'',fault);
 }
});
test('every rejected batch stops before host authorization',{skip},()=>{
 const f=forward[1].join(' '),r=inverse[1].join(' ');
 for(const [i,value] of [f,r,f+' '+r].entries()){
  const result=simulate(1,'',value);
  assert.equal(result.status,82+i);
  assert.equal(result.stdout,'');
  assert.equal(result.stderr.trim().split('\n').length,i+1);
  assert.doesNotMatch(result.stderr,/SUBMITTED/);
 }
});
test('a changed preimage or missing host grant blocks and ambiguous submission is never retried',{skip},()=>{
 for(const [fault,token] of [['final'],['saved'],['drift'],['','NO\n'],['',''],['ambiguous']]){
  const r=simulate(0,fault,'',token);
  assert.equal(r.status,85,fault);
  assert.doesNotMatch(r.stdout,/REQUESTED/);
  assert.equal(r.stderr.match(/SUBMITTED/g)?.length??0,fault==='ambiguous'?1:0);
 }
});

// Substitute a private in-memory transport and fake Linux process/socket.
// Only this single imported test instance sees those dependencies.
test('controller binds both confirmations and never retries or asserts production approval',async()=>{
 const url=new URL('./module106-provision.mjs?synthetic',import.meta.url);
 const module=text=>'data:text/javascript,'+encodeURIComponent(text);
 const runtime=module('export let openGuest; export function use(fn){openGuest=fn}');
 const mock=new Map([
  ['../lib/plan-runtime.mjs',runtime],['node:process',module("export default {platform:'linux',getuid:()=>9}")],
  ['node:fs',module("export {readFileSync} from 'node:fs'; export const realpathSync=s=>s,lstatSync=()=>({uid:9,mode:0o700,isSocket:()=>true,dev:1,ino:2})")]
 ]);
 const hooks=registerHooks({resolve(specifier,context,next){
  if(context.parentURL===url.href&&mock.has(specifier))return {shortCircuit:true,url:mock.get(specifier)};
  return next(specifier,context);
 }});
 let provision;
 try{({provision}=await import(url.href))}finally{hooks.deregister()}
 const {use}=await import(runtime);
 for(const [i,ref] of references.entries()){
  const guest=['-T','-F','/dev/null','-S','/mock/socket','-oBatchMode=yes','-oProxyCommand=false','--','root@192.0.2.'+(i+1)];
  await assert.rejects(provision([...guest,'extra'],()=>assert.fail(),ref),/MODULE_COPY_SCOPE/);
  for(const fault of ['first','second','baseline','validation','drift','ack','trailing','']){
   let confirmations=0,writes='',opens=0;
   const reference={...ref,point:hash(fault)};
   use((args,script)=>{
    opens++;
    assert.deepEqual(args,guest);
    assert.ok(script.startsWith("exec timeout -k 3 180 /bin/bash -c '"));
    const child=new EventEmitter();
    child.stdout=new PassThrough();
    child.stdin=new Writable({
     write(data,_,done){writes+=data.toString();done()},
     final(done){
      if(writes==='SUBMIT\n'&&fault!=='ack')child.stdout.write('REQUESTED\n');
      if(fault==='trailing')child.stdout.write('extra\n');
      child.stdout.end();done();setImmediate(()=>child.emit('close',0));
     }
    });
    const running=fault==='baseline'?ref.saved:ref.running;
    child.stdout.write('PTY 17.5.1.6 0.0.25 nominal Standalone '+running+' '+hash('ltm')+' '+hash('net')+'\n');
    child.stdout.write(fault==='validation'?'INCONCLUSIVE\n':'VALIDATED\n');
    return child;
   });
   const run=provision(guest,async()=>{
    confirmations++;
    if(fault==='drift'&&confirmations===2)reference.config=hash('changed');
    return fault!==(confirmations===1?'first':'second');
   },reference);
   if(fault){
    const reason=({baseline:'BASELINE',validation:'VALIDATION',drift:'SCOPE',ack:'SUBMISSION_UNKNOWN',trailing:'SUBMISSION_UNKNOWN'})[fault]??'ISOLATION';
    await assert.rejects(run,{message:'MODULE_COPY_'+reason});
   }else{
    const result=await run;
    assert.deepEqual(result,{result:'REQUESTED',version:'17.5.1.6',build:'0.0.25',prior:ref.modules,requested:target,
     forward:hash(forward[i].join('\n')),inverse:hash(inverse[i].join('\n')),validatedAndDiscarded:3,
     provisioningVerified:false,rollbackVerified:false,productionApproved:false,deploymentEnabled:false});
   }
   assert.equal(confirmations,['first','baseline','validation'].includes(fault)?1:2);
   assert.equal(writes,['ack','trailing',''].includes(fault)?'SUBMIT\n':'');
   await assert.rejects(provision(guest,()=>assert.fail(),reference),/MODULE_COPY_REPLAY/);
   assert.equal(opens,fault==='first'?0:1);
  }
 }
});
