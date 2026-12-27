import {registerHooks} from 'node:module';
import {EventEmitter} from 'node:events';
import {PassThrough,Writable} from 'node:stream';
import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {hash} from '../lib/live-verify.mjs';
import {provision,provisionProgram} from './attended-waf-copy.mjs';

const ref={name:'F5BIGIP2',modules:'apm,ltm',disposableCopy:true,target:hash('192.0.2.2'),
 running:hash('running'),boot:hash('boot'),saved:hash('saved'),config:hash('config'),point:hash('snapshot')};
const script=provisionProgram(ref);
const shell={skip:process.platform!=='linux'};
const forward='modify sys provision apm level none modify sys provision asm level nominal';
const inverse='modify sys provision asm level none modify sys provision apm level nominal';

test('only the F5BIGIP2 disposable copy with the enrolled APM baseline is eligible',async()=>{
 for(const field of Object.keys(ref)){
  const value=({name:'F5BIGIP1',modules:'asm,ltm',disposableCopy:1})[field]??ref[field]+'; extra';
  assert.throws(()=>provisionProgram({...ref,[field]:value}),/WAF_COPY_SCOPE/);
  assert.throws(()=>provisionProgram({...ref,[field]:undefined}),/WAF_COPY_SCOPE/);
 }
 assert.throws(()=>provisionProgram(ref,'extra'),/WAF_COPY_SCOPE/);
 const wrong=['-T','-F','/dev/null','-S','/unused','-oBatchMode=yes','-oProxyCommand=false','--','root@192.0.2.3'];
 for(const args of [wrong,[...wrong.slice(0,-1),'root@192.0.2.2','extra']]){
  await assert.rejects(provision(args,()=>assert.fail(),ref),/WAF_COPY_SCOPE/);
 }
});

test('copy PTY validates before its only guarded submission, and bounds transaction lifetime',shell,()=>{
 const syntax=spawnSync('/bin/bash',['-n','-c',script],{timeout:3000,encoding:'utf8'});
 assert.equal(syntax.status,0,syntax.stderr);
 const commit=script.slice(script.indexOf('commit_copy() ('),script.indexOf('exec 3<&0'));
 assert.match(commit,/\(\( \$# == 2 \)\)/);
 assert.match(commit,/send_line 'submit cli transaction validate-only'[\s\S]+guard_submission && send_line 'submit cli transaction'/);
 assert.equal(script.match(/send_line 'submit cli transaction'/g)?.length,1);
 assert.equal(script.match(/timeout --foreground -k 1 30 tmsh -q/g)?.length,2);
 assert.equal(script.match(/timeout -k 2 35 \/bin\/script/g)?.length,2);
 assert.doesNotMatch(script,/save sys config|load sys config|reboot/);
});

// Never execute the transport, live lock or PTY. Exercise just the fixed decision
// flow, replacing every appliance operation with an in-memory test double.
function simulate(fault='',token='SUBMIT\n',reject=''){
 const offset=script.indexOf('\nexpected=$first\n');
 assert.ok(offset>0);
 const body=script.slice(offset);
 assert.doesNotMatch(body,/ssh|flock|send_line|submit cli transaction|\/bin\/script/);
 const stub=`
set -o pipefail
exec 3<&0 4>&1 </dev/null
mode=PTY
running=running
saved=saved
first="17.5.1.6 0.0.25 nominal Standalone $running ltm network"
[[ $fault != version ]] || first="17.5.1.6 0.0.24 nominal Standalone $running ltm network"
[[ $fault != transport ]] || mode=BATCH
check_baseline(){ [[ $fault != drift || $action != SUBMIT ]]; }
sha256sum(){ echo mock; }
digest(){ cat >/dev/null; if [[ "$fault" == saved && "$action" == SUBMIT ]]; then echo changed; else echo saved; fi; }
tmsh(){
 case "$*" in
  '-q list cm device one-line') echo self; if [[ $fault == cluster ]];then echo peer; fi;;
  '-q show sys mcp-state') [[ $fault != unready ]] && echo full-config-load-succeed;;
  '-q list sys provision level')
   local asm=none
   [[ $fault != provision ]] || asm=nominal
   printf 'sys provision apm {\n    level nominal\n}\nsys provision asm {\n    level %s\n}\nsys provision ltm {\n    level nominal\n}\n' "$asm"
   if [[ $fault == extra ]]; then printf 'sys provision afm {\n    level minimum\n}\n';fi
   if [[ $fault == incomplete ]]; then echo 'sys provision afm {';fi;;
  '-q -c cd /; list net vlan recursive;'*) if [[ $fault == services ]]; then echo populated;fi;;
  *) return 7;;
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
 const r=spawnSync('/bin/bash',['-c',stub+body],{input:token,encoding:'utf8',timeout:3000,
  env:{PATH:'/usr/bin:/bin',fault,reject}});
 assert.ifError(r.error);
 return r;
}
test('synthetic clone validates and discards forward, inverse and combined before forwarding only the fixed change',shell,()=>{
 const result=simulate();
 assert.equal(result.status,0,result.stderr);
 assert.equal(result.stdout,'VALIDATED\nREQUESTED\n');
 assert.deepEqual(result.stderr.trim().split('\n'),['DISCARD '+forward,'DISCARD '+inverse,
  'DISCARD '+forward+' '+inverse,'SUBMITTED '+forward]);
});

test('an unexpected appliance state or missing host confirmation prevents submission',shell,()=>{
 for(const fault of ['version','transport','cluster','unready','provision','extra','incomplete','services','drift','saved','final']){
  const result=simulate(fault);
  assert.equal(result.status,['drift','saved','final'].includes(fault)?85:81,fault);
  assert.doesNotMatch(result.stderr,/SUBMITTED/,fault);
  assert.doesNotMatch(result.stdout,/REQUESTED/,fault);
 }
 for(const token of ['','NO\n','SUBMIT additional\n']){
  const result=simulate('',token);
  assert.equal(result.status,85);
  assert.equal(result.stdout,'VALIDATED\n');
  assert.doesNotMatch(result.stderr,/SUBMITTED/);
 }
});
test('each rejected validation stops before the next stage and before host confirmation',shell,()=>{
 for(const [index,reject] of [forward,inverse,forward+' '+inverse].entries()){
  const result=simulate('','SUBMIT\n',reject);
  assert.equal(result.status,82+index);
  assert.equal(result.stdout,'');
  assert.equal(result.stderr.trim().split('\n').length,index+1);
  assert.doesNotMatch(result.stderr,/SUBMITTED/);
 }
});
test('an unacknowledged submit never claims success or retries',shell,()=>{
 const result=simulate('ambiguous');
 assert.equal(result.status,85);
 assert.equal(result.stdout,'VALIDATED\n');
 assert.equal(result.stderr.match(/SUBMITTED/g)?.length,1);
});

// Load a private copy using a synthetic socket and a scripted child process.
// No network, PTY or device action is taken in these controller checks.
test('the controller checks copy isolation twice and never certifies rollback or startup from an acknowledgement',shell,async()=>{
 const url=new URL('./attended-waf-copy.mjs?mock-copy',import.meta.url);
 const transport='data:text/javascript,'+encodeURIComponent('export let openGuest; export function setGuest(fn){openGuest=fn}');
 const socket='data:text/javascript,'+encodeURIComponent(`
  export {readFileSync} from 'node:fs';
  export const realpathSync=s=>s;
  export const lstatSync=()=>({dev:1,ino:2,uid:process.getuid(),mode:0o700,isSocket:()=>true});`);
 const hook=registerHooks({resolve(specifier,context,next){
  if(context.parentURL===url.href){
   if(specifier==='../lib/plan-runtime.mjs')return {shortCircuit:true,url:transport};
   if(specifier==='node:fs')return {shortCircuit:true,url:socket};
  }
  return next(specifier,context);
 }});
 let controller;
 try{controller=await import(url.href)}finally{hook.deregister()}
 const {setGuest}=await import(transport);
 const args=['-T','-F','/dev/null','-S','/mock/socket','-oBatchMode=yes','-oProxyCommand=false','--','root@192.0.2.2'];
 for(const fault of ['first','second','drift','wrong-baseline','missing-ack','']){
  let confirmations=0,opens=0,dispatched='';
  const reference={...ref};
  setGuest((guest,code)=>{
   opens++;
   assert.deepEqual(guest,args);
   assert.ok(code.startsWith("exec timeout -k 3 180 /bin/bash -c '"));
   const child=new EventEmitter();
   child.stdout=new PassThrough();
   child.stdin=new Writable({
    write(chunk,_enc,done){dispatched+=chunk.toString();done()},
    final(done){
     if(dispatched==='SUBMIT\n'&&fault!=='missing-ack')child.stdout.write('REQUESTED\n');
     child.stdout.end();done();setImmediate(()=>child.emit('close',0));
    }
   });
   const baseline=fault==='wrong-baseline'?ref.saved:ref.running;
   child.stdout.write('PTY 17.5.1.6 0.0.25 nominal Standalone '+baseline+' '+hash('ltm')+' '+hash('net')+'\nVALIDATED\n');
   return child;
  });
  const attempt=controller.provision(args,async()=>{
   confirmations++;
   if(confirmations===2&&fault==='drift')reference.point=hash('replaced');
   return confirmations===1?fault!=='first':fault!=='second';
  },reference);
  if(fault){
   const reason=({'wrong-baseline':'BASELINE','missing-ack':'SUBMISSION_UNKNOWN',drift:'SCOPE'})[fault]??'ISOLATION';
   await assert.rejects(attempt,{message:'WAF_COPY_'+reason});
  }else{
   const result=await attempt;
   assert.equal(result.result,'REQUESTED');
   assert.equal(result.requested,'asm,ltm');
   for(const key of ['provisioningVerified','rollbackVerified','productionApproved','deploymentEnabled'])assert.equal(result[key],false);
  }
  assert.equal(opens,fault==='first'?0:1);
  assert.equal(confirmations,['first','wrong-baseline'].includes(fault)?1:2);
  assert.equal(dispatched,['missing-ack',''].includes(fault)?'SUBMIT\n':'');
 }
});
