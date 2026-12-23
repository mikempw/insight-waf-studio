import test from 'node:test';
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {accessScript,accessResult,accessReference,accessExtrasReference,accessTransport} from './rc88-access.mjs';
import {groups} from './rc29-module-groups.mjs';
import {selectCases} from './ve-corpus.mjs';
import {teardown} from './qualification-recovery.mjs';

const stamp='17.5.1.6 0.0.25 nominal Standalone'+(' '+'1'.repeat(64)).repeat(3);
const binding={host:'192.0.2.8',modules:'apm,ltm',snapshot:stamp};
const transport=['-S','/tmp/fake.socket','-oBatchMode=yes','-oProxyCommand=false','-T','-F','/dev/null',
 '-oGlobalKnownHostsFile=/dev/null','-oStrictHostKeyChecking=yes','-oUpdateHostKeys=no',
 '-oUserKnownHostsFile=/tmp/fake.keys','-oNumberOfPasswordPrompts=1',
 '-oPreferredAuthentications=keyboard-interactive','--','root@'+binding.host];
test('only the APM + LTM transport and exact fixture bytes are eligible',()=>{
 assert.deepEqual(accessTransport(transport,binding),transport);
 for(const change of [{host:'192.0.2.9'},{modules:'apm,asm,ltm,swg'},{snapshot:stamp+' x'},
  {snapshot:stamp.replace('17.5','21.1')},{commands:[]}]){
  assert.throws(()=>accessTransport(transport,{...binding,...change}));
 }
 for(const i of [0,1,3,8,10,14])assert.throws(()=>accessTransport(transport.with(i,'none'),binding));
 const original=groups.filtering.inputs.swg;
 try{
  groups.filtering.inputs.swg+=' ';
  assert.throws(()=>accessScript());
  assert.throws(()=>accessReference());
 }finally{groups.filtering.inputs.swg=original}
});

const probe=['probe.sh','interactive.sh','transport-probe.sh'].map(name=>
 readFileSync(new URL('../offline/src/'+name,import.meta.url),'utf8').replaceAll('\r\n','\n')).join('\n');
import {diagnosticProbe} from './rc88-access.mjs';
const stub=String.raw`
mode=PTY
first="$stamp"
count=0
echo "PTY $first"
snapshot(){
 if [[ $fault = drift && $count -gt 0 ]]; then echo changed; else echo "$first"; fi
}
tmsh(){
 case "$*" in
 '-q list sys provision level')
   printf 'sys provision apm {\n level nominal\n}\nsys provision ltm {\n level nominal\n}\n'
   if [[ $fault = modules ]]; then printf 'sys provision sslo {\n level nominal\n}\n'; fi;;
 '-q -c list apm log-setting')
   if [[ $fault = missing ]]; then return 1; fi
   echo 'apm log-setting /Common/default-log-setting { }';;
 '-q -c list apm policy access-policy')
   if [[ $fault = hidden-policy ]]; then return 1; fi;;
 '-q -c list apm resource webtop'|'-q -c list apm profile access'|'-q -c list apm url-filter')
   if [[ $fault = hidden ]]; then return 1; fi
   if [[ $fault = denial ]]; then echo 'permission denied'; fi
   if [[ $fault = occupied ]]; then echo 'apm url-filter qa_filter { }'; fi;;
 *) return 1;;
 esac
}
interactive_check(){
 count=$((count+1))
 if [[ "$*" == *qa_policy* ]]; then
  count=5
  if [[ "$*" == *'delete apm profile'* ]]; then count=6; fi
 fi
 printf '%s\n' "$*" >&2
 if [[ $fault = "$count" ]]; then echo SUBMIT; return 1; fi
 if [[ "$*" == *'delete apm profile'* && $fault != accept ]]; then echo DEFAULT_PROFILE; return 1; fi
 echo CLEAN
}
`;
function simulate(extras,fault){
 const script=accessScript(extras);
 assert.ok(script.includes(diagnosticProbe(probe)));
 assert.doesNotMatch(script,/load sys config|save sys config|password|@EPHEMERAL@/i);
 assert.match(script,/submit cli transaction validate-only/);
 const run=spawnSync('/bin/bash',['--noprofile','--norc','-c',script.replace(diagnosticProbe(probe),()=>stub)],
  {encoding:'utf8',input:stamp+'\n',timeout:10000,env:{stamp,PATH:'/usr/bin:/bin',fault}});
 assert.ifError(run.error);
 return run;
}
const linux={skip:process.platform!=='linux'};
test('separate fixed batches discard the exact forward and dependency-ordered combined proposals',linux,()=>{
 const pair=(name,property)=>{
  const policy='apm policy access-policy /Common/'+name;
  const profile='apm profile access /Common/qa_ap';
  return ['create '+policy+' '+property+' create '+profile+' access-policy /Common/'+name+
   ' log-settings add { /Common/default-log-setting }','delete '+profile+' delete '+policy];
 };
 for(const extras of [false,true]){
  const rows=extras?[
   ['create apm resource webtop /Common/qa_webtop webtop-type full','delete apm resource webtop /Common/qa_webtop'],
   pair('qa_missing','type access-policy'),pair('qa_policy','caption qa')]:
   [['create apm url-filter /Common/qa_filter description qa','delete apm url-filter /Common/qa_filter']];
  const r=simulate(extras,'none');
  assert.equal(r.status,0);
  assert.deepEqual(r.stderr.trimEnd().split('\n'),rows.flatMap(([f,u])=>[f,f+' '+u]));
  const result=accessResult(r,stamp,extras);
  assert.deepEqual(result,extras?accessExtrasReference():accessReference());
  assert.equal(result.outcome,'VALIDATED_ONLY');
  assert.equal(result.rollbackVerified,false);
  assert.equal(result.deploymentEnabled,false);
  for(const stdout of [r.stdout+'unexpected',r.stdout.replace('CLEAN',''),r.stdout.replace('DISCARDED 1','DISCARDED 0')])
   assert.throws(()=>accessResult({...r,stdout},stamp,extras));
 }
});
test('drift, namespace errors, missing dependencies and rejected batches never report acceptance',linux,()=>{
 for(const extras of [false,true]){
  for(const fault of ['occupied','hidden','denial','drift','modules',...(extras?['missing','hidden-policy']:[])]){
   const r=simulate(extras,fault);
   assert.notEqual(r.status,0,fault);
   const reason=fault==='missing'?'LOG':fault==='hidden-policy'?'POLICY':
    ['drift','modules'].includes(fault)?'target changed':extras?'WEBTOP':'FILTER';
   assert.throws(()=>accessResult(r,stamp,extras),e=>e.message.includes(reason));
  }
  if(extras)assert.notEqual(simulate(true,'accept').status,0);
  const labels=extras?['webtop/forward','webtop/combined','typed/forward','typed/combined','caption/forward','caption/combined']:accessReference().accepted;
  for(const [i,label] of labels.entries()){
   const r=simulate(extras,String(i+1));
   assert.equal(r.status,81+i);
   assert.throws(()=>accessResult(r,stamp,extras),e=>e.message.includes(label+' SUBMIT'));
   assert.throws(()=>accessResult({...r,stdout:'PRIVATE'},stamp,extras),e=>!e.message.includes('PRIVATE'));
  }
 }
});
test('declaration model preserves the original four-module scope and dependency order',async()=>{
 const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),worker);
 const filter=groups.filtering.inputs.swg+'\n';
 const cases=selectCases('apm-controls');
 for(const change of [filter,...[6,8,9].map(i=>cases[i].text)]){
  for(const modules of change===filter?[['apm','ltm'],['apm','asm','ltm','swg']]:[['apm','ltm']]){
   const base=modules.map(m=>'sys provision '+m+' { level nominal }\n').join('');
   await worker.onmessage({data:{mode:1,strict:true,change,base,network:'',target:'17.5.1.6'}});
   const {status,rollback_gate,generated_rollback,native_verified}=worker.result;
   assert.equal(native_verified,false);
   if(change===filter&&modules.length===2){
    assert.notEqual(status,'PASS');
    assert.notEqual(rollback_gate?.verified,true);
   }else{
    assert.equal(status,'PASS');
    assert.equal(rollback_gate.verified,true);
    assert.equal(generated_rollback.script,teardown(change)+'\n');
   }
  }
 }
});

test('appliance diagnostics discard arbitrary prompt bytes and preserve a fixed error code and class',linux,()=>{
 const code=diagnosticProbe('echo SUBMIT; exit 1;');
 for(const [prompt,out] of [
  ['private 01020036:3: object qa_missing was not found SECRET','SUBMIT 01020036:3 POLICY MISSING'],
  ['01020036:3: qa_ap still referenced by private','SUBMIT 01020036:3 PROFILE REFERENCE'],
  ['unexpected private','SUBMIT']]){
  const r=spawnSync('/bin/bash',['--noprofile','--norc','-c',code],{encoding:'utf8',env:{prompt}});
  assert.equal(r.status,1);
  assert.equal(r.stdout,out+'\n');
  assert.equal(r.stderr,'');
  assert.throws(()=>accessResult({status:84,stdout:r.stdout},stamp,true),e=>e.message.includes(out));
 }
});

import {combinedAccessWarning} from '../public/rollback-evidence.mjs';
test('access advice only flags creation followed by deletion of the same profile within a batch',()=>{
 const create='create apm profile access /Common/qa_ap access-policy /Common/qa_policy';
 const undo='delete /apm profile access qa_ap';
 for(const delim of ['\n','; ','\r\n'])assert.ok(combinedAccessWarning(create+delim+undo));
 for(const batch of [create,undo,undo+'\n'+create,create+'\n'+undo+'2',
  create+'\nsubmit /cli transaction validate-only\n'+undo,
  create+'\ncreate cli transaction\n'+undo,create+'\ndelete apm profile access /Other/qa_ap'])
  assert.equal(combinedAccessWarning(batch),false);
});
