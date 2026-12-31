// All shell responses are synthetic. No device transport is configured.
import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync,readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {runInNewContext} from 'node:vm';
import {createHash} from 'node:crypto';
import {nativePath} from '../lib/plan-runtime.mjs';
import {matchesWafFixturePair} from '../lib/waf-fixture106.mjs';
import {asm34} from './rc34-asm.mjs';
import {splitWaf107} from './waf107-split.mjs';
import {mode107Fixture,mode107Readback} from './waf107-mode.mjs';

const root=import.meta.resolve('./waf107-split.mjs');
const read=name=>readFileSync(new URL('../'+name,root),'utf8').replaceAll('\r\n','\n');
const hash=bytes=>createHash('sha256').update(bytes).digest('hex');
const {base,change,rollback,version,proposal}=mode107Fixture();

test('the missing control preserves the exact fixture 44 policy bytes but changes only the detached operation',()=>{
 const {detached}=splitWaf107(),full=asm34[12].text;
 assert.ok(matchesWafFixturePair(['first','second'].map(id=>read('evidence/waf-lifecycle-'+id+'.json'))));
 assert.equal(asm34[0].text.replace('blocking-mode enabled','blocking-mode disabled'),full);
 assert.equal(change,full.split('\n')[1]+'\n');
 assert.equal(change,detached.declaration);
 assert.equal(hash(change),proposal);
 assert.equal(rollback,detached.rollback);
 assert.equal(mode107Fixture().mode,'merge');
 assert.ok(Object.isFrozen(mode107Fixture()));
 assert.throws(()=>mode107Fixture({change:full}),/WAF_MODE_SCOPE/);
 assert.throws(()=>mode107Readback('enabled'),/WAF_MODE_SCOPE/);
 for(const key of ['liveTargetChecked','rollbackVerified','trafficVerified','productionApproved','deploymentEnabled'])
  assert.equal(mode107Fixture()[key],false);
});

async function wasm(manual){
 const ctx={TextDecoder,TextEncoder,atob,postMessage:r=>ctx.tx=structuredClone(r)};
 runInNewContext(read('public/offline-worker.js'),ctx);
 await ctx.onmessage({data:{base,change,mode:manual?9:1,network:'',strict:true,target:version+(manual?'\n'+rollback:'')}});
 const tx=ctx.tx;
 assert.equal(tx.status,'PASS');
 assert.equal(tx.strict,true);
 assert.equal(tx.generated_rollback.script,rollback+'\n');
 assert.equal(tx.generated_rollback.matches_baseline,true);
 assert.equal(tx.rollback_gate.verified,true);
 assert.deepEqual(tx.findings,[]);
 assert.deepEqual(tx.change_report.sha256,{baseline:hash(base),proposal,network:null,rollback:hash(manual?rollback:rollback+'\n')});
 if(manual)assert.equal(tx.manual_rollback.matches_baseline,true);
 return tx;
}

test('strict WASM models a detached merge and both automatic and explicit restoration',async()=>{
 for(const manual of [false,true])await wasm(manual);
});
test('native Rust matches the browser for the isolated merge',
 {skip:!existsSync(nativePath)&&'Requires native review engine'},async()=>{
 for(const manual of [false,true]){
  const input=JSON.stringify({operation:'verify',mode:'merge',base,change,...manual&&{rollback},target:version,strict:true});
  const result=spawnSync(nativePath,['review','-'],{input,env:{},encoding:'utf8',windowsHide:true,timeout:15000});
  assert.ifError(result.error);
  assert.equal(result.status,0);
  assert.deepEqual(JSON.parse(result.stdout),await wasm(manual));
 }
});

const bash=process.platform==='win32'?'C:/Program Files/Git/bin/bash.exe':'/bin/bash';
const options={skip:!existsSync(bash)&&'Requires bash'};
function checkSample(edit='',expected=''){
 const input=[
  'set -uo pipefail',
  'loaded=yes detached=yes stable=yes levels=asm,ltm declaration='+proposal,
  'first=disabled second=disabled exported=disabled name=qa_guard count=0',
  'guard_submission(){ (( ++count )); }',
  'unchanged_files(){ :; }',
  'owned(){ :; }',
  'check_export(){ [[ $# = 1 && "$1" = "$exported" ]]; }',
  'tmsh(){ [[ "$*" = "-q list asm policy /Common/qa_guard blocking-mode" ]] || return 90',
  ' printf "asm policy %s {\\n    blocking-mode %s\\n}\\n" "$name" "$first"; }',
  mode107Readback(),
  edit,
  'inspect_mode107 || exit 1',
  '[[ $count = 2 ]] || exit 2'
 ].join('\n');
 const r=spawnSync(bash,['--noprofile','--norc','-s'],{input,encoding:'utf8',windowsHide:true,timeout:5000,env:{PATH:process.platform==='win32'?'C:/Program Files/Git/usr/bin':'/bin:/usr/bin'}});
 assert.ifError(r.error);
 assert.equal(r.stderr,'',edit);
 assert.equal(r.status,expected?0:1,edit);
 assert.equal(r.stdout,expected?expected+'\n':'',edit);
}

test('a synthetic readback observes either mode and requires a matching JSON export',options,()=>{
 checkSample('','MODE disabled transparent');
 checkSample('name=/Common/qa_guard first=enabled exported=enabled','MODE enabled blocking');
 checkSample('name=Common/qa_guard','MODE disabled transparent');
});

test('bad identity, missing ownership, unstable mode, drift and export errors yield no observation',options,()=>{
 for(const edit of [
  'loaded=no','stable=no','detached=no','levels=ltm','declaration=other','name=qa_guard2',
  'name=/Other/qa_guard','first=unknown','first=enabled','exported=enabled',
  'check_export(){ first=enabled; }',
  'check_export(){ echo private >&2; return 48; }',
  'tmsh(){ echo private >&2; return 1; }',
  'tmsh(){ printf "asm policy qa_guard {\\n blocking-mode disabled\\n}\\nextra\\n"; }',
  'owned(){ return 1; }','unchanged_files(){ return 1; }',
  'guard_submission(){ (( ++count == 1 )); }'
 ])checkSample(edit);
});
