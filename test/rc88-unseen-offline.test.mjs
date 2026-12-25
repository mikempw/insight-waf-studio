// Synthetic declarations only. No device access, MCPD receipts or release evidence.
import test from 'node:test';
import assert from 'node:assert/strict';
import {runInNewContext} from 'node:vm';
import {readFileSync} from 'node:fs';
import {generateMerge,modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {boundMergeRecovery,mergeRecovery} from '../public/rollback-evidence.mjs';
import {bindPrediction} from '../public/rc88-native.mjs';
const worker=path=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync(new URL(path,import.meta.url),'utf8'),ctx);
 return async req=>{ctx.result=null;await ctx.onmessage({data:req});return structuredClone(ctx.result)}
};
const inspect=worker('../public/offline-worker.js'),predict=worker('../public/rc88-native-worker.js');
const target='17.5.1.6',modules='asm,ltm',base=modeledBaseline(modules);
const distinct='parcel-east_604';
const service=generateMerge({kind:'service',prefix:distinct,first:'192.0.2.127',second:'192.0.2.128',vip:'198.51.100.127'});
const profile='ltm profile dns /Common/vector_dns_62 { defaults-from /Common/dns }\n';
const node=limit=>'ltm node /Common/ridge_8 { address 203.0.113.43 connection-limit '+limit+' }\n';
const monitor=seconds=>'ltm monitor https /Common/edgecheck_97 { defaults-from /Common/https interval 7 timeout '+seconds+' }\n';

function verify(change,baseline=base,script){
 return inspect({base:baseline,change,network:'',strict:true,mode:script===undefined?1:9,
  target:script===undefined?target:target+'\n'+script});
}

function advisoryOnly(result){
 assert.equal(result.eligible,false);
 assert.equal(result.nativeVerified,false);
 assert.equal(result.deploymentEnabled,false);
}

async function check(change,strict,prediction,baseline=base){
 const tx=await verify(change,baseline);
 assert.equal(tx.status,strict);
 assert.equal(tx.strict,true);
 assert.equal(tx.native_verified,false);
 assert.equal(tx.rollback_gate.required,true);
 assert.equal(tx.rollback_gate.verified,strict==='PASS');
 assert.equal(mergeRecovery(tx),strict==='PASS');
 assert.equal(await boundMergeRecovery(tx,baseline,change),strict==='PASS');

 const evidence=await recordedMerge(baseline,change,modules,target,tx);
 assert.equal(evidence.match,false);
 assert.equal(evidence.blocked,true);
 const result=evidence.comparison;
 assert.equal(result.reason,'NO_MATCH');
 assert.equal(result.source,'MODEL_ONLY');
 assert.equal(result.decision,'UNKNOWN');
 assert.equal(result.reviewRequired,true);
 assert.equal(result.rollbackVerified,strict==='PASS');
 advisoryOnly(result);

 const candidate=await predict({target,base:baseline,change});
 advisoryOnly(candidate);
 assert.equal(candidate.strict,strict);
 assert.equal(candidate.result.prediction,prediction);
 const bound=bindPrediction(tx,candidate);
 if(strict==='REVIEW'){
  advisoryOnly(bound);
  assert.equal(bound.prediction,prediction);
  assert.equal(bound.blocked,true);
  assert.equal(bound.rollbackVerified,false);
  assert.equal(bindPrediction(tx,{...candidate,proposal:'0'.repeat(64)}),null);
  assert.equal(bindPrediction({...tx,strict:false},candidate),null);
 }else assert.equal(bound,null);
 return tx;
}

async function replay(change,baseline,script,residual=[]){
 const tx=await verify(change,baseline,script);
 assert.equal(tx.status,residual.length?'FAIL':'PASS');
 assert.equal(tx.rollback_gate.source,'supplied');
 assert.equal(tx.rollback_gate.verified,!residual.length);
 assert.equal(tx.manual_rollback.matches_baseline,!residual.length);
 assert.deepEqual(tx.manual_rollback.residual_objects,residual);
 assert.equal(mergeRecovery(tx),false,'a supplied script cannot certify the generated inverse');
}

test('synthetic service restores dependencies and detects a missing delete',async()=>{
 const tx=await check(service,'PASS','MODELED_PASS');
 const {script,command_count}=tx.generated_rollback;
 assert.equal(command_count,4);
 const lines=script.trim().split('\n');
 assert.deepEqual(lines.slice(0,2),[
  'delete ltm virtual /Common/parcel-east_604_service',
  'delete ltm pool /Common/parcel-east_604_pool'
 ]);
 await replay(service,base,script);
 await replay(service,base,lines.filter(s=>!s.endsWith('_b')).join('\n'),['ltm node /Common/parcel-east_604_b']);
});

test('synthetic update requires a new inverse after baseline drift and rechecking after edits',async()=>{
 const before=base+node(14),drift=base+node(15),change=node(230);
 const tx=await check(change,'PASS','MODELED_PASS',before);
 const {script}=tx.generated_rollback;
 assert.equal(script,'modify ltm node /Common/ridge_8 connection-limit 14\n');
 await replay(change,before,script);
 for(const [baseline,proposal] of [[drift,change],[before,node(231)]]){
  assert.equal(await boundMergeRecovery(tx,baseline,proposal),false);
  const stale=await recordedMerge(baseline,proposal,modules,target,tx);
  assert.equal(stale.comparison.source,'INVALID');
  assert.equal(stale.blocked,true);
 }
 await replay(change,drift,script,['ltm node /Common/ridge_8']);
 const fresh=await check(change,'PASS','MODELED_PASS',drift);
 assert.equal(fresh.generated_rollback.script,'modify ltm node /Common/ridge_8 connection-limit 15\n');
 await replay(change,drift,fresh.generated_rollback.script);
});

for(const [name,change] of [['DNS profile and service',profile+service],['HTTPS monitor',monitor(22)]]){
 test('synthetic '+name+' passes local inverse replay only',async()=>{
  const tx=await check(change,'PASS','MODELED_PASS');
  await replay(change,base,tx.generated_rollback.script);
 });
}

for(const [code,change,prediction='REJECTION_RISK',strict='REVIEW'] of [
 ['UNRESOLVED',service.replace('pool /Common/parcel-east_604_pool profiles','pool /Common/unresolved_628 profiles'),'REJECTION_RISK','FAIL'],
 ['ADDRESS',service.replace('192.0.2.127','999.0.2.127'),'REJECTION_RISK','FAIL'],
 ['DNS_PARENT',profile.replace('/Common/dns','/Common/not_here'),'REJECTION_RISK','FAIL'],
 ['COOKIE_HTTP',service.replace('ip-protocol tcp','ip-protocol tcp persist { /Common/cookie { default yes } }'),'REJECTION_RISK','FAIL'],
 ['MONITOR_TIMING',monitor(6),'WARNING_RISK'],
 ['POOL_PRIORITY_CAPACITY',service.replace('round-robin','round-robin min-active-members 4'),'ACCEPTANCE_POSSIBLE'],
 ['UNMODELED_FIELD',service.replace('ip-protocol tcp','ip-protocol tcp not-a-property yes'),'UNKNOWN']
]){
 test('synthetic '+code+' keeps rollback blocked',async()=>{
  const tx=await check(change,strict,prediction);
  assert.ok(tx.findings.some(f=>f.code===code));
  assert.ok(tx.findings.some(f=>f.code==='ROLLBACK_REQUIRED'));
 });
}
