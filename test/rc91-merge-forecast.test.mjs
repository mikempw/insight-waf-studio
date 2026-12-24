import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {mergeForecast} from '../public/rc91-merge-forecast.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {classify,mergeAudit} from '../scripts/rc91-merge-audit.mjs';

const profile='asm,ltm',base=modeledBaseline(profile);
const node='ltm node /Common/modeled { address 192.0.2.20 }\n';
const combined='gtm pool a /Common/test { }\n'+node;
const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
async function report(change,baseline=base){
 await ctx.onmessage({data:{mode:1,strict:true,target:'17.5.1.6',network:'',base:baseline,change}});
 return structuredClone(ctx.result);
}

test('the merge display separates object families from lab provisioning',async()=>{
 for(const [change,kinds,missing] of [
  [node,['ltm'],[]],
  ['ltm profile dns /Common/public { defaults-from /Common/dns }\n',['ltm'],[]],
  [combined,['gtm','ltm'],['gtm']],
  ['security firewall policy /Common/local { }\n',['afm'],['afm']],
  ['sys provision sslo { level nominal }\n',['sslo'],['sslo']]
 ]){
  const tx=await report(change);
  const prior=structuredClone(tx);
  const r=await mergeForecast(tx,base,change,profile);
  assert.deepEqual(r.kinds,kinds);
  assert.deepEqual(r.missing,missing);
  assert.equal(r.message.includes('does not list'),missing.length>0);
  for(const flag of ['eligible','nativeVerified','deploymentEnabled','rollbackVerified'])assert.equal(r[flag],false);
  assert.ok(Object.isFrozen(r)&&Object.isFrozen(r.kinds)&&Object.isFrozen(r.missing));
  assert.deepEqual(tx,prior);
 }
 const p='asm,gtm,ltm',b=modeledBaseline(p);
 const tx=await report(combined,b);
 assert.equal(tx.forward_status,'PASS');
 assert.equal(tx.status,'FAIL');
 const scoped=await mergeForecast(tx,b,combined,p);
 assert.match(scoped.message,/forward model passed/);
 assert.doesNotMatch(scoped.message,/predicts a rejection/);
 assert.equal(scoped.rollbackVerified,false);
 const tampered=structuredClone(tx);
 tampered.findings[0].source='candidate';
 assert.equal(await mergeForecast(tampered,b,combined,p),null);
 assert.deepEqual(scoped.missing,[]);
 assert.deepEqual(scoped.kinds,['gtm','ltm']);
 assert.ok(!scoped.message.includes('does not list'));
 const local=await mergeForecast(await report(combined),base,combined);
 assert.deepEqual(local.missing,[]);
 assert.ok(local.message.includes('Check provisioning'));
});

test('substituted inputs, contradictory gates and unknown targets do not get a merge context',async()=>{
 for(const text of [node,combined]){
  const t=await report(text);
  for(const [b,s,p] of [[base,node+'\n',profile],[base+'\n',text,null],[base,text,'apm,ltm'],
   [base,text,'asm,ltm,other'],[base,text,'asm,asm,ltm'],[base,null,null]]){
   assert.equal(await mergeForecast(t,b,s,p),null);
  }
  for(const mutate of [
   x=>x.status='MISSING',x=>x.strict=false,x=>x.mode='transaction',x=>x.finding_count++,
   x=>x.rollback_gate.verified=!x.rollback_gate.verified,x=>x.change_report.target='17.1.0',
   x=>x.network_objects++,x=>x.native_verified=true,x=>x.change_report.sha256.proposal='f'.repeat(64),
   x=>x.change_report.sha256.rollback='f'.repeat(64)
  ]){
   const edited=structuredClone(t);
   mutate(edited);
   assert.equal(await mergeForecast(edited,base,text,profile),null);
  }
 }
});

test('warning, rejection, accepted and inconclusive records are never interchangeable',()=>{
 for(const [observed,valid] of [
  ['ACCEPTED',['MODELED_PASS','ACCEPTANCE_POSSIBLE']],['MONITOR_WARNING',['WARNING_RISK']],
  ['APM_LOG_WARNING',['WARNING_RISK']],['MCPD_REJECTED',['REJECTION_RISK']],
  ['SYNTAX_REJECTED',['REJECTION_RISK']],['INPUT_REJECTED',['REJECTION_RISK']],
  ['INCONCLUSIVE',[]],['UNRECOGNIZED',[]]
 ]){
  for(const p of ['MODELED_PASS','ACCEPTANCE_POSSIBLE','WARNING_RISK','REJECTION_RISK','UNKNOWN'])
   assert.equal(classify(p,observed),valid.includes(p));
 }
});

test('replay paired and additional profile evidence, retaining the missing iRules LX observation',async()=>{
 const result=await mergeAudit();
 assert.equal(result.source,'RECORDED_VE_REPLAY');
 assert.equal(result.native,false);
 assert.equal(result.total,3493);
 assert.equal(result.uniqueDeclarations,1581);
 assert.equal(Object.keys(result.profiles).length,18);
 assert.equal(Object.keys(result.combinations).length,26);
 assert.equal(result.combinations['afm+asm+gtm+ltm'],52);
 assert.equal(result.templates,5);
 assert.equal(result.missingFromProfile,922);
 assert.deepEqual(result.skipped,['asm,ilx,ltm']);
 assert.deepEqual(result.differences,[]);
 assert.deepEqual(result.unknown,[]);
 for(const p of ['asm,ltm','apm,ltm'])
  assert.deepEqual(result.profiles[p],{total:1581,accepted:1114,rejected:459,warnings:8});
 assert.equal(result.deploymentEnabled,false);
});
