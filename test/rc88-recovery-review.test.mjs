import assert from 'node:assert/strict';
import test from 'node:test';
import {runInNewContext} from 'node:vm';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {reviewOptions} from '../public/rc88-review-editor.mjs';
import {recoveryReview} from '../public/rc88-recovery-review.mjs';

const entries=await reviewOptions();
const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),ctx);
const inspect=async data=>{
 ctx.result=null;
 await ctx.onmessage({data});
 return ctx.result;
};
function held(r){
 assert.equal(r.blocked,true);
 for(const flag of ['nativeVerified','eligible','rollbackVerified','deploymentEnabled'])assert.equal(r[flag],false);
}

test('all original historical cases stay held, while complete and interrupted example inverses are distinguished',async()=>{
 let controls=0;
 const tally={},risks={};
 for(const e of entries){
  const r=await recoveryReview(e.source,inspect);
  held(r);
  tally[r.status]=(tally[r.status]||0)+1;
  if(e.template){
   assert.equal(r.status,'CREDENTIAL_REQUIRED');
   continue;
  }
  if(e.setting){
   assert.equal(r.status,e.setting.prior?'BASELINE_REQUIRED':'RESIDUAL_STATE');
   continue;
  }
  assert.equal(r.status,'ALTERNATIVE',e.source);
  assert.equal(e.row.verdict,'REVIEW');
  assert.equal(e.row.rollback,0);
  const originalWaf=e.profile==='asm,gtm,ltm'&&e.source.startsWith('rc30-asm-services #');
  const code=originalWaf?'ASM_ASSOCIATION':e.row.findings[0];
  if(e.service&&(originalWaf||e.profile==='asm,ltm'&&['MONITOR_ZERO','POOL_PRIORITY_CAPACITY','RATE_MASK_SCOPE','ASM_ASSOCIATION','ASM_DISABLED'].includes(code))){
   if(originalWaf){
    assert.ok(e.row.findings.includes('ASM_ASSOCIATION'));
    assert.equal(r.held.objects,6);
   }
   assert.equal(r.held.strict,'PASS');
   assert.equal(r.held.risk,code);
   assert.equal(r.held.decision,'BLOCK');
   assert.deepEqual(r.held.gaps,[]);
   risks[code]=(risks[code]||0)+1;
  }else{
   assert.ok(r.held.gaps.length>0&&r.held.gaps.every(g=>typeof g==='string'&&g.length>0));
   assert.equal(r.held.strict,'REVIEW');
  }
  assert.equal(r.alternate.strict,'PASS');
  assert.deepEqual(r.alternate.gaps,[]);
  assert.equal(r.alternate.objects,r.held.objects);
  assert.equal(r.held.interrupted,Math.max(1,r.held.objects-1));
  assert.equal(r.alternate.interrupted,r.held.interrupted);
  assert.equal(r.alternativeModules===e.profile,!!e.service);
  controls+=r.held.interrupted+r.alternate.interrupted;
 }
 assert.equal(controls,402);
 assert.deepEqual(risks,{MONITOR_ZERO:2,POOL_PRIORITY_CAPACITY:9,RATE_MASK_SCOPE:18,ASM_ASSOCIATION:17,ASM_DISABLED:1});
 assert.deepEqual(tally,{ALTERNATIVE:63,CREDENTIAL_REQUIRED:3,BASELINE_REQUIRED:6,RESIDUAL_STATE:1});
});

test('settings can be rehearsed only with an explicit prior excerpt, never a blank or inferred baseline',async()=>{
 let restored=0,omitted=0;
 for(const e of entries.filter(e=>e.setting)){
  const base=e.row.platformExample.base;
  const check=async base=>{
   const r=await recoveryReview(e.source,inspect,{base});
   held(r);
   return r;
  };
  const status=e.setting.prior?'UNCONFIRMED':'RESIDUAL_STATE';
  assert.equal((await check(base)).status,status);
  assert.equal((await check('')).status,status);
  if(!e.setting.prior){
   assert.equal((await check(base+e.setting.change)).status,status);
   continue;
  }
  const before=base+e.setting.prior;
  assert.equal((await check(before+e.setting.prior)).status,'UNCONFIRMED');
  const r=await check(before);
  if(e.setting.kind==='sslo'){
   assert.equal(r.status,'OMIT');
   omitted++;
  }else{
   assert.equal(r.status,'EXCERPT_RESTORED');
   assert.equal(r.baseline,createHash('sha256').update(before).digest('hex'));
   restored++;
  }
 }
 assert.deepEqual([restored,omitted],[4,2]);
});

test('misbound reports, incomplete undo, wrong residuals and false passes never earn credit',async()=>{
 const service=entries.find(e=>e.service);
 for(const mutate of [
  t=>{t.change_report.sha256.baseline='0'.repeat(64)},
  t=>{t.change_report.sha256.proposal='0'.repeat(64)},
  t=>{t.change_report.sha256.rollback='0'.repeat(64)},
  t=>{t.rollback_gate.verified=true},
  t=>{t.manual_rollback.steps[0].object='ltm node /Common/wrong'},
  t=>{t.manual_rollback.residual_objects=['wrong']},
  t=>{t.status='PASS'},
  t=>{t.strict=false},
  t=>{t.native_verified=true}
 ]){
  let changed=false;
  const r=await recoveryReview(service.source,async data=>{
   const t=await inspect(data);
   if(data.mode===9&&!changed){mutate(t);changed=true}
   return t;
  });
  assert.ok(changed);
  held(r);
  assert.equal(r.status,'UNCONFIRMED');
  assert.equal(r.alternate,undefined);
 }
 for(const [source,options] of [['unknown',{}],[service.source,{base:'other'}],[service.source,{override:true}]]){
  const r=await recoveryReview(source,inspect,options);
  held(r);
  assert.equal(r.status,'UNCONFIRMED');
 }
});

test('all phases reject corrupt coverage, generated receipts and contradictory assessment fields',async()=>{
 const service=entries.find(e=>e.source==='rc30-asm-services #31');
 const inactive=entries.find(e=>e.source==='ltm-web #3');
 const monitor=entries.find(e=>e.source==='ltm-verdicts #46');
 const blockedComplete=(t,d)=>d.mode===9&&t.status==='PASS'&&t.change_report.decision==='BLOCK';
 const generated=(t,d)=>d.mode===1;
 const heldComplete=(t,d)=>d.mode===9&&t.status==='REVIEW';
 const alternateComplete=(t,d)=>d.mode===9&&t.status==='PASS'&&t.change_report.decision!=='BLOCK';
 const interrupted=(t,d)=>d.mode===9&&t.status==='FAIL';
 const single=entries.find(e=>e.module&&!e.template&&e.row.recoveryControl.undo.trim().split('\n').length===1);
 const setting=entries.find(e=>e.setting?.kind==='ntp');
 // The historical WAF service now has a complete but blocked inverse.
 // Use a still-incomplete, independently indexed object for gap corruption.
 const unresolved=entries.find(e=>e.source==='rc29-provisioned #7');
 for(const [entry,when,corrupt] of [
  [inactive,blockedComplete,t=>t.change_report.decision='REVIEW'],
  [inactive,blockedComplete,t=>t.change_report.factors.find(f=>f.points===80).code='ASM_DISABLED'],
  [monitor,blockedComplete,t=>t.change_report.decision='REVIEW'],
  [monitor,blockedComplete,t=>t.change_report.factors.find(f=>f.points===80).code='RATE_MASK_SCOPE'],
  [monitor,blockedComplete,t=>t.change_report.factors.find(f=>f.points===80).points--],
  [monitor,blockedComplete,t=>t.change_report.score--],
  [monitor,blockedComplete,t=>t.manual_rollback.coverage.gap_count++],
  [service,generated,t=>t.network_objects=1],
  [service,generated,t=>t.coverage.in_scope++],
  [service,generated,t=>t.coverage.gaps.push({})],
  [service,generated,t=>t.change_report.rollback.generated='FAIL'],
  [service,generated,t=>t.change_report.decision='BLOCK'],
  [service,generated,t=>t.change_report.rollback.gate.verified=false],
  [service,generated,t=>t.change_report.sha256.rollback='0'.repeat(64)],
  [service,generated,t=>t.change_report.finding_codes={OPAQUE:1}],
  [service,blockedComplete,t=>t.change_report.decision='REVIEW'],
  [service,blockedComplete,t=>t.change_report.factors.find(f=>f.code==='ASM_ASSOCIATION').points--],
  [service,blockedComplete,t=>t.change_report.factors.find(f=>f.code==='ASM_ASSOCIATION').code='ASM_DISABLED'],
  [service,blockedComplete,t=>t.manual_rollback.coverage.gap_count++],
  [service,blockedComplete,t=>t.generated_rollback.native_verified=true],
  [unresolved,heldComplete,t=>t.manual_rollback.coverage.gap_count++],
  [unresolved,heldComplete,t=>t.manual_rollback.coverage.gaps[0].object='ltm node /Common/misattributed'],
  [unresolved,heldComplete,t=>t.manual_rollback.coverage.gaps[0].codes=['OTHER']],
  [unresolved,heldComplete,t=>t.manual_rollback.coverage.gaps[0].removed=false],
  [unresolved,heldComplete,t=>t.coverage.gaps[0].line++],
  [unresolved,heldComplete,t=>t.coverage.by_kind={}],
  [service,alternateComplete,t=>t.generated_rollback.native_verified=true],
  [service,alternateComplete,t=>t.manual_rollback.coverage.truncated=true],
  [service,alternateComplete,t=>t.manual_rollback.coverage.percent=0],
  [service,interrupted,t=>t.findings.find(f=>f.code==='ROLLBACK_INCOMPLETE').level='REVIEW'],
  [single,interrupted,t=>t.manual_rollback.steps=[]],
  [single,interrupted,t=>t.manual_rollback.steps[0].status='STAGED'],
  [single,interrupted,t=>t.manual_rollback.steps[0].object=t.changes[0].object],
  [setting,generated,t=>t.coverage.clear=0],
  [setting,alternateComplete,t=>t.manual_rollback.steps[0].line++],
  [setting,alternateComplete,t=>t.manual_rollback.coverage.indexed_only=1]
 ]){
  let changed=false;
  const opts=entry.setting?{base:entry.row.platformExample.base+entry.setting.prior}:{};
  const result=await recoveryReview(entry.source,async data=>{
   const t=await inspect(data);
   if(!changed&&when(t,data)){corrupt(t);changed=true}
   return t;
  },opts);
  assert.ok(changed,String(corrupt));
  held(result);
  assert.equal(result.status,'UNCONFIRMED',String(corrupt));
  assert.equal(result.alternate,undefined);
 }
});

test('an ASM + LTM worker result cannot stand in for the GTM inventory on an inactive attachment',async()=>{
 const service=entries.find(e=>e.source==='rc30-asm-services #32');
 let substituted=false;
 const result=await recoveryReview(service.source,async data=>{
  if(!substituted&&data.mode===9&&data.change.includes(' inactive ')){
   const base=data.base.replace('sys provision gtm { level nominal }\n','');
   assert.notEqual(base,data.base);
   const other=await inspect({...data,base});
   assert.equal(other.forward_status,'PASS');
   substituted=true;
   return other;
  }
  return inspect(data);
 });
 assert.ok(substituted);
 held(result);
 assert.equal(result.status,'UNCONFIRMED');
 assert.equal(result.alternate,undefined);
});

test('an earlier receipt cannot substitute for a new replay or a changed settings excerpt',async()=>{
 const entry=entries.find(e=>e.module&&!e.template);
 const previous=new Map();
 let reused=false;
 const result=await recoveryReview(entry.source,async data=>{
  const key=JSON.stringify([data.mode,data.base,data.change,data.target,data.network,data.strict]);
  if(previous.has(key)){reused=true;return previous.get(key)}
  const t=await inspect(data);
  previous.set(key,t);
  return t;
 });
 assert.ok(reused);
 held(result);
 assert.equal(result.status,'UNCONFIRMED');
 const setting=entries.find(e=>e.setting?.kind==='ntp');
 const opts={base:setting.row.platformExample.base+setting.setting.prior};
 const changed=await recoveryReview(setting.source,async data=>{
  const t=await inspect(data);
  if(data.mode===9)opts.base+=' ';
  return t;
 },opts);
 held(changed);
 assert.equal(changed.status,'UNCONFIRMED');
});
