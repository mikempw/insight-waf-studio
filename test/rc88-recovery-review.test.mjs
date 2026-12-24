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
 const tally={};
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
  assert.ok(r.held.gaps.length>0&&r.held.gaps.every(g=>typeof g==='string'&&g.length>0));
  assert.equal(r.held.strict,'REVIEW');
  assert.equal(r.alternate.strict,'PASS');
  assert.deepEqual(r.alternate.gaps,[]);
  assert.equal(r.alternate.objects,r.held.objects);
  assert.equal(r.held.interrupted,Math.max(1,r.held.objects-1));
  assert.equal(r.alternate.interrupted,r.held.interrupted);
  assert.equal(r.alternativeModules===e.profile,!!e.service);
  controls+=r.held.interrupted+r.alternate.interrupted;
 }
 assert.equal(controls,402);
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
