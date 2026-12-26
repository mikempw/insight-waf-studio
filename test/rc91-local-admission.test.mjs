import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {requireMatch,verifyLocalResult} from './rc91-local-admission.mjs';
import {request88} from '../scripts/rc88-recheck.mjs';
import {isInspection} from './rc57-authority.mjs';
import {priorScript} from './rc91-prior-trial.mjs';
const fixture=name=>JSON.parse(readFileSync(new URL(name,import.meta.url)));
function sample(){
 const {compare}=fixture('rc91-ve-checkpoint.json');
 const r=fixture('rc91-saved-recovery.json');
 const result={...r,...compare,started:Date.now()-5000,finished:Date.now()-50};
 return {result,checkpointDigest:'d'.repeat(64),inputs:r.profiles.map(({modules},i)=>[[],{modules,host:'192.0.2.'+(i+1)}])};
}
test('operator admission uses an exact checkpoint without any reviewer, signer or broker',()=>{
 const scope='requalify-rc91';
 assert.ok(isInspection('requalify91'));
 assert.deepEqual(JSON.parse(request88(scope).trim().split('\n').at(-1)).params,
  {name:'bigip_lab_requalify_rc91',arguments:{}});
 const {result}=sample();
 requireMatch(sample());
 for(const profile of result.profiles){
  const script=priorScript(profile.modules);
  assert.equal(script.match(/^interactive_check /gm).length,9);
  assert.match(script,/submit cli transaction validate-only/);
  assert.doesNotMatch(script,/modify sys provision|load sys|save sys|reboot/);
 }
 for(const alter of [x=>x.inputs.reverse(),x=>x.result.checkpoint.comparison='DRIFT',
  x=>x.result.checkpoint.compared[0].runningMatched=false,x=>x.result.profiles[0].settings.ntp='DIFFERENT',
  x=>x.result.profiles[1].saved.files[0]=false,x=>x.result.finished-=30000,x=>x.result.rollbackVerified=true]){
  const a=sample();alter(a);assert.throws(()=>requireMatch(a));
 }
});
test('local admission qualifies only the fixed validation batches and cannot authorize writes',()=>{
 const r={...sample().result,purpose:'local-requalification',authorization:'STUDIO_OPERATOR',
  independentApprovalRequired:false,qualifiedScope:'prior-settings-discard',deviceWritesEnabled:false,
  reports:fixture('rc91-ve-prior.json').reports.map(({modules,accepted,stanzas})=>({modules,accepted,stanzas}))};
 verifyLocalResult(r);
 for(const alter of [x=>x.reports[0].accepted.pop(),x=>x.reports.reverse(),x=>x.deviceWritesEnabled=true,
  x=>x.deploymentEnabled=true,x=>x.reentryAuthorized=true,x=>x.independentApprovalRequired=true,
  x=>x.qualifiedScope='provision',x=>x.reports[0].stanzas.analytics='EMPTY']){
  const a=structuredClone(r);alter(a);assert.throws(()=>verifyLocalResult(a));
 }
});
test('the enrolled Studio operator completed nine discard checks on each original VE',()=>{
 const r=verifyLocalResult(fixture('rc91-ve-local-admission.json'));
 assert.equal(r.reports.flatMap(row=>row.accepted).length,18);
 assert.equal(r.rollbackVerified,false);
 assert.equal(r.quarantines,2);
 assert.equal(r.unresolvedDrift,true);
});

test('extended controller checks accept no custom commands or scope substitutions',async()=>{
 for(const name of ['diskcheck','reviewlist']){
  assert.ok(isInspection(name+'91'));
  assert.ok(!isInspection(name+'91-write'));
  assert.deepEqual(JSON.parse(request88(name+'-rc91').trim().split('\n').at(-1)).params,
   {name:'bigip_lab_'+name+'_rc91',arguments:{}});
 }
 const {reviewFamilies}=await import('./rc88-readback.mjs');
 const {verifyReviewListing}=await import('./rc91-local-admission.mjs');
 const {result}=sample();
 const listings=result.profiles.map(({modules,settings,namespaces})=>({modules,settings,unchanged:true,
  namespaces:Object.fromEntries(reviewFamilies.map(k=>[k,namespaces[k]??'UNKNOWN']))}));
 const value={...result,purpose:'review-listing',deviceWritesEnabled:false,authorization:'STUDIO_OPERATOR',
  independentApprovalRequired:false,listings};
 verifyReviewListing(value);
 for(const edit of [x=>x.listings.reverse(),x=>delete x.listings[0].namespaces['asm policy'],
  x=>x.listings[0].namespaces['apm profile access']='READABLE',x=>x.listings[1].namespaces['gtm server']='PASS',
  x=>x.deviceWritesEnabled=true,x=>x.listings[1].unchanged=false,x=>x.listings[0].settings.ntp='DIFFERENT']){
  const bad=structuredClone(value);edit(bad);assert.throws(()=>verifyReviewListing(bad));
 }
});

test('both VM disks authenticated before the repeat trial, without proving licensed recovery',async()=>{
 const {verifyChecklist}=await import('../lib/rc88-sandbox-progress.mjs');
 const r=verifyLocalResult(fixture('rc91-ve-disk-check.json'));
 verifyChecklist(r,true);
 assert.equal(r.progress.steps[2].reason,'LICENSED_GUEST_RESTORE_UNVERIFIED');
 assert.equal(r.progress.next,'backups');
 assert.equal(r.archives.guestRestoreTested,false);
 assert.equal(r.unresolvedDrift,true);
 const previous=fixture('rc91-ve-local-admission.json');
 assert.ok(r.started>previous.finished);
 for(const key of ['reports','profiles','checkpoint'])assert.deepEqual(r[key],previous[key]);
});
