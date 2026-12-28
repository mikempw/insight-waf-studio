// Recorded receipts and local WASM replay only. Never open a guest or
// import customer policy exports into a fixture.
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {compile,defaults,templates} from '../public/policy.mjs';
import {explicitCreate,explicitDelete} from './attended-waf-explicit.mjs';
import {compareWafDraft,matchesWafFixturePair,matchesWafFixtureRollback,wafFixtureRollback} from '../lib/waf-fixture106.mjs';

const hash=value=>createHash('sha256').update(value).digest('hex');
const read=path=>readFileSync(new URL('../'+path,import.meta.url),'utf8');
const receipts=['first','second'].map(side=>read('evidence/waf-lifecycle-'+side+'.json'));
const builder=patch=>JSON.stringify(compile({...defaults(),name:'qa_guard',...patch}),null,2);
function held(report){
 for(const field of ['productionApproved','deploymentEnabled','policyContentVerified','trafficVerified',
  'rollbackVerified','rollbackEligible','liveTargetChecked'])assert.equal(report[field],false,field);
 assert.equal(report.reference.source,'RECORDED_VE');
 assert.equal(report.reference.modules,'asm,ltm');
 assert.deepEqual(report.reference.targets,['first VE','disposable copy of second VE']);
 assert.deepEqual(report.reference.merge,{fixture:44,requested:'disabled',observed:'enabled',
  enforcementMode:'blocking',blocked:true});
}

test('Pinned lifecycle receipts include the disposable copy, merge mismatch, exported mode and cleanup',()=>{
 assert.equal(matchesWafFixturePair(receipts),true);
 assert.equal(matchesWafFixturePair(receipts.map(s=>s.replace(/\r?\n/g,'\r\n'))),true);
 for(const bad of [[],null,[receipts[0]],receipts.toReversed(),[receipts[0],receipts[0]],
  [read('evidence/paired-waf.json'),receipts[1]]])assert.equal(matchesWafFixturePair(bad),false);
 for(let i=0;i<2;i++)for(const mutate of [r=>r.modules='apm,ltm',r=>r.disposableCopy=!r.disposableCopy,
  r=>r.cleanup=false,r=>r.events.splice(8,1),r=>r.events[4]='READBACK disabled',r=>r.policyContentVerified=true,
  r=>r.trafficVerified=true,r=>r.rejectedForDeployment.observed='disabled',r=>r.exportModeCompared=false,
  r=>r.detachedCreate=hash(explicitCreate+' '),r=>r.detachedDelete=hash(explicitDelete+' '),r=>r.extra=true]){
  const altered=JSON.parse(receipts[i]);
  mutate(altered);
  assert.equal(matchesWafFixturePair(receipts.with(i,JSON.stringify(altered,null,2)+'\n')),false);
 }
});

test('The original builder can compare identity and mode only, across templates and legacy drafts',()=>{
 for(const template of Object.keys(templates))for(const count of [6,8]){
  const violations=defaults().violations.slice(0,count);
  violations[0].block=false;
  const report=compareWafDraft(builder({template,methods:['GET','POST','PATCH'],paths:['/private-path'],violations}));
  held(report);
  assert.equal(report.status,'REVIEW');
  assert.equal(report.nameMatches,true);
  assert.equal(report.modeMatches,true);
  assert.equal(report.requestedMode,'transparent');
  assert.equal(report.reference.detached.blockingMode,'disabled');
  assert.equal(report.reference.detached.enforcementMode,'transparent');
  assert.equal(report.reference.detached.restorationObserved,true);
  assert.deepEqual(report.unverifiedFields,['template','methods','blocking-settings.violations','urls']);
  assert.doesNotMatch(JSON.stringify(report),/private-path|POLICY_TEMPLATE|VIOL_ATTACK_SIGNATURE|PATCH|delete asm/);
 }
 for(const [patch,nameMatches,modeMatches] of [[{name:'customer-portal'},false,true],
  [{name:'QA_GUARD'},false,true],[{mode:'blocking'},true,false],[{mode:'blocking',name:'other'},false,false]]){
  const report=compareWafDraft(builder(patch));
  held(report);
  assert.equal(report.status,'BLOCK');
  assert.equal(report.nameMatches,nameMatches);
  assert.equal(report.modeMatches,modeMatches);
 }
});

test('Imports, ambiguous documents and unmodeled settings cannot silently become builder comparisons',()=>{
 const raw=builder();
 for(const invalid of [null,{},JSON.parse(raw),JSON.stringify(JSON.parse(raw).policy),raw+'{}',
  '{"policy":{"name":"qa_guard","enforcementMode":"transparent"}}',
  raw.replace('"name":','"name":"other","name":'),
  raw.replace('"name":','"na\\u006de":"other","name":'),
  raw.replace('"template":','"signatures":[],"template":'),
  raw.replace('"policy":','"attachment":true,"policy":'),
  raw.replace('qa_guard','/Common/qa_guard'),raw.replace('transparent','disabled'),
  raw.replace('POST','GET'),raw.replace('"learn": true','"learn": "true"')]){
  assert.throws(()=>compareWafDraft(invalid),/^Error: WAF_BUILDER_DRAFT$/);
 }
});

const baseline='sys global-settings { hostname lab.example.invalid }\n';
async function replay(base=baseline,change=explicitCreate,undo=explicitDelete){
 const ctx={TextEncoder,TextDecoder,atob,postMessage:tx=>ctx.tx=structuredClone(tx)};
 runInNewContext(read('public/offline-worker.js'),ctx);
 const reports=[];
 for(const mode of [7,8]){
  ctx.tx=null;
  await ctx.onmessage({data:{mode,base,change,strict:true,network:'',target:'17.5.1.6'+(mode===8?'\n'+undo:'')}});
  reports.push(ctx.tx);
 }
 return reports;
}

test('The recorded detached transaction has a strict generated and supplied offline inverse only',async()=>{
 const report=await wafFixtureRollback();
 held(report);
 assert.equal(report.status,'OFFLINE_ONLY');
 assert.equal(report.fixtureOnly,true);
 assert.equal(report.modeledRollback,true);
 assert.equal(report.nativeVerified,false);
 assert.equal(report.proposal,hash(explicitCreate));
 assert.equal(report.inverse,hash(explicitDelete));
 for(const input of [builder(),{command:explicitCreate},{base:baseline},undefined])
  await assert.rejects(()=>wafFixtureRollback(input),/WAF_FIXED_SCOPE/);
});

test('Other passing transactions, pre-existing policies, bad inverses and contradictory reports stay out of scope',async()=>{
 const original=await replay();
 assert.equal(await matchesWafFixtureRollback(...original),true);
 for(const changed of [await replay(baseline+'# changed\n'),
  await replay(baseline,explicitCreate.replace('blocking-mode disabled','blocking-mode enabled')),
  await replay(baseline,explicitCreate.replace('qa_guard','other'),explicitDelete.replace('qa_guard','other'))]){
  assert.equal(changed[1].status,'PASS');
  assert.equal(await matchesWafFixtureRollback(...changed),false);
 }
 for(const invalid of [await replay(baseline+'asm policy /Common/qa_guard { active }\n'),
  await replay(baseline,explicitCreate,'delete asm policy /Common/wrong'),[null,null],
  original.toReversed(),[original[0],original[0]]])assert.equal(await matchesWafFixtureRollback(...invalid),false);
 for(const mutate of [r=>r.strict=false,r=>r.native_verified=true,r=>r.coverage.truncated=true,
  r=>r.change_report.coverage_gaps=1,r=>r.change_report.sha256.proposal=hash('other'),
  r=>r.changes[0].fields.pop(),r=>r.generated_rollback.script=explicitDelete,
  r=>r.rollback.residual_objects.push('orphan'),r=>r.rollback_gate.verified=false,
  r=>r.rollback.steps[0].object='asm policy /Common/other',r=>r.change_report.decision='BLOCK']){
  const pair=structuredClone(original);
  pair.forEach(mutate);
  assert.equal(await matchesWafFixtureRollback(...pair),false,String(mutate));
 }
 for(const mutate of [r=>r.manual_rollback.matches_baseline=false,r=>r.manual_rollback.steps=[],
  r=>r.manual_rollback.residual_objects.push('orphan'),r=>r.rollback_gate.source='generated',
  r=>r.change_report.sha256.rollback=hash(explicitDelete+'\n')]){
  const pair=structuredClone(original);
  mutate(pair[1]);
  assert.equal(await matchesWafFixtureRollback(...pair),false,String(mutate));
 }
});
