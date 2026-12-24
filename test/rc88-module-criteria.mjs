// Node 24: node test/rc88-module-criteria.mjs > /tmp/rc88-module-criteria.json
// Read-only, deterministic. No network, raw proposals, LDAP values or credentials.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import snapshot from '../public/qualification-data.mjs';
import {comparePlatform,compareProvisioning} from '../public/qualification.mjs';
import {rehearsalGroup,rehearseLdap,controlDigest} from '../public/rc88-review.mjs';
import {compare88,projectAccess88,projectReviews88} from '../scripts/rc88-evidence.mjs';
import {expectedReviews} from './rc88-review-trial.mjs';
import {singletons} from './rc46-platform.mjs';
import {attachPlatform} from './rc47-evidence.mjs';
import {replayBase} from './rc30-coverage.mjs';
import originals from './rc87-inputs.json' with {type:'json'};
import hidden from './rc46-hidden.json' with {type:'json'};
import receipts from './rc46-recovery.json' with {type:'json'};
import filter from './rc46-filter.json' with {type:'json'};
import merge from './rc88-ve-live.json' with {type:'json'};
import mergeRepeat from './rc88-ve-repeat.json' with {type:'json'};
import first from './rc88-live.json' with {type:'json'};
import repeat from './rc88-repeat.json' with {type:'json'};
import access from './rc88-access-live.json' with {type:'json'};

const version='17.5.1.6',build='0.0.25';
const hash=x=>createHash('sha256').update(x).digest('hex');
const key=(modules,digest)=>[version,build,modules,digest].join('/');
const checks=new Map([
 ['apm profile access','Check policy and log bindings. Test allowed and denied sessions through the assigned listener before and after recovery.'],
 ['apm resource webtop','Compare assigned resources visible to an entitled user and inaccessible to a denied user.'],
 ['apm url-filter','Exercise a permitted URL and a blocked category. Verify the expected policy decision and audit event for each.'],
 ['apm aaa ldap','Use a disposable directory account under protected custody. Require a permitted bind to succeed and a denied bind to fail. Restore the prior binding or absence, revoke the disposable credential and prove it no longer binds.'],
 ['security firewall policy','Check virtual server attachment and rule order. Require expected accept and drop decisions with matching counters.'],
 ['security firewall rule-list','Check every referencing policy and precedence. Replay matching and nonmatching flows with expected rule counters.'],
 ['gtm datacenter','Check site and server membership. Confirm DNS answers before, during and after a site availability change.'],
 ['gtm pool a','Check A pool members and availability. Compare round-robin answers and verify an unavailable member is excluded.'],
 ['gtm wideip a','Verify pool references, healthy A answers and fallback when no member is available.'],
 ['gtm link','Check the datacenter, router and link health. Verify routing on loss and recovery of a link.'],
 ['ltm profile analytics','Check listener attachment. Correlate known requests to counters and ensure unrelated traffic is excluded.'],
 ['ltm lsn-pool','Verify address translation and allocated ports remain in range. Check exhaustion handling and release after session closure.'],
 ['pem policy','Verify matching subscriber classification and enforcement. Compare an unmatched subscriber and confirm original behavior returns.'],
 ['security anti-fraud profile','Verify listener association, a synthetic alert and a clean request with no unexpected alert.'],
 ['analytics global-settings','Use a controlled receiver. Confirm expected telemetry delivery and cessation after restoring the previous destination.'],
 ['sys ntp','Verify source reachability and time synchronization. Confirm the previous server list and clock behavior after restoration.'],
 ['sys url-db download-schedule urldb','Resolve any ModuleNotLicensed prompt. Verify license, schedule status and actual download behavior before and after restoration.'],
 ['sys provision sslo','Verify service availability and original provisioning after a restart in an approved maintenance window.']
]);

function recordings(){
 compare88(first,repeat);
 const reports=expectedReviews();
 for(const live of [merge,mergeRepeat]){
  const {recordedAt,batches,suites,...record}=live;
  assert.deepEqual(projectReviews88({...record,reports},record.finished),live);
 }
 assert.ok(merge.finished<mergeRepeat.started&&merge.evidence!==mergeRepeat.evidence);
 assert.deepEqual(merge.profiles,mergeRepeat.profiles);
 assert.deepEqual(merge.suites,mergeRepeat.suites);
 const {recordedAt:at,batches:n,negativeControls,serviceRecoveryVerified,exclusiveWriterProven,...trial}=access;
 assert.deepEqual(projectAccess88(trial,trial.finished),access);
 assert.deepEqual(access.listing,repeat.settings.listings[1]);
 return reports;
}

function inspector(){
 const bytes=readFileSync(new URL('./recorded-rc88/offline-worker.js',import.meta.url));
 assert.equal(hash(bytes),snapshot.engine);
 const w={TextEncoder,TextDecoder,atob,postMessage:r=>w.result=r};
 runInNewContext(bytes.toString(),w);
 return async data=>{w.result=null;await w.onmessage({data});return w.result};
}

// Never infer permission to reuse a known inverse against a changed
// baseline. A structural match alone can coexist with a blocked gate.
async function wrongBaseline(inspect,base,change,undo){
 const result=await inspect({mode:9,strict:true,base,change,network:'',target:version+'\n'+undo});
 assert.deepEqual([result.strict,result.mode,result.target_version,result.native_verified],
  [true,'merge',version,false]);
 const digests=result.change_report.sha256;
 assert.deepEqual([digests.baseline,digests.proposal,digests.rollback],
  [hash(base),hash(change),hash(undo)]);
 const gate=result.rollback_gate;
 assert.ok(['REVIEW','FAIL'].includes(result.status));
 assert.deepEqual([gate.source,gate.status,gate.verified],['supplied','BLOCKED',false]);
 return result.status;
}

async function rejectionChecks(row,text,inspect){
 if(row.validation87.template){
  const blocked=[];
  for(const state of ['existing','absent']){
   for(const fault of ['allowedDenied','deniedAllowed','timeout','restoreFailed','revocationFailed','stillValid','directoryDown','incomplete']){
    const result=rehearseLdap(row,state,fault);
    assert.deepEqual([result.synthetic,result.deviceContacted,result.rollbackVerified,result.deploymentEnabled],
     [true,false,false,false]);
    assert.equal(result.outcome,'MISMATCH');
    assert.ok(result.checks.some(c=>!c.matched));
    blocked.push(state+'/'+fault);
   }
  }
  return {synthetic:true,blocked};
 }
 const visibility=row.reviewAction==='visibility';
 const control=row.recoveryControl;
 const original=visibility?control.example.original:row.platformExample.base;
 const correction=visibility?control.example.provisioned:original;
 const undo=visibility?control.undo:singletons.get(text.trim())[3]+'\n';
 // An unknown setting is not a known default. A pre-existing object or
 // already-applied setting cannot use the creation-time inverse either.
 const missing=await wrongBaseline(inspect,original,text,undo);
 const present=await wrongBaseline(inspect,correction+text,text,undo);
 assert.equal(present,'FAIL');
 return {synthetic:true,blocked:[visibility?'original-profile':'missing-prior','already-present'],
  originalDecision:missing,existingDecision:present};
}

async function checklist(row,rows,reports,inspect){
 const {modules,validation87:{original:source},validation88}=row;
 const hits=originals.filter(f=>f.sources.some(s=>s.modules===modules&&s.source+' #'+s.index===source));
 assert.equal(hits.length,1);
 const [{text,sha256}]=hits;
 const id=key(modules,sha256);
 assert.equal(hash(text),sha256);
 assert.ok(row.sources.some(s=>s[1]===source));
 assert.deepEqual([row.version,row.build,row.status,row.verdict,row.rollback],[version,build,'ACCEPTED','REVIEW',0]);
 const template=text.includes('@EPHEMERAL@');
 const profiles=reports.filter(report=>report.rows.some(r=>r[template?'templateSha256':'sha256']===sha256&&
  r.status==='ACCEPTED'&&r.exit===0)).map(report=>report.provisioned.join(','));
 assert.ok(profiles.length);
 const matching=profiles.includes(modules);
 assert.deepEqual(validation88,{profiles,template,matching,recordedAt:merge.recordedAt});
 const family=row.hiddenNamespace??(template?'apm aaa ldap':text.split(' {')[0]);
 assert.ok(checks.has(family));
 const recorded={mergeProfiles:profiles,matching,template};
 const required=[];
 if(!matching)required.push('Repeat the exact merge validation on the original module profile. A result on another profile cannot qualify this case.');
 const exact=receipts.filter(([k])=>k===id);
 if(row.hiddenNamespace){
  assert.equal(row.reviewAction,'visibility');
  assert.equal(controlDigest(row),sha256);
  assert.ok(hidden.some(([k,name])=>k===id&&name===family));
  assert.equal(exact.length,0);
  assert.equal(row.nativeRecovery,undefined);
  const control=row.recoveryControl;
  const other=key(control.modules,sha256);
  assert.notEqual(other,id);
  const count=row.checkpoint.prefixes;
  if(family==='apm url-filter'){
   assert.deepEqual([control.reference,control.externalObjects],['RC.46 URL filter',1]);
  }else{
   const targets=rows.filter(r=>r.modules===control.modules&&r.version===version&&r.build===build&&
    r.sources.some(s=>s[1]===control.reference));
   assert.equal(targets.length,1);
   const [target]=targets;
   assert.deepEqual(target.nativeRecovery,{method:'live',objects:count});
   assert.deepEqual([target.status,target.verdict,target.rollback],['ACCEPTED',template?'REVIEW':'PASS',template?0:1]);
  }
  if(family==='apm url-filter')assert.deepEqual(filter,[[other,count]]);
  else assert.deepEqual(receipts.filter(([k])=>k===other),[[other,'live',count]]);
  recorded.recovery='HIDDEN_ON_ORIGINAL';
  recorded.otherProfile={modules:control.modules,objects:count,source:'RC.46'};
  required.push('Require complete readback of the object family, dependencies and consumers on the intended target. If unavailable, keep this case blocked. Treat a provisioning change as a separate plan.');
 }else{
  assert.equal(row.reviewAction,template?'credentials':'platform');
  assert.deepEqual(exact,[[id,row.nativeRecovery.method,1]]);
 }
 let offline;
 if(row.reviewAction==='platform'){
  assert.equal(row.platformExample.change,text);
  assert.equal(row.platformExample.base,replayBase(id));
  const {outcome}=row.platformExercise;
  recorded.recovery='RC47_'+outcome.toUpperCase();
  const {alternative}=await comparePlatform(row,inspect);
  if(outcome==='unchanged'){
   assert.equal(alternative,'OMIT');
   offline='OMIT_IF_NOMINAL';
   required.push('Confirm SSLO is still nominal, omit this redundant change and verify the remaining plan. Never disable SSLO as an inverse for a no-op.');
  }else{
   if(outcome==='residue')required.push('First use left an empty stanza. Demonstrate restoration of the original absence and service health, including interrupted recovery.');
   const prior=row.baselineControl??row.effectiveControl;
   if(prior){
    assert.equal(alternative,'PASS');
    offline='EXPLICIT_PRIOR_ONLY';
    required.push((row.effectiveControl?'For an existing stanza only, require':'Require')+' actual prior readback matching '+prior.original+'. Rehearse the generated and supplied inverse on that exact baseline.');
   }else{
    assert.equal(alternative,'BLOCKED');
    offline='FIRST_USE_BLOCKED';
   }
   const name=new Map([['analytics global-settings','analytics'],['sys provision sslo','sslo'],
    ['sys ntp','ntp'],['sys url-db download-schedule urldb','schedule']]).get(family);
   const listing=repeat.settings.listings.find(r=>r.modules===modules);
   recorded.effectiveSetting=listing?.settings[name]??'PROFILE_NOT_SAMPLED';
   if(name==='analytics')recorded.analyticsStanza=listing.settings.analyticsStanza;
  }
 }else{
  const [asm,apm]=repeat.settings.listings.map(r=>r.namespaces[family]);
  assert.deepEqual(row.readback88,{family,asm,apm});
  recorded.listings={'asm,ltm':asm,'apm,ltm':apm};
  if(template){
   if(!row.hiddenNamespace){
    assert.equal(row.nativeRecovery.method,'live');
    recorded.recovery='TEMPORARY_OBJECT_REMOVED';
   }
   for(const state of ['existing','absent']){
    const sample=rehearseLdap(row,state);
    assert.ok(sample.synthetic&&sample.checks.length&&sample.checks.every(c=>c.matched));
    assert.equal(sample.rollbackVerified,false);
   }
   offline='SYNTHETIC_BINDS_ONLY';
  }else{
   const {modules:other,example}=row.recoveryControl;
   assert.deepEqual(example,{change:text,original:replayBase(id),provisioned:replayBase(key(other,sha256))});
   assert.equal((await compareProvisioning(row,inspect)).alternative,'PASS');
   offline='OTHER_PROFILE_ONLY';
   if(['apm profile access','gtm wideip a'].includes(family)){
    const group=await rehearsalGroup(row,rows);
    assert.ok(group);
    required.push('Prove all-or-nothing execution for the '+group.objects+' objects under interruption. Stop on partial state. Never reuse the complete inverse against a subset.');
   }
   if(family==='apm profile access')required.push('Keep creation and recovery in separate transactions. The two APM + LTM paired policy examples received MCPD 01070295 on combined deletion.');
   if(family==='apm url-filter')required.push('Require committed restoration on the intended profile. APM + LTM validation and discard did not demonstrate recovery.');
  }
 }
 if(offline!=='OMIT_IF_NOMINAL'){
  required.push(checks.get(family));
  required.push('Compare restored object values, references, baseline fingerprint and service behavior with the protected original. Any unexplained difference keeps the hold.');
 }
 const negativeControls=await rejectionChecks(row,text,inspect);
 return {source,modules,sha256,family,negativeControls,status:'HOLD',recorded,offline,required};
}

export async function moduleCriteria(rows=snapshot.rows){
 const reports=recordings(),inspect=inspector();
 const selected=rows.filter(r=>['visibility','credentials','platform'].includes(r.reviewAction));
 assert.equal(selected.length,26);
 const cases=[];
 for(const row of selected)cases.push(await checklist(row,rows,reports,inspect));
 assert.equal(new Set(cases.map(c=>key(c.modules,c.sha256))).size,26);
 const settings=new Map(selected.filter(r=>r.reviewAction==='platform').map(r=>
  [key(r.modules,r.platformExample.sha256),{...r,platformExercise:undefined}]));
 attachPlatform(settings);
 for(const row of selected.filter(r=>r.reviewAction==='platform'))
  assert.deepEqual(settings.get(key(row.modules,row.platformExample.sha256)).platformExercise,row.platformExercise);
 const totals={cases:cases.length,matchingMergeProfile:cases.filter(r=>r.recorded.matching).length,
  byControl:Object.fromEntries(Object.entries(Object.groupBy(cases,r=>r.offline)).map(([k,v])=>[k,v.length]))};
 return {scope:'VE',status:'HOLD',version,build,recordedAt:merge.recordedAt,repeatedAt:mergeRepeat.recordedAt,worker:snapshot.engine,
  freshDeviceEvidence:false,rollbackVerified:false,deploymentEnabled:false,reentryAuthorized:false,
  prerequisites:['Use an authorized, isolated VE with matching build and module profile. Check licensing and readiness.',
   'Protect original state, dependencies and service samples. Verify recovery before any change and stop on drift.',
   'Record MCPD decisions and actual restoration separately. Simulation and validate-only receipts cannot authorize deployment.'],
  totals,cases};
}
if(import.meta.main)console.log(JSON.stringify(await moduleCriteria(),null,2));
