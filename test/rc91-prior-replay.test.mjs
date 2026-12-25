// The field comparator, persisted stanza check and offline exercise answer
// different questions. The offline exercise never establishes appliance state.
import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {validateReadback,validatePriorReadback,priorReplay} from '../scripts/rc91-prior-replay.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {settingsRows} from '../public/rc88-settings-draft.mjs';
import {singletons} from './rc46-platform.mjs';

const source=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
const hash=text=>createHash('sha256').update(text).digest('hex');
const profiles=['asm,ltm','apm,ltm'];
const settings=settingsRows.filter(r=>r.modules===profiles[0]&&r.kind!=='sslo');
const historical=source('rc91-ve-priority.json');
const paired=()=>source('rc91-ve-prior.json');
function held(r){
 assert.equal(r.status,'HOLD');
 assert.equal(r.blocked,true);
 for(const flag of ['eligible','rollbackVerified','nativeVerified','freshDeviceEvidence','reentryAuthorized','deploymentEnabled'])
  assert.equal(r[flag],false);
}

test('the earlier effective value comparison never attests that a stanza existed',()=>{
 const old=validateReadback(historical);
 held(old);
 assert.deepEqual(old,validateReadback(historical.replaceAll('\n','\r\n')));
 assert.equal(old.combinedTrialProfile,profiles[0]);
 assert.deepEqual(old.listings,profiles.map(modules=>({
  modules,effective:{ntp:'MATCH',schedule:'MATCH',analytics:'MATCH'},
  stanza:{ntp:'UNKNOWN',schedule:'UNKNOWN',analytics:'ABSENT'}
 })));
 assert.throws(()=>validateReadback(historical.replace('ABSENT','EMPTY')));
 assert.throws(()=>validateReadback(historical.replace('MATCH','DIFFERENT')));
 assert.throws(()=>validateReadback(historical,hash(historical)));
});

test('the later paired receipt binds nine discarded batches and distinct shape evidence per profile',()=>{
 const text=paired(),observed=validatePriorReadback(text),old=validateReadback(historical);
 held(observed);
 assert.deepEqual(observed,validatePriorReadback(text.replaceAll('\n','\r\n')));
 assert.ok(old.finished<observed.started&&old.evidence!==observed.evidence);
 assert.equal(observed.validationOnly,true);
 assert.deepEqual(observed.listings.map(r=>r.modules),profiles);
 for(const [i,listing] of observed.listings.entries()){
  assert.deepEqual(listing.effective,old.listings[i].effective);
  assert.deepEqual(listing.stanza,{ntp:'EMPTY',schedule:'ABSENT',analytics:'ABSENT'});
  assert.deepEqual(listing.accepted,['ntp','analytics','schedule'].flatMap(k=>['forward','inverse','combined'].map(p=>k+'/'+p)));
 }
 for(const edit of [r=>r.evidence='e'.repeat(64),r=>r.finished--,r=>r.reports.reverse(),
  r=>r.reports[0].effective.ntp='UNKNOWN',r=>r.reports[1].accepted.pop(),r=>r.reports[1].accepted.reverse(),
  r=>r.rollbackVerified=true,r=>r.deploymentEnabled=true,
  r=>r.reports[0].stanzas.analytics=r.reports[0].stanzas.analytics==='ABSENT'?'EMPTY':'ABSENT']){
  const changed=JSON.parse(text);
  edit(changed);
  assert.throws(()=>validatePriorReadback(JSON.stringify(changed,null,2)+'\n'));
 }
});

test('only explicit synthetic values restore all six edits in both directions, with strict generated and supplied inverses',async()=>{
 const native=process.platform==='linux'&&process.arch==='x64';
 const result=await priorReplay(native);
 held(result);
 assert.equal(result.reports,84);
 assert.equal(result.nativeComparisons,native?84:0);
 assert.equal(result.cases.length,6);
 const keys=new Set();
 for(const row of result.cases){
  held(row);
  const {kind,modules,synthetic}=row;
  keys.add(modules+'/'+kind);
  const {prior,change}=settings.find(r=>r.kind===kind);
  const inverse=singletons.get(change.trim())[3]+'\n';
  const i=profiles.indexOf(modules);
  assert.equal(row.historicalStanza,result.historical.listings[i].stanza[kind]);
  assert.equal(row.observedStanza,result.observed.listings[i].stanza[kind]);
  assert.equal(row.effective,'MATCH');
  assert.deepEqual(row.discarded,['forward','inverse','combined']);
  assert.deepEqual(synthetic,{baseline:hash(modeledBaseline(modules)+prior),proposal:hash(change),
   inverse:hash(inverse),strict:'PASS',matchesBaseline:true,wrongInverse:'FAIL'});
  assert.deepEqual(row.reverse.synthetic,{baseline:hash(modeledBaseline(modules)+change),proposal:hash(prior),
   inverse:hash(singletons.get(change.trim())[2]+'\n'),strict:'PASS',matchesBaseline:true,wrongInverse:'FAIL'});
  assert.deepEqual(row.reverse.controls,row.controls);
  for(const label of ['empty','absent'])assert.deepEqual(row.controls[label],
   {strict:'REVIEW',inverse:'FAIL',restored:false});
 }
 assert.deepEqual(keys,new Set(profiles.flatMap(m=>settings.map(r=>m+'/'+r.kind))));
 assert.doesNotMatch(JSON.stringify(result),/modify sys |modify analytics |time\.example\.invalid|192\.0\.2\./);
 await assert.rejects(priorReplay({settings:'custom'}));
});

test('a synthetic partial prior, mixed provisioning or duplicate setting cannot inherit rollback credit',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(source('../public/offline-worker.js'),ctx);
 for(const {kind,change,prior} of settings){
  const target='17.5.1.6\n'+singletons.get(change.trim())[3]+'\n';
  const variants=['apm,asm,ltm','ltm','apm','cgnat,ltm','apm,ltm,urldb'].map(m=>modeledBaseline(m)+prior);
  variants.push(modeledBaseline('apm,ltm').replace('apm { level nominal','apm { level none')+prior);
  for(const profile of profiles){
   const baseline=modeledBaseline(profile);
   variants.push(baseline+prior+prior,baseline+prior.replace(' }\n',' extra-field unknown }\n'));
   if(kind==='analytics')variants.push(baseline+prior.replace(' offbox-tcp-port 0',''));
  }
  const attempts=variants.map(base=>({base,proposal:change}));
  if(kind==='ntp'||kind==='analytics'){
   const proposal=kind==='ntp'?change.replace('time.example.invalid','other.example.invalid'):
    change.replace('192.0.2.18','192.0.2.19');
   assert.notEqual(proposal,change);
   attempts.push({base:modeledBaseline('apm,ltm')+prior,proposal});
  }
  for(const {base,proposal} of attempts){
   ctx.result=null;
   await ctx.onmessage({data:{mode:9,target,strict:true,network:'',base,change:proposal}});
   const tx=ctx.result;
   if(tx.status==='ERROR'){
    assert.ok(base.endsWith(prior+prior)&&tx.findings.some(f=>f.code==='INPUT'));
   }else{
    assert.equal(tx.status,'FAIL');
    assert.equal(tx.rollback_gate.verified,false);
    assert.equal(tx.manual_rollback.matches_baseline,false);
    assert.equal(tx.change_report.decision,'BLOCK');
   }
  }
 }
});
