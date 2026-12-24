import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {readObservation,profiles} from '../scripts/rc91-matrix.mjs';
import {bindForward} from '../public/rc88-native.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {persistenceCases} from './rc91-persistence-cases.mjs';
import {derivedCases} from './rc91-derived-cases.mjs';
import {persistenceExamples} from '../public/rc91-persistence-examples.mjs';
import {derivedExamples} from '../public/rc91-derived-examples.mjs';
import {persistenceAlternative} from '../public/rc91-persistence-alternatives.mjs';
import {persistenceDraft,persistenceForText} from '../public/rc91-persistence-builder.mjs';
import {serviceComparison} from '../public/rc91-service-comparison.mjs';
import {serviceAudit} from '../scripts/rc91-service-audit.mjs';
const target='17.5.1.6';
const sha=text=>createHash('sha256').update(text).digest('hex');
const read=file=>readFileSync(new URL(file,import.meta.url),'utf8').replaceAll('\r\n','\n');
function worker(name){
 const ctx={TextEncoder,TextDecoder,atob,postMessage:v=>ctx.tx=structuredClone(v)};
 runInNewContext(read('../public/'+name),ctx);
 return async data=>{
  ctx.tx=null;
  await ctx.onmessage({data});
  assert.ok(ctx.tx&&!ctx.tx.error,ctx.tx?.error);
  return ctx.tx;
 };
}
const verify=worker('offline-worker.js'),predict=worker('rc88-native-worker.js');

const data={persistence:persistenceExamples(),derived:derivedExamples()};
const all=Object.values(data).flat();
const parts=Object.keys(data);
test('stock and custom persistence drafts have unique input, profile, family and request bindings',()=>{
 assert.equal(all.length,144);
 assert.equal(new Set(all.map(row=>row.text)).size,144);
 assert.equal(new Set(all.map(row=>row.id)).size,144);
 for(const cases of [persistenceCases,derivedCases]){
  assert.throws(()=>cases('unreviewed'));
  for(const {module,text,index,sha256} of cases()){
   const [part,id]=module.split('/');
   assert.equal(sha256,sha(text));
   const example=data[part][index];
   assert.equal(example.text,text);
   assert.equal(example.id,id);
   assert.equal(persistenceForText(text).group,example.group);
   for(const profile of profiles){
    const draft=persistenceDraft(id,profile);
    assert.equal(draft.base,modeledBaseline(profile));
    assert.equal(draft.text,text);
    assert.ok(text.includes(draft.request.destination+':'+draft.request.port+' '));
   }
  }
 }
 assert.throws(()=>persistenceDraft('http-cookie','other'));
 assert.throws(()=>persistenceDraft('unknown',profiles[0]));
});
test('all corrections preserve group, target and transport and independently match two accepts',async()=>{
 const outcomes=new Map();
 for(const part of parts){
  const r=await readObservation(part);
  assert.deepEqual(r.reports[0],r.reports[1]);
  for(const [i,row] of data[part].entries())outcomes.set(row.text,r.reports[0][i][1]);
 }
 for(const {text,group} of all){
  const fix=persistenceAlternative(text);
  const accepted=outcomes.get(text)==='ACCEPTED';
  assert.equal(!!fix,!accepted,text);
  assert.equal(persistenceAlternative(text+' '),null);
  if(accepted)continue;
  const target=persistenceForText(fix.text);
  assert.equal(outcomes.get(fix.text),'ACCEPTED');
  assert.equal(group,target.group);
  assert.equal(target.id,fix.id);
  assert.ok(fix.advice);
  // No corrections may replace a backend, change TLS or detach WAF/APM.
  const service=t=>t.split('\n').filter(line=>!line.startsWith('ltm persistence ')).join('\n')
   .replace(/ persist \{ .*? \} \}(?= fallback-persistence| policies| source-address-translation)/,'')
   .replace(/ fallback-persistence \S+/,'');
  assert.equal(service(text),service(fix.text));
  for(const profile of profiles){
   const base=modeledBaseline(profile);
   const correction=await serviceComparison(base,text,profile);
   assert.equal(correction?.text,fix.text);
   assert.equal(correction.rollbackVerified,false);
   assert.equal(await serviceComparison(base+'\n',text,profile),null);
  }
 }
});
test('renaming local objects preserves advisory classes without reusing live evidence',async()=>{
 for(const part of parts){
  const receipt=await readObservation(part);
  for(const [p,profile] of profiles.entries()){
   const base=modeledBaseline(profile);
   for(const [i,{text,id}] of data[part].entries()){
    const change=text.replaceAll('/Common/stick91_','/Common/client_test_');
    const tx=await verify({base,change,mode:1,target,network:'',strict:true});
    const model=await predict({base,change,target});
    assert.equal(tx.status,model.strict);
    assert.equal(model.proposal,sha(change));
    assert.equal(model.eligible,false);
    assert.equal(model.nativeVerified,false);
    const accepted=receipt.reports[p][i][1]==='ACCEPTED';
    assert.equal(['MODELED_PASS','ACCEPTANCE_POSSIBLE'].includes(model.result.prediction),accepted,id);
    if(!accepted)assert.equal(model.result.prediction,'REJECTION_RISK',id);
    if(tx.status==='REVIEW')assert.equal(bindForward(tx,model).blocked,true);
    if(tx.status==='PASS')assert.ok(accepted&&tx.rollback_gate.verified,id);
    const stored=await recordedMerge(base,change,profile,target,tx);
    assert.equal(stored.match,false);
    assert.equal(stored.eligible,false);
    assert.equal(persistenceAlternative(change),null);
    assert.equal(persistenceForText(change),null);
   }
  }
 }
});

test('an unmeasured access attachment, client or log setting cannot use the persistence prediction',async()=>{
 const profile='asm,ltm',base=modeledBaseline(profile);
 const {text}=persistenceDraft('combined-fallback',profile);
 for(const change of [
  text.replace('8080','8081'),
  text.replace('192.0.2.81','192.0.2.84'),
  text.replace('log-settings','other-log-setting'),
  text.replace('stick91_ap log-settings','missing_ap log-settings'),
  text.replace('/Common/clientssl { context clientside }','/Common/clientssl { context serverside }'),
  text.replace('source-address-translation','description sample source-address-translation'),
  text.replace('fallback-persistence /Common/source_addr','fallback-persistence /Common/unknown_profile')
 ]){
  assert.notEqual(change,text);
  const forecast=await predict({base,change,target});
  assert.ok(!['PERSISTENCE_SERVICE','PERSISTENCE_AMBIGUOUS'].includes(forecast.result.code));
  assert.equal(forecast.eligible,false);
  assert.equal(persistenceForText(change),null);
  assert.equal(await serviceComparison(base,change,profile),null);
 }
});

test('audit every paired acceptance and rejection, correction, omitted step and attempted early delete',async()=>{
 const report=await serviceAudit(false,parts);
 assert.deepEqual(report.comparisons,{
  persistence:{counts:{ACCEPTED:104,MCPD_REJECTED:112},priorUnknown:54,priorDisagreements:34,priorFalsePass:24},
  derived:{counts:{ACCEPTED:30,MCPD_REJECTED:42},priorUnknown:0,priorDisagreements:16,priorFalsePass:14}
 });
 assert.equal(report.accepted,134);
 assert.equal(report.rejected,154);
 assert.equal(Object.keys(report.corrections).length,77);
 assert.ok(Object.values(report.corrections).every(n=>n===2));
 assert.equal(report.verified,78);
 assert.equal(report.rehearsals.total,56);
 assert.equal(report.persistenceStructure.held,56);
 assert.equal(report.persistenceStructure.premature,48);
 assert.equal(report.negativeControls,384);
 assert.equal(report.persistenceStructure.omissions,360);
 assert.equal(report.committedRecovery,false);
 assert.equal(report.trafficVerified,false);
 assert.equal(report.deploymentEnabled,false);
});
