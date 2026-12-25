// Paired verification recorded warnings for the originals. Only the changed
// text was accepted. The independent APM set stays outside editor lookups.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {readReceipt,start} from '../scripts/rc91-review-baseline.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {serviceComparison} from '../public/rc91-service-comparison.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const comparison=(part,index)=>{
 if(part===2)return [2,161];
 if(part==='variants')return ['followup',108];
 if(part==='followup')return ['remedies',44];
 if(part===5)return index===70?[4,0]:[5,index-12];
 if(part==='accessprobe')return [part,index-19];
 if(part==='cadence')return [part,index+3];
 assert.equal(part,'probes');
 const key=index%36;
 return [part,index-key+(key>30?32:0)];
};

test('each of the 26 paired warnings maps to an accepted change, with 23 available in the editor',async()=>{
 await prepareFull();
 const {inspect,target}=editInspector(false,'merge');
 const data=new Map();
 const rows=part=>{
  if(!data.has(part)){
   const cases=selectCases('rc88-full-asm-'+part),record=readReceipt(part);
   assert.equal(record.inputs,hash(JSON.stringify(cases.map(row=>row.sha256))));
   assert.ok(record.validationOnly&&record.unchanged&&!record.rollbackVerified&&!record.deploymentEnabled);
   data.set(part,{cases,reports:record.reports});
  }
  return data.get(part);
 };
 const seen=new Set(),counts={timing:0,logging:0,independent:0};
 for(const {part} of start.results){
  const record=readReceipt(part);
  for(const [index,result] of record.reports[0].entries()){
   const [exit,kind]=result;
   if(!kind.endsWith('_WARNING'))continue;
   assert.equal(exit,0);
   assert.deepEqual(record.reports[1][index],result);
   const original=rows(part).cases[index],label=part+' #'+index;
   assert.ok(!seen.has(original.sha256),label);
   seen.add(original.sha256);
   const [next,j]=comparison(part,index);
   const fixed=rows(next).cases[j];
   assert.notEqual(original.sha256,fixed.sha256,label);
   for(const report of rows(next).reports)assert.deepEqual(report[j],[0,'ACCEPTED'],label);
   const timing=kind==='MONITOR_WARNING',privateSet=part==='accessprobe';
   counts[privateSet?'independent':timing?'timing':'logging']++;
   if(timing){
    const lines=original.text.split('\n'),updated=fixed.text.split('\n');
    assert.equal(lines.length,updated.length);
    const changed=lines.flatMap((line,k)=>line===updated[k]?[]:[k]);
    assert.equal(changed.length,1,label);
    const k=changed[0];
    assert.match(lines[k],/^ltm monitor (http|https|tcp) /);
    const withoutTiming=line=>line.replace(/ (interval|timeout) \d+/g,'');
    assert.equal(withoutTiming(lines[k]),withoutTiming(updated[k]),label);
    if(part!=='probes'&&part!=='cadence')assert.equal(original.text.replace(/timeout [45] /,'timeout 16 '),fixed.text);
   }else{
    assert.equal(kind,'APM_LOG_WARNING');
    assert.equal(fixed.text.replace(' log-settings { /Common/default-log-setting }',''),original.text,label);
   }
   for(const modules of start.profiles){
    const base=modeledBaseline(modules),change=original.text;
    const tx=await inspect(base,change),alt=await inspect(base,fixed.text);
    assert.equal(tx.status,'REVIEW',label);
    assert.equal(tx.change_report.decision,'BLOCK',label);
    assert.ok(!tx.rollback_gate.verified&&!tx.native_verified,label);
    const source=await recordedMerge(base,change,modules,target,tx);
    const archived=source.comparison.review?.correction;
    const compared=await serviceComparison(base,change,modules);
    assert.ok(!archived||!compared,label);
    const correction=archived??compared;
    assert.ok(!source.match&&!source.eligible,label);
    assert.equal(await serviceComparison(base,change+' ',modules),null);
    assert.equal(await serviceComparison(base+'\n',change,modules),null);
    assert.equal(await serviceComparison(base,fixed.text,modules),null);
    if(privateSet){
     assert.equal(source.comparison.reason,'NO_MATCH');
     assert.equal(source.comparison.review?.correction,undefined);
     assert.equal(correction,null);
     assert.equal((await recordedMerge(base,fixed.text,modules,target,alt)).comparison.reason,'NO_MATCH');
     continue;
    }
    assert.equal(source.comparison.reason,'RECORDED_WARNING');
    assert.equal(source.comparison.decision,'WARNING');
    assert.ok(source.blocked&&!source.comparison.nativeVerified&&!source.comparison.rollbackVerified);
    if(timing)assert.equal(source.timingWarning,true,label);
    else assert.match(source.message,/APM logging warning/);
    for(const stale of [await recordedMerge(base,change+' ',modules,target,tx),
     await recordedMerge(base,change,modules,target,alt)]){
     assert.equal(stale.timingWarning,undefined);
     assert.equal(stale.comparison.review?.correction,undefined);
     assert.doesNotMatch(stale.message,/APM logging warning/);
    }
    assert.equal(correction?.text,fixed.text,label);
    assert.equal(correction.sha256,hash(fixed.text));
    assert.ok(Object.isFrozen(correction)&&!correction.eligible&&!correction.deploymentEnabled&&!correction.rollbackVerified);
    assert.equal(correction.strict,alt.status);
    const reference=await recordedMerge(base,fixed.text,modules,target,alt);
    assert.ok(reference.match&&!reference.eligible);
    assert.equal(reference.record.native,'ACCEPTED');
    assert.equal(alt.status,timing||modules==='apm,ltm'?'PASS':'REVIEW');
    if(timing){
     // All 19 accepted monitor alternatives restore the model but leave
     // the affected service without a matching request on either profile.
     assert.equal(!!archived,part===2,label);
     assert.deepEqual([reference.comparison.reviewRequired,reference.comparison.risk,
      reference.comparison.rollbackVerified,reference.comparison.nativeVerified],
      [true,'REVIEW',true,false],label);
     const {impact,factors}=alt.change_report;
     assert.deepEqual([impact.status,impact.virtual_count,impact.untested_virtuals],['COMPARED',1,1],label);
     assert.deepEqual(impact.virtuals,alt.changes.map(c=>c.object).filter(s=>s.startsWith('ltm virtual ')),label);
     assert.deepEqual(factors.map(f=>[f.code,f.points]),[['UNTESTED',10]],label);
     assert.match(factors[0].reason,/no matching test request/,label);
    }else{
     const apm=modules==='apm,ltm';
     assert.equal(alt.change_report.decision,apm?'REVIEW':'BLOCK');
     assert.equal(reference.blocked,!apm);
     if(apm)assert.ok(alt.change_report.factors.some(f=>f.code==='UNTESTED'));
    }
    if(alt.status==='PASS'){
     const full=await inspect(base,fixed.text,alt.generated_rollback.script);
     assert.ok(full.manual_rollback.matches_baseline&&full.rollback_gate.verified&&!full.native_verified);
     assert.equal(full.change_report.decision,'REVIEW',label);
     if(timing)assert.deepEqual(full.change_report.factors,alt.change_report.factors,label);
    }
   }
  }
 }
 assert.deepEqual(counts,{timing:19,logging:4,independent:3});
});
