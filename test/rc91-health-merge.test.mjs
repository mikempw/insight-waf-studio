import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {readObservation,predict,comparePart,profiles} from '../scripts/rc91-matrix.mjs';
import {healthCases} from './rc91-health-cases.mjs';
import {healthExamples} from '../public/rc91-health-examples.mjs';
import {parseCorpus,prepareFull} from './ve-corpus.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {structuralCandidate} from '../public/rc91-structural-inverse.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';
const hash=s=>createHash('sha256').update(s).digest('hex');
const read=name=>readFileSync(new URL(name,import.meta.url),'utf8').replaceAll('\r\n','\n');

test('all fixed pool monitor declarations require complete paired outcomes',async()=>{
 await prepareFull();
 const rows=healthCases();
 assert.throws(()=>healthCases([]));
 assert.throws(()=>healthExamples('other'));
 const capture=rows.map(r=>r.sha256+' 0 ACCEPTED').join('\n')+'\nUNCHANGED\n';
 for(const mode of ['asm','apm']){
  const key='rc88-full-'+mode+'-health';
  assert.equal(parseCorpus(capture,key).rows.length,91);
  assert.throws(()=>parseCorpus(capture.replace('UNCHANGED',''),key));
  assert.throws(()=>parseCorpus(capture.replace(rows[0].sha256,rows[1].sha256),key));
 }
});

test('replay retains original missing forecasts and closes every false strict pass',async()=>{
 const record=await readObservation('health');
 const raw=read('rc91-health-merge-plan.json');
 assert.equal(hash(raw),'07528bf1ccd53a8adf70997d0c7b54a8cd904cab92a73e0befffc934449bd999');
 const before=JSON.parse(raw).results[0];
 for(const row of before.rows){
  assert.equal(row.nulls.length,15);
  assert.ok(row.nulls.every(i=>row.strict[i]==='F'&&row.forecast[i]==='?'));
 }
 const prior=comparePart(before,record);
 assert.equal(prior.disagreements.length,10);
 assert.equal(prior.strictConflicts.length,10);
 assert.equal(prior.unknown.length,68);
 const current=(await predict(['health'])).results[0];
 assert.deepEqual(comparePart(current,record),{
  counts:{ACCEPTED:106,SYNTAX_REJECTED:28,MCPD_REJECTED:48},unknown:[],disagreements:[],strictConflicts:[]
 });
});

test('all accepted declarations restore the object inventory and each omitted deletion is caught',async()=>{
 const ctx={atob,TextEncoder,TextDecoder,postMessage:r=>ctx.tx=structuredClone(r)};
 runInNewContext(read('../public/offline-worker.js'),ctx);
 const record=await readObservation('health'),version='17.5.1.6',build='0.0.25';
 let restored=0,omissions=0,aliases=0;
 for(const [p,modules] of profiles.entries()){
  const base=modeledBaseline(modules);
  for(const [i,{id,text:change}] of healthExamples().entries()){
   const run=async undo=>{
    ctx.tx=null;
    await ctx.onmessage({data:{mode:undo?9:1,base,change,network:'',strict:true,target:version+(undo?'\n'+undo:'')}});
    const tx=ctx.tx;
    assert.equal(tx.native_verified,false,id);
    assert.equal(tx.change_report.sha256.proposal,hash(change));
    assert.equal(tx.change_report.sha256.baseline,hash(base));
    if(undo)assert.equal(tx.change_report.sha256.rollback,hash(undo));
    return tx;
   };
   const tx=await run(),accepted=record.reports[p][i][1]==='ACCEPTED';
   if(!accepted){
    assert.notEqual(tx.status,'PASS',id);
    assert.equal(tx.rollback_gate.verified,false);
    continue;
   }
   const pass=tx.status==='PASS';
   assert.equal(tx.rollback_gate.verified,pass,id);
   if(pass)assert.ok(await boundMergeRecovery(tx,base,change),id);
   else assert.equal(tx.status,'REVIEW',id);
   const undo=pass?tx.generated_rollback.script:await structuralCandidate({base,change,version,build,modules,tx});
   assert.ok(undo,id);
   const lines=undo.trimEnd().split('\n');
   assert.deepEqual(lines.toSorted(),tx.changes.map(c=>'delete '+c.object).toSorted(),id);
   const replay=await run(lines.join('\n'));
   assert.equal(replay.manual_rollback.matches_baseline,true,id);
   assert.equal(replay.rollback_gate.verified,pass,id);
   if(/-(short|mixed)$/.test(id)){
    aliases++;
    assert.equal(pass,true,id);
    for(const result of [tx,replay]){
     assert.equal(result.change_report.decision,'BLOCK',id);
     assert.ok(result.change_report.factors.some(f=>f.code==='REFERENCE_PATH'&&f.points===80),id);
    }
    const map=tx.dependency_map;
    const pool=map.objects.findIndex(name=>name.startsWith('ltm pool '));
    assert.ok(pool>=0,id);
    const linked=map.after.dependencies[pool].map(j=>map.objects[j]).filter(name=>name.startsWith('ltm monitor '));
    const name=id.startsWith('chain')?'child':'http';
    const expected=id.startsWith('builtin')?[]:['ltm monitor http /Common/health91_'+name];
    if(!id.startsWith('builtin')&&id.endsWith('-short'))expected.push('ltm monitor tcp /Common/health91_tcp');
    assert.deepEqual(linked.toSorted(),expected.toSorted(),id);
    for(const check of linked){
     const drop='delete '+check;
     const early=await run([drop,...lines.filter(line=>line!==drop)].join('\n'));
     assert.equal(early.status,'FAIL',id);
     assert.equal(early.manual_rollback.steps[0].status,'FAILED',id);
     assert.equal(early.rollback_gate.verified,false,id);
    }
   }
   restored++;
   for(const [j,line] of lines.entries()){
    const bad=await run(lines.toSpliced(j,1).join('\n'));
    assert.equal(bad.status,'FAIL',id+' '+line);
    assert.equal(bad.rollback_gate.verified,false);
    assert.equal(bad.manual_rollback.matches_baseline,false);
    omissions++;
   }
  }
 }
 assert.equal(restored,106);
 assert.equal(aliases,12);
 assert.equal(omissions,734);
});
