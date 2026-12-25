import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {comparePart,predict,profiles,readObservation} from './rc91-matrix.mjs';
import {editInspector} from './rc91-edit-replay.mjs';
import {compareForecasts} from './rc91-review-baseline.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {sourceMaskPair} from '../public/rc91-sourcemask-builder.mjs';
import {sourcemaskExamples} from '../public/rc91-sourcemask-examples.mjs';
import {sourcemoreExamples} from '../public/rc91-sourcemore-examples.mjs';
import {structuralCandidate,rehearseStructure} from '../public/rc91-structural-inverse.mjs';
import {compareSourceHistory} from './rc91-sourcemask-history.mjs';

const pins={
 'sourcemask-plan':'226e0649d8df4d5f07d0681852f0638670efb83ea952980f9a403d650a8ebc69',
 'sourcemore-plan':'6e61ace669bcbccae9e60b6a1a04d9321864fb45ad4101eb7b421fc8b5b6e1af',
 'sourcemore-candidate':'b3afcced62dac3438c23e46e48d1c737edbc14ed6a447161a18c7df8070ad0bc'
};
function frozen(name){
 const raw=readFileSync('test/rc91-'+name+'.json','utf8').replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(raw).digest('hex'),pins[name]);
 const {profiles:input,results}=JSON.parse(raw);
 assert.deepEqual(input,profiles);
 assert.equal(results.length,1);
 return results[0];
}
export async function auditSourceMasks(native=false){
 const {inspect,target}=editInspector(native,'merge');
 const current=await predict(['sourcemask','sourcemore'],native);
 const report={history:await compareSourceHistory(native)};
 for(const plan of current.results){
  const {part}=plan,first=part==='sourcemask';
  const rows=first?sourcemaskExamples():sourcemoreExamples();
  const receipt=await readObservation(part);
  assert.deepEqual(receipt.reports[0],receipt.reports[1]);
  assert.equal(receipt.reports[0].length,rows.length);
  const baseline=comparePart(frozen(part+'-plan'),receipt);
  const score=comparePart(plan,receipt);
  assert.deepEqual([score.disagreements,score.strictConflicts,score.unknown],[[],[],[]]);
  const stats=report[part]={counts:score.counts,originalErrors:baseline.disagreements.length,
   originalFalsePasses:baseline.strictConflicts.length,originalUnknown:baseline.unknown.length,
   modeled:0,structural:0,alternatives:0,omissions:0,premature:0,grouped:0};
  const tightened=part==='sourcemore'?[10,11,12,17,33,34,35]:[];
  if(!first){
   const blind=frozen('sourcemore-candidate');
   const pre=comparePart(blind,receipt);
   stats.blindDisagreements=pre.disagreements.length;
   stats.blindUnknown=pre.unknown.length;
   // The two indefinite timeouts now have a bounded inverse. Their
   // operational hold remains independent of the paired refusals.
   const changes=[...tightened,20,41].sort((a,b)=>a-b);
   assert.deepEqual(compareForecasts(blind,plan,receipt),
    profiles.flatMap((_,p)=>changes.map(i=>[i,p])));
  }
  for(const [side,modules] of profiles.entries()){
   const base=modeledBaseline(modules);
   const results=receipt.reports[side];
   for(const [i,{id,text,group,fix}] of rows.entries()){
    const tx=await inspect(base,text);
    const ref=await recordedMerge(base,text,modules,target,tx);
    assert.ok(ref.match&&!ref.eligible,id);
    const status=results[i][1];
    assert.equal(ref.record.native,status,id);
    if(tightened.includes(i)){
     const code='PERSIST_MASK';
     assert.deepEqual(results[i],[1,'SYNTAX_REJECTED'],id);
     assert.deepEqual(tx.findings.filter(f=>f.level==='FAIL').map(f=>f.code),[code,'ROLLBACK_REQUIRED'],id);
    }
    const [reason,replacement]=first?(sourceMaskPair(text)??[]):[fix,rows.find(r=>r.id===fix)?.text];
    const flow=JSON.stringify({source:'203.0.113.11',destination:first?'198.51.100.99':'198.51.100.101',
     protocol:'tcp',port:80,hostname:group==='http'?'shop.example.invalid':'',uri:group==='http'?'/shop':''});
    const trace=(await inspect(base,text,undefined,flow)).flow.after?.source_group;
    if(trace?.status==='GROUPED'){
     assert.equal(status,'ACCEPTED',id);
     assert.ok(!trace.native_verified&&!trace.persistence_verified&&!trace.traffic_verified);
     stats.grouped++;
    }
    if(first?[6,11,12,14,30,50,55,56,58,74].includes(i):[20,41].includes(i)){
     const hold=!first||[30,74].includes(i)?'PERSIST_TIMEOUT_SCOPE':'PERSIST_MASK_SCOPE';
     assert.equal(status,'ACCEPTED',id);
     assert.equal(trace?.status,'UNRESOLVED',id);
     assert.equal(trace.traffic_verified,false,id);
     assert.equal(tx.change_report.decision,'BLOCK',id);
     assert.equal(tx.change_report.factors[0].code,hold,id);
     assert.ok(ref.blocked&&tx.status==='PASS'&&tx.rollback_gate.verified,id);
    }
    if(status!=='ACCEPTED'){
     assert.ok(ref.blocked&&tx.status==='FAIL'&&!tx.rollback_gate.verified,id);
     const j=rows.findIndex(r=>r.text===replacement);
     assert.ok(reason&&j>=0&&j!==i&&rows[j].group===group,id);
     assert.equal(results[j][1],'ACCEPTED',id);
     assert.equal(plan.rows[side].strict[j],'P',id);
     stats.alternatives++;
     continue;
    }
    assert.ok(!replacement,id);
    const modeled=tx.status==='PASS';
    assert.equal(tx.rollback_gate.verified,modeled,id);
    const undo=modeled?tx.generated_rollback.script:await structuralCandidate({base,change:text,modules,tx});
    assert.ok(undo,id);
    if(!modeled){
     const rehearsal=await rehearseStructure({base,change:text,modules,tx},req=>
      inspect(base,text,req.target.split('\n').slice(1).join('\n')||undefined));
     assert.equal(rehearsal?.outcome,'STRUCTURAL_ONLY',id);
     assert.ok(rehearsal.blocked&&!rehearsal.rollbackVerified,id);
    }
    const lines=undo.replace(/\n$/,'').split('\n');
    assert.deepEqual(lines.toSorted(),text.trimEnd().split('\n').map(line=>'delete '+line.split(' {')[0]).sort(),id);
    const restored=await inspect(base,text,undo);
    assert.equal(restored.manual_rollback.matches_baseline,true,id);
    assert.equal(restored.rollback_gate.verified,modeled,id);
    assert.equal(restored.status,modeled?'PASS':'REVIEW',id);
    stats[modeled?'modeled':'structural']++;
    for(const [j,line] of lines.entries()){
     const rest=lines.filter((_,k)=>k!==j);
     const partial=await inspect(base,text,rest.join('\n'));
     assert.ok(!partial.rollback_gate.verified&&!partial.manual_rollback.matches_baseline,id);
     stats.omissions++;
     if(j===0)continue;
     const early=await inspect(base,text,[line,...rest].join('\n'));
     assert.ok(!early.rollback_gate.verified&&!early.manual_rollback.matches_baseline,id);
     stats.premature++;
    }
   }
  }
 }
 return report;
}
if(import.meta.main)console.log(JSON.stringify(await auditSourceMasks(process.argv.includes('--native')),null,2));
