import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {comparePart,predict,profiles,readObservation} from './rc91-matrix.mjs';
import {editInspector} from './rc91-edit-replay.mjs';
import {compareForecasts} from './rc91-review-baseline.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {cookiePair} from '../public/rc91-cookieprofile-builder.mjs';
import {cookieprofileExamples} from '../public/rc91-cookieprofile-examples.mjs';
import {cookiemoreExamples} from '../public/rc91-cookiemore-examples.mjs';
import {structuralCandidate,rehearseStructure} from '../public/rc91-structural-inverse.mjs';
import {cookielimitsExamples} from '../public/rc91-cookielimits-examples.mjs';

const pins={
 'cookieprofile-plan':'178619d2cdd9d20398b147942e52758c175cf2aa77b9ae93c0bb9c57117648b3',
 'cookiemore-plan':'3a8fce1bbcf26d6ab382c8805fb3033a02800b48a48ebae23eeafa13f93e8b15',
 'cookielimits-plan':'c33f531f317e6af3b427f0df08b30034582b82fc39c6e2234926d7305a4e33d6',
 'cookiemore-candidate':'ccc929d3a9e37549acb6f6a4a2a8ed8f3abc81de724d21190cb58054f2cda460'
};
function frozen(name){
 const raw=readFileSync('test/rc91-'+name+'.json','utf8').replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(raw).digest('hex'),pins[name]);
 const {profiles:input,results}=JSON.parse(raw);
 assert.deepEqual(input,profiles);
 assert.equal(results.length,1);
 return results[0];
}
export async function auditCookieProfiles(native=false){
 const {inspect,target}=editInspector(native,'merge');
 const current=await predict(['cookieprofile','cookielimits','cookiemore'],native);
 const report={};
 for(const plan of current.results){
  const {part}=plan,first=part==='cookieprofile';
  const rows=first?cookieprofileExamples():part==='cookielimits'?cookielimitsExamples():cookiemoreExamples();
  const receipt=await readObservation(part);
  assert.deepEqual(receipt.reports[0],receipt.reports[1]);
  assert.equal(receipt.reports[0].length,rows.length);
  const baseline=comparePart(frozen(part+'-plan'),receipt);
  const score=comparePart(plan,receipt);
  assert.deepEqual([score.disagreements,score.strictConflicts,score.unknown],[[],[],[]]);
  const stats=report[part]={counts:score.counts,originalErrors:baseline.disagreements.length,
   originalFalsePasses:baseline.strictConflicts.length,originalUnknown:baseline.unknown.length,
   modeled:0,structural:0,alternatives:0,omissions:0,premature:0,configured:0};
  const tightened=part==='cookiemore'?[17,18,25,43,44,51]:[];
  if(part==='cookiemore'){
   const blind=frozen('cookiemore-candidate');
   const pre=comparePart(blind,receipt);
   stats.blindDisagreements=pre.disagreements.length;
   stats.blindUnknown=pre.unknown.length;
   // Keep the pre-trial plan and both receipts pinned. Only these paired
   // refusals moved from an advisory rejection to a strict failure.
   assert.deepEqual(compareForecasts(blind,plan,receipt),
    profiles.flatMap((_,p)=>tightened.map(i=>[i,p])));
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
     const code=[25,51].includes(i)?'COOKIE_METHOD_REPEAT':'COOKIE_NAME_REQUIRED';
     assert.deepEqual(results[i],code==='COOKIE_NAME_REQUIRED'?[1,'MCPD_REJECTED','01070345']:[1,'SYNTAX_REJECTED'],id);
     assert.deepEqual(tx.findings.filter(f=>f.level==='FAIL').map(f=>f.code),[code,'ROLLBACK_REQUIRED'],id);
    }
    const [reason,replacement]=first?(cookiePair(text)??[]):part==='cookielimits'?
     (status==='ACCEPTED'?[]:['named',rows[0].text]):[fix,rows.find(r=>r.id===fix)?.text];
    const flow=JSON.stringify({source:'203.0.113.11',destination:part==='cookiemore'?'198.51.100.103':'198.51.100.99',
     protocol:'tcp',port:group==='https'?443:80,hostname:'shop.example.invalid',uri:'/shop'});
    const trace=(await inspect(base,text,undefined,flow)).flow.after?.cookie_persistence;
    if(trace?.status==='CONFIGURED'){
     assert.equal(status,'ACCEPTED',id);
     assert.equal(trace.client_ssl,group==='https',id);
     assert.equal(trace.cookie_verified,false,id);
     assert.ok(!trace.native_verified&&!trace.persistence_verified&&!trace.traffic_verified);
     stats.configured++;
    }
    if(first?[2,9,50,57].includes(i):part==='cookielimits'&&[19,20,21,22,23,24,29].includes(i)){
     const hold=first?'COOKIE_NAME':i===29?'COOKIE_HASH_SCOPE':'COOKIE_NAME_SCOPE';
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
if(import.meta.main)console.log(JSON.stringify(await auditCookieProfiles(process.argv.includes('--native')),null,2));
