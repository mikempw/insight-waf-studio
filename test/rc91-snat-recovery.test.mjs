// Staged acceptance and off-box restoration are independent of service safety.
import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {profiles,readObservation} from '../scripts/rc91-matrix.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {snatCases} from './rc91-snat-cases.mjs';
import {translationsCases} from './rc91-translations-cases.mjs';
import {novelCases} from './rc91-novel-cases.mjs';
import {holdoutCases} from './rc91-holdout-cases.mjs';

const expected={
 'pool-only':'SNAT','auto-pool':'SNAT_MODE_REVIEW','none-pool':'SNAT_MODE_REVIEW',
 duplicate:'SNAT_DUPLICATE_REVIEW','named-duplicate':'SNAT_DUPLICATE_REVIEW',
 ipv6:'SNAT_FAMILY','named-v6':'SNAT_FAMILY','named-disabled':'SNAT_DISABLED'
};

test('every isolated SNAT hazard retains a traffic block with or without an intact modeled inverse',async()=>{
 const {inspect,target}=editInspector(false,'merge');
 const totals={snat:[0,0],translations:[0,0],novel:[0,0],holdout:[0,0]};
 let missing=0,early=0;
 for(const [part,make] of Object.entries({snat:snatCases,translations:translationsCases,novel:novelCases,holdout:holdoutCases})){
  const rows=make(),record=await readObservation(part);
  assert.ok(record.validationOnly&&record.unchanged&&!record.rollbackVerified&&!record.deploymentEnabled);
  assert.equal(record.inputs,createHash('sha256').update(JSON.stringify(rows.map(r=>r.sha256))).digest('hex'));
  for(const {index,module,text} of rows){
   const [group,...suffix]=module.split('/')[1].split('-');
   const option=suffix.filter(key=>!['holdout','novel'].includes(key)).join('-');
   const code=group==='access'&&option==='mixed'?'SNAT_FAMILY':expected[option];
   if(!code)continue;
   for(const report of record.reports)assert.deepEqual(report[index],[0,'ACCEPTED'],module);
   for(const [side,profile] of profiles.entries()){
    const base=modeledBaseline(profile),tx=await inspect(base,text);
    const recorded=await recordedMerge(base,text,profile,target,tx);
    assert.ok(recorded.match&&!recorded.eligible&&recorded.blocked,module);
    assert.equal(recorded.record.native,'ACCEPTED',module);
    assert.equal(tx.change_report.decision,'BLOCK',module);
    if(group==='access'&&profile!=='apm,ltm'||group==='combined'||group==='waf'&&profile!=='asm,ltm'){
     assert.equal(tx.status,'REVIEW',module);
     const hold=option==='mixed'?'APM_BASELINE':code;
     assert.ok(!tx.rollback_gate.verified&&tx.findings.some(f=>f.code===hold),module);
     continue;
    }
    totals[part][side]++;
    assert.equal(recorded.comparison.reason,'RISK_BLOCK',module);
    assert.equal(tx.status,'PASS',module);
    assert.ok(tx.rollback_gate.verified&&!tx.generated_rollback.native_verified,module);
    assert.ok(tx.change_report.factors.some(f=>f.code===code&&f.points===80),module);
    const undo=tx.generated_rollback.script;
    const full=await inspect(base,text,undo);
    assert.ok(full.rollback_gate.verified&&full.manual_rollback.matches_baseline,module);
    assert.equal(full.change_report.decision,'BLOCK',module);
    assert.ok(full.change_report.factors.some(f=>f.code===code&&f.points===80),module);
    const lines=undo.trimEnd().split('\n');
    assert.deepEqual(lines.toSorted(),text.trimEnd().split('\n').map(line=>'delete '+line.split(' {')[0]).sort());
    assert.ok(lines[0].startsWith('delete ltm virtual '),module);
    for(const [i,line] of lines.entries()){
     const rest=lines.toSpliced(i,1);
     const partial=await inspect(base,text,rest.join('\n'));
     assert.equal(partial.status,'FAIL',module);
     assert.ok(!partial.rollback_gate.verified&&!partial.manual_rollback.matches_baseline);
     missing++;
     if(!i)continue;
     const invalid=await inspect(base,text,[line,...rest].join('\n'));
     assert.equal(invalid.status,'FAIL',module+' '+line);
     assert.ok(!invalid.rollback_gate.verified&&!invalid.manual_rollback.matches_baseline);
     early++;
    }
   }
  }
 }
 assert.deepEqual(totals,{snat:[20,21],translations:[6,6],novel:[8,8],holdout:[16,17]});
 assert.deepEqual({missing,early},{missing:570,early:468});
});
