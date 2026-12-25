// Fresh receipts never feed either engine. Compute the decisions before
// opening the rerun and preserve the original (sometimes different) codes.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {selectCases} from './ve-corpus.mjs';
import {readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {predict} from '../scripts/rc91-matrix.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
const parts=["explicit","constraints","stacks","transport","contexts","edge","private","bindings"];

test('RC.91 repeats the same 645 proposals against both original inventories',async()=>{
 const plan=await predict(parts,process.env.RC91_NATIVE_REPLAY==='1');
 const file=readFileSync('test/rc91-ve-combined-repeat.json','utf8').replaceAll('\r\n','\n');
 assert.equal(sha(file),'f99fc9312ef19eadd696c37f8fa087a9677035455e5caa0ec48b18b5e31160f7');
 const baseline=readFileSync('test/rc91-ve-combined-baseline.json','utf8').replaceAll('\r\n','\n');
 assert.equal(sha(baseline),'576763ceabe22b336218e7e5bbabb714a6e4382162bcf9bca3a9aec696c0faec');
 const guard=JSON.parse(baseline);
 const repeats=JSON.parse(file);
 assert.ok(repeats.edge.finished<guard.started&&guard.started<guard.finished&&guard.finished<repeats.private.started);
 assert.deepEqual(guard.profiles,repeats.private.profiles);
 assert.deepEqual([guard.version,guard.build,guard.status,guard.historicalBaselineMatched,
  guard.scopedBaselineMatched,guard.stateMatched,guard.quarantines,guard.rollbackVerified,
  guard.exclusiveWriterProven,guard.reentryAuthorized,guard.deploymentEnabled],
  ['17.5.1.6','0.0.25','HOLD',false,true,true,2,false,false,false,false]);
 assert.deepEqual(Object.keys(repeats),parts);
 const seen=new Set(),totals=[{},{}],changes=[],strictPairs={};
 let last=0;
 for(const {part,inputs,rows} of plan.results){
  const repeat=repeats[part],prior=readReceipt(part);
  const {started,finished,evidence,reports}=repeat;
  assert.ok(started>last&&started>prior.finished&&finished>started&&evidence!==prior.evidence);
  last=finished;
  assert.match(evidence,/^[0-9a-f]{64}$/);
  assert.deepEqual(repeat,{...prior,started,finished,evidence,reports});
  assert.equal(inputs,repeat.inputs);
  assert.deepEqual([repeat.version,repeat.build,repeat.validationOnly,repeat.unchanged,
   repeat.quarantines,repeat.rollbackVerified,repeat.deploymentEnabled],['17.5.1.6','0.0.25',true,true,2,false,false]);
  const fixtures=selectCases('rc88-full-asm-'+part);
  for(const [i,fixture] of fixtures.entries()){
   seen.add(sha(fixture.text));
   const pair=rows[0].strict[i]+rows[1].strict[i];
   strictPairs[pair]=(strictPairs[pair]??0)+1;
  }
  assert.deepEqual(reports.map(group=>group.length),[fixtures.length,fixtures.length]);
  for(const [side,group] of reports.entries()){
   const {forecast,strict}=rows[side];
   for(const [i,row] of group.entries()){
    const old=prior.reports[side][i];
    assert.deepEqual(row.slice(0,2),old.slice(0,2));
    const [,outcome,code]=row;
    totals[side][outcome]=(totals[side][outcome]??0)+1;
    const accepted=outcome==='ACCEPTED';
    assert.equal(forecast[i],accepted?'A':'R');
    assert.ok(accepted?['P','R'].includes(strict[i]):strict[i]==='F');
    if(code===old[2]){
     assert.deepEqual(row,old);
     continue;
    }
    assert.ok(['stacks','edge','private'].includes(part));
    assert.match(fixtures[i].module,/(?:\/missing-pool|-no-origin)$/);
    assert.equal(outcome,'MCPD_REJECTED');
    assert.deepEqual([code,old[2]].sort(),['01020036','01020056']);
    const broken=fixtures[i].text;
    const fixed=broken.replace(/pool \/Common\/(st91_missing|(?:edge91|orders91)_unknown)\b/,
     match=>match.replace('missing','pool').replace('unknown','origin'));
    assert.notEqual(fixed,broken);
    const j=fixtures.findIndex(f=>f.text===fixed);
    assert.ok(j>=0,'The exact corrected pool reference must already be in the original group');
    for(const peer of reports)assert.deepEqual(peer[j],[0,'ACCEPTED']);
    changes.push([part,side,i]);
   }
  }
 }
 assert.equal(seen.size,645);
 assert.deepEqual(strictPairs,{PP:45,RP:11,PR:1,RR:215,FF:373});
 const expected={ACCEPTED:272,MCPD_REJECTED:363,SYNTAX_REJECTED:9,INPUT_REJECTED:1};
 assert.deepEqual(totals,[expected,expected]);
 assert.deepEqual(changes,[
  ...[3,5,7,33,35,41].map(i=>['stacks',0,i]),...[3,5,33,35,41].map(i=>['stacks',1,i]),
  ['edge',0,15],['edge',0,38],['edge',1,15],['edge',1,38],['edge',1,61],
  ['private',0,12],['private',0,46],['private',1,29],['private',1,46]
 ]);
});
