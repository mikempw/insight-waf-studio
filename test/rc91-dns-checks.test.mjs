import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {dnsChecks} from '../scripts/rc91-dns-checks.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';
import {selectCases} from './ve-corpus.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
const report=await dnsChecks();
const {cases,totals}=report;

test('DNS replays cover only paired literal acceptances with DNS_SCOPE on the original modeled baseline',()=>{
 assert.deepEqual(totals.byProfile,{'asm,ltm':179,'apm,ltm':179});
 assert.equal(totals.acceptedInputs,358);
 assert.equal(totals.distinctProposals,179);
 assert.equal(new Set(cases.map(r=>r.proposalSha256+'/'+r.modules)).size,358);
 for(const [hash,rows] of Object.entries(Object.groupBy(cases,r=>r.proposalSha256))){
  assert.deepEqual(rows.map(r=>r.modules),['asm,ltm','apm,ltm']);
  assert.equal(rows[0].observation.evidence,rows[1].observation.evidence);
  for(const {index,part,modules,observation,offline,synthetic} of rows){
   const raw=selectCases('rc88-full-asm-'+part)[index];
   assert.equal(sha(raw.text),hash);
   assert.doesNotMatch(raw.text,/@EPHEMERAL@/);
   assert.equal(observation.status,'ACCEPTED');
   assert.equal(observation.validationOnly,true);
   assert.match(observation.evidence,/^[0-9a-f]{64}$/);
   assert.ok(offline.scopeObjects.length>0);
   assert.equal(offline.baselineSha256,sha(modeledBaseline(modules)));
   assert.equal(synthetic.nominalSha256,sha(modeledBaseline(modules+',gtm')));
   assert.equal(new Set([offline.baselineSha256,synthetic.nominalSha256,synthetic.populatedSha256]).size,3);
   const query={version:report.target,build:report.build,modules,proposalSha256:hash};
   const original=matrixLookup({...query,baselineSha256:offline.baselineSha256});
   if(part==='transport'&&[73,74].includes(index)){
    assert.equal(original.strict,'PASS');
    assert.equal(original.rollback,true);
    assert.equal(offline.isolatedListener.outcome,'MODELED_INVERSE');
    assert.equal(offline.isolatedListener.negativeControls,1);
    assert.deepEqual(offline.isolatedListener.order,['ltm virtual /Common/flow91_listener']);
    assert.equal(synthetic.strict,'REVIEW');
    assert.equal(synthetic.outcome,'STRUCTURAL_ONLY');
   }else{
    assert.equal(original.strict,'REVIEW');
    assert.ok(original.warnings.includes('DNS_SCOPE')&&!original.rollback);
    assert.equal(offline.isolatedListener,undefined);
   }
   for(const baselineSha256 of [synthetic.nominalSha256,synthetic.populatedSha256]){
    assert.equal(matrixLookup({...query,baselineSha256}),null);
   }
  }
 }
});

test('synthetic replay detects partial undo and retains the SSLO first-use gap',()=>{
 assert.deepEqual(totals.syntheticOutcomes,{MODELED_INVERSE:244,STRUCTURAL_ONLY:112,MISSING_PRIOR:2});
 assert.equal(totals.negativeControls,2492);
 const residual=cases.filter(r=>r.synthetic.outcome==='MISSING_PRIOR');
 assert.equal(residual.length,2);
 for(const {part,index,synthetic:s} of residual){
  assert.equal(part,'pairs');
  assert.equal(index,62);
  assert.equal(s.residual,'sys provision sslo');
  assert.equal(s.strict,'REVIEW');
  assert.ok(s.findings.some(([code])=>code==='FIRST_USE_RESIDUE'));
  assert.equal(s.inverseSha256,undefined);
  assert.equal(s.order,undefined);
 }
 for(const {synthetic:s} of cases){
  assert.equal(s.strict,s.outcome==='MODELED_INVERSE'?'PASS':'REVIEW');
  assert.equal(s.findings.some(([code])=>code==='ROLLBACK_REQUIRED'),s.strict==='REVIEW');
  if(s.outcome==='MISSING_PRIOR')continue;
  assert.match(s.inverseSha256,/^[0-9a-f]{64}$/);
  assert.equal(s.negativeControls,s.order.length);
  assert.equal(new Set(s.order).size,s.order.length);
  for(const [from,to] of s.edges){
   assert.ok(s.order.includes(from)&&s.order.indexOf(from)<s.order.indexOf(to));
  }
  assert.ok(s.order.every(obj=>!obj.includes('seed91')));
 }
});

test('the empty access path can only be removed in isolation and keeps the service hold',()=>{
 const isolated=cases.filter(c=>c.synthetic.accessInverse);
 assert.deepEqual(isolated.map(c=>[c.part,c.index,c.modules]),
  ['stacks','transport'].flatMap(part=>[20,52].map(index=>[part,index,'apm,ltm'])));
 for(const {synthetic:s} of isolated){
  assert.equal(s.outcome,'STRUCTURAL_ONLY');
  assert.equal(s.accessInverse.outcome,'MODELED_INVERSE');
  assert.equal(s.accessInverse.negativeControls,s.order.length);
  assert.deepEqual(s.accessInverse.order.toSorted(),s.order.toSorted());
 }
});

test('nominal-only pair recovery cannot qualify the populated DNS inventory',()=>{
 const isolated=cases.filter(c=>c.synthetic.isolatedInverse);
 assert.deepEqual(isolated.map(c=>[c.index,c.modules]),[
  ...[69,70,71].flatMap(i=>[[i,'asm,ltm'],[i,'apm,ltm']]),[72,'asm,ltm'],[74,'asm,ltm']
 ]);
 for(const {part,synthetic:s} of isolated){
  assert.equal(part,'pairs');
  assert.notEqual(s.nominalSha256,s.populatedSha256);
  assert.equal(s.outcome,'STRUCTURAL_ONLY');
  assert.equal(s.strict,'REVIEW');
  assert.equal(s.isolatedInverse.outcome,'MODELED_INVERSE');
  assert.equal(s.isolatedInverse.negativeControls,2);
  assert.deepEqual([...s.isolatedInverse.order].sort(),[...s.order].sort());
  assert.match(s.isolatedInverse.inverseSha256,/^[a-f0-9]{64}$/);
 }
});

test('the nominal GTM marker leaves both port 443 DNS listeners in review',()=>{
 assert.equal(totals.scopeRemaining,4);
 const remaining=cases.filter(r=>r.synthetic.scopeRemaining);
 assert.deepEqual(remaining.map(r=>[r.part,r.index]),[
  ['transport',73],['transport',73],['transport',74],['transport',74]
 ]);
 for(const {offline,synthetic} of remaining){
  assert.deepEqual(offline.scopeObjects,['ltm virtual /Common/flow91_listener']);
  assert.equal(synthetic.outcome,'STRUCTURAL_ONLY');
  assert.ok(synthetic.findings.some(([code])=>code==='DNS_SCOPE'));
 }
 assert.equal(totals.dependencyEdges['gtm link -> gtm datacenter'],6);
 assert.equal(totals.dependencyEdges['gtm wideip a -> gtm pool a'],214);
 assert.equal(totals.dependencyEdges['ltm virtual -> ltm profile dns'],212);
 const linked=cases.find(r=>r.part==='stacks'&&r.index===62);
 assert.ok(linked.synthetic.edges.some(([from,to])=>
  from==='gtm wideip a /Common/qa.example.invalid'&&to==='gtm pool a /Common/st91_dnspool'));
 assert.equal(linked.synthetic.outcome,'STRUCTURAL_ONLY');
 assert.ok(linked.synthetic.findings.some(([code])=>code==='AFM_ATTACHMENT_REVIEW'));
});

test('no runtime, device recovery or deployment authority comes from this replay',async()=>{
 assert.equal(report.status,'HOLD');
 assert.equal(report.deploymentEnabled,false);
 assert.equal(report.rollbackVerified,false);
 assert.equal(report.freshDeviceEvidence,false);
 assert.match(report.receiptSha256,/^[a-f0-9]{64}$/);
 assert.match(report.workerSha256,/^[a-f0-9]{64}$/);
 await assert.rejects(dnsChecks({change:'altered'}));
});
