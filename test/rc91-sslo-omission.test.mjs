import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {ssloOmission} from '../scripts/rc91-sslo-omission.mjs';
import {profiles} from '../scripts/rc91-matrix.mjs';
import {start,inverseProof,readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {selectCases} from './ve-corpus.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const provision='sys provision sslo { level nominal }\n';
const {summary,cases}=await ssloOmission();
const paired=cases.filter(c=>c.component);

test('36 original SSLO results stay bound to their own baseline and recorded input',()=>{
 assert.equal(summary.observations,36);
 assert.equal(summary.distinctInputs,18);
 assert.equal(summary.standalone,2);
 assert.equal(new Set(paired.map(c=>c.residualSha256)).size,17);
 const unique=new Set();
 for(const c of cases){
  const p=profiles.indexOf(c.modules);
  assert.ok(p>=0);
  const record=JSON.parse(readFileSync('test/rc91-ve-matrix-'+c.part+'.json'));
  assert.equal(record.evidence,c.evidence);
  assert.deepEqual(record.reports[p][c.ordinal],[0,'ACCEPTED']);
  const input=selectCases('rc88-full-asm-'+c.part)[c.ordinal];
  const key=c.modules+'/'+input.sha256;
  assert.ok(!unique.has(key));
  unique.add(key);
  const base=modeledBaseline(c.modules);
  assert.equal(c.baselineSha256,hash(base));
  assert.equal(c.nominalBaselineSha256,hash(base+provision));
  assert.notEqual(c.baselineSha256,c.nominalBaselineSha256);
  assert.equal(c.proposalSha256,hash(input.text));
  assert.equal(c.originalStrict,'REVIEW');
  assert.equal(c.observed,'ACCEPTED');
  const q={version:c.version,build:c.build,modules:c.modules,
   baselineSha256:c.baselineSha256,proposalSha256:input.sha256};
  assert.equal(matrixLookup(q).rollback,false);
  assert.equal(matrixLookup({...q,baselineSha256:c.nominalBaselineSha256}),null);
  const residual=input.text.replace(provision,'');
  if(!residual){
   assert.equal(c.component,null);
   assert.equal(c.residualSha256,null);
   assert.equal(c.nominal,null);
   assert.equal(c.withoutSslo,null);
  }else{
   assert.equal(c.residualSha256,hash(residual));
   assert.notEqual(c.proposalSha256,c.residualSha256);
   assert.equal(c.withoutSslo.baselineSha256,c.baselineSha256);
   assert.equal(c.nominal.baselineSha256,c.nominalBaselineSha256);
  }
 }
});

test('residual coverage depends on the original profile and presence of nominal SSLO',()=>{
 const shared=['LTM','ASM','iRules','SSL','Network'];
 const asmOnly=['DoS'];
 const category='URL database';
 // The isolated inverse needs a minimal lab baseline. An SSLO stanza,
 // whether in the proposal or already in the baseline, changes that scope.
 const isolated=['Application service','HA group','Admin partition'];
 const filter='SWG';
 const alwaysReview=['AFM','DNS','CGNAT','PEM','AVR','FPS'];
 for(const profile of profiles){
  const components=paired.filter(c=>c.modules===profile);
  assert.deepEqual(components.map(c=>c.component).sort(),[...shared,...asmOnly,category,filter,...isolated,...alwaysReview].sort());
  for(const {component,nominal,withoutSslo} of components){
   const asm=profile==='asm,ltm';
   const pass=shared.includes(component)||(asm&&(asmOnly.includes(component)||component===category));
   assert.equal(nominal.strict,pass?'PASS':'REVIEW');
   const apmFilter=!asm&&component===filter;
   assert.equal(withoutSslo.strict,pass||isolated.includes(component)||component===category||apmFilter?'PASS':'REVIEW');
   for(const row of [nominal,withoutSslo]){
    if(row.strict==='REVIEW'){
     assert.equal(row.risk,'BLOCK');
     assert.equal(row.recovery,'STRUCTURAL_ONLY');
     assert.deepEqual(row.findings,[component==='DNS'?'DNS_SCOPE':'OPAQUE','ROLLBACK_REQUIRED']);
    }else{
     assert.equal(row.recovery,'MODELED_INVERSE');
     if(component==='LTM'){
      assert.equal(row.risk,'BLOCK');
      assert.ok(row.reasons.includes('NO_BACKEND'));
      assert.ok(row.reasons.includes('UNTESTED'));
     }else if(!asm&&component==='ASM'){
      // Removing SSLO from the draft or provisioning it separately does
      // not make ASM policy readback available on the APM + LTM profile.
      assert.equal(row.risk,'BLOCK');
      assert.deepEqual(row.reasons,['ASM_PROVISIONING']);
     }else if(apmFilter||(!asm&&component===category)){
      assert.equal(row,withoutSslo);
      assert.equal(row.risk,'BLOCK');
      assert.deepEqual(row.reasons,[apmFilter?'URL_FILTER_UNTESTED':'URL_CATEGORY_UNTESTED']);
     }else assert.equal(row.risk,'READY_FOR_REVIEW');
    }
   }
  }
 }
 assert.equal(summary.strictDifferences,8);
});

test('only five APM components gain a modeled inverse, independently of the SSLO pair',()=>{
 const prior=start.results.find(g=>g.part==='state');
 const receipt=readReceipt('state');
 const rows=selectCases('rc88-full-asm-state');
 assert.equal(receipt.inputs,hash(JSON.stringify(rows.map(c=>hash(c.text)))));
 assert.equal(receipt.rollbackVerified,false);
 assert.equal(receipt.deploymentEnabled,false);
 const promotions=[];
 let earlierPasses=0;
 for(const c of paired){
  const p=profiles.indexOf(c.modules);
  const i=rows.findIndex(row=>row.sha256===c.residualSha256);
  assert.ok(i>=0);
  const before=prior.rows[p].strict[i];
  if(before==='P')earlierPasses++;
  if(c.withoutSslo.strict[0]===before)continue;
  assert.deepEqual([p,c.modules,before,c.withoutSslo.strict,c.nominal.strict,c.originalStrict],
   [1,'apm,ltm','R','PASS','REVIEW','REVIEW']);
  const residual=rows[i].text;
  const original=selectCases('rc88-full-asm-'+c.part)[c.ordinal].text;
  assert.equal(original.replace(provision,''),residual);
  for(const profile of receipt.reports)assert.deepEqual(profile[i],[0,'ACCEPTED']);
  const command='delete '+residual.split(' {')[0];
  // The manual teardown omits the final newline of the generated inverse.
  assert.equal(c.withoutSslo.inverseSha256,hash(command));
  assert.deepEqual(inverseProof('state',i),[hash(residual),hash(command+'\n'),2]);
  const query={version:c.version,build:c.build,modules:c.modules,
   baselineSha256:c.baselineSha256,proposalSha256:c.residualSha256};
  const record=matrixLookup(query);
  assert.deepEqual([record.exact,record.native,record.strict,record.eligible],[true,'ACCEPTED','PASS',false]);
  assert.equal(matrixLookup({...query,baselineSha256:c.nominalBaselineSha256}),null);
  assert.equal(c.originalInverseRejected,true);
  promotions.push([i,c.component]);
 }
 assert.equal(earlierPasses,15);
 assert.deepEqual(promotions,[[4,'SWG'],[22,'Application service'],[24,'HA group'],[26,'Admin partition'],[32,'URL database']]);
});

test('residual inverses are tested separately and cannot restore original provisioning',()=>{
 assert.equal(summary.incompleteOriginals,34);
 assert.deepEqual(summary.withoutSslo,{residuals:34,strictPass:20,riskBlockedPass:5,
  readyForReview:15,structuralOnly:14,omittedCommands:36,wrongTargets:34});
 assert.deepEqual(summary.nominal,{residuals:34,strictPass:12,riskBlockedPass:3,
  readyForReview:9,structuralOnly:22,omittedCommands:36,wrongTargets:34});
 for(const c of paired){
  assert.equal(c.originalInverseRejected,true);
  assert.equal(c.nominal.inverseSha256,c.withoutSslo.inverseSha256);
  for(const row of [c.nominal,c.withoutSslo]){
   assert.match(row.inverseSha256,/^[a-f0-9]{64}$/);
   assert.equal(row.omittedCommands,c.component==='LTM'?2:1);
   assert.equal(row.wrongTargetRejected,true);
  }
 }
});

test('no provisioning input, device authority, executable instructions or customer configuration',async()=>{
 await assert.rejects(ssloOmission({}),/pinned SSLO subset/);
 for(const row of [summary,...cases,...paired.flatMap(c=>[c.nominal,c.withoutSslo])]){
  assert.equal(row.status,'HOLD');
  assert.equal(row.blocked,true);
  for(const flag of ['eligible','rollbackVerified','nativeVerified','deploymentEnabled','freshDeviceEvidence'])
   assert.equal(row[flag],false);
 }
 assert.doesNotMatch(JSON.stringify({summary,cases}),/sys provision|\/Common\/|qa_tenant|\.invalid|delete |modify |create |password|private.?key|@EPHEMERAL@/i);
});
