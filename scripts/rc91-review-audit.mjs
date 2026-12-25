// Join exact review identities to the paired MCPD suites and the current
// native/WASM inverse replay. This process has no device or journal access.
import assert from 'node:assert/strict';
import {historicalWaf,inverseAudit} from './rc88-review-inverse.mjs';
import {recoveryDispositions} from './rc88-recovery-dispositions.mjs';
import {projectReviews88} from './rc88-evidence.mjs';
import {expectedReviews} from '../test/rc88-review-trial.mjs';
import receipt from '../test/rc91-ve-reviews-repeat.json' with {type:'json'};

export function matchReviews(inverses,history){
 const reports=expectedReviews();
 const {recordedAt,batches,suites,...record}=receipt;
 assert.deepEqual(projectReviews88({...record,reports},receipt.finished),receipt);
 assert.equal(inverses.historicalWorker,history.worker);
 assert.equal(inverses.version,receipt.version);
 assert.equal(inverses.build,receipt.build);
 assert.equal(inverses.cases.length,73);
 assert.equal(inverses.status,'HOLD');
 assert.equal(inverses.freshDeviceEvidence,false);
 assert.equal(history.rows.length,73);
 assert.equal(inverses.rollbackVerified,false);
 assert.equal(history.rollbackVerified,false);
 assert.equal(history.deploymentEnabled,false);
 assert.equal(inverses.deploymentEnabled,false);
 const remaining=new Map(history.rows.map(r=>[r.profile+'/'+r.proposal,r]));
 const cases=inverses.cases.map((r,i)=>{
  const key=r.modules+'/'+r.proposal;
  const archived=remaining.get(key);
  assert.ok(archived&&remaining.delete(key));
  assert.equal(r.case,i+1);
  assert.equal(archived.baseline,r.baseline);
  assert.equal(archived.template,r.template);
  assert.equal(archived.recovery,'BLOCKED');
  assert.equal(r.rollbackVerified,false);
  const profiles=reports.filter(report=>report.rows.some(row=>
   row[r.template?'templateSha256':'sha256']===r.proposal&&row.status==='ACCEPTED'&&row.exit===0
  )).map(report=>report.provisioned.join(','));
  assert.ok(profiles.length);
  const same=profiles.includes(r.modules);
  const original=historicalWaf(r);
  if(original){
   assert.deepEqual(r.observation,original);
   assert.equal(archived.source,original.source);
   assert.equal(same,false);
   assert.equal(r.risk,'ASM_ASSOCIATION');
   assert.equal(r.generatedInverse,'b99cc509bc5a5feb210fb16c5cd1202d71a1fa67206882912693ecad4ba413f9');
  }else{
   assert.equal(r.observation,undefined);
   assert.equal(r.generatedInverse,undefined);
  }
  if(archived.reason==='SERVICE_BEHAVIOR'){
   assert.ok(same||original);
   assert.deepEqual([r.outcome,r.historicalStrict,r.currentStrict,r.decision],
    ['MODELED_INVERSE','REVIEW','PASS','BLOCK']);
   assert.ok(['MONITOR_ZERO','POOL_PRIORITY_CAPACITY','RATE_MASK_SCOPE','ASM_ASSOCIATION','ASM_DISABLED'].includes(r.risk));
  }else if(r.outcome==='STRUCTURAL_ONLY'){
   assert.deepEqual([r.historicalStrict,r.currentStrict,r.decision,r.risk],['REVIEW','REVIEW','BLOCK',null]);
  }else assert.equal(r.outcome,'MISSING_PRIOR');
  return {...r,source:archived.source,reason:archived.reason,control:archived.control,
   mergeProfiles:profiles,matchingProfile:same,matchingLiteral:same&&!r.template,
   modelDecision:r.decision??null,committedRollback:false,decision:'HOLD'};
 });
 assert.equal(remaining.size,0);
 const {engine,worker,structural,modeled,structuralOnly,missingPrior,omissions,wrongTargets}=inverses;
 assert.equal(modeled,cases.filter(r=>r.outcome==='MODELED_INVERSE').length);
 assert.equal(structuralOnly,cases.filter(r=>r.outcome==='STRUCTURAL_ONLY').length);
 assert.equal(structural,modeled+structuralOnly);
 assert.equal(missingPrior,cases.filter(r=>r.outcome==='MISSING_PRIOR').length);
 assert.equal(structural+missingPrior,73);
 assert.equal(omissions,cases.reduce((n,r)=>n+r.omissions,0));
 assert.equal(wrongTargets,cases.filter(r=>r.wrongTarget).length);
 const reasons=Object.fromEntries(Object.entries(Object.groupBy(cases,r=>r.reason))
  .map(([reason,rows])=>[reason,rows.length]));
 assert.deepEqual(reasons,history.summary.counts);
 return {version:receipt.version,build:receipt.build,recordedAt,batches,
  validationOnly:true,unchanged:true,engine,worker,reviews:cases.length,
  distinctInputs:new Set(cases.map(c=>c.proposal)).size,
  matchingProfile:cases.filter(c=>c.matchingProfile).length,
  matchingLiteral:cases.filter(c=>c.matchingLiteral).length,
  templates:cases.filter(c=>c.template).length,
  structural,modeled,structuralOnly,missingPrior,omissions,wrongTargets,
  originalWafMatches:cases.filter(c=>c.observation).length,
  reasons,committedRestorations:0,deploymentEnabled:false,cases};
}

export function markdown(report){
 const tasks={
  SERVICE_BEHAVIOR:['Service behavior','Test the original service, traffic and health before and after rollback. A corrected alternative changes behavior.'],
  UNREADABLE_DEPENDENCY:['Dependency','Read the dependency on the original module profile. Verify attachment and removal there.'],
  TEMPORARY_CREDENTIAL:['Directory bind','Use a protected test credential and check authentication before and after restoration. Template acceptance covers syntax only.'],
  MISSING_PRIOR:['Prior settings','Capture the original settings, derive the inverse from those values and compare the effective settings after rollback.'],
  CONFIRM_NOMINAL:['Provisioning','If SSLO is already nominal, omit the redundant step. Otherwise capture provisioning and qualify the transition and reversal.'],
  FIRST_USE_RESIDUE:['First use','Demonstrate removal of the newly created settings and their side effects. Restoring default values leaves residual state.']
 };
 const lines=[
  '# RC.91 recovery review results','',
  '**All '+report.reviews+' original changes remain on hold for committed recovery.** The [paired VE rerun](test/rc91-ve-reviews-repeat.json) finished at '+report.recordedAt+' on TMOS '+report.version+' build '+report.build+'. MCPD accepted all '+report.batches+' validation-only merge checks, including controls. Neither VE committed a change.','',
  'The paired run covered '+report.distinctInputs+' distinct inputs. '+report.matchingProfile+' cases matched the original module profile, including '+(report.matchingProfile-report.matchingLiteral)+' credential templates. A different profile cannot establish behavior on the original profile.','',
  'Rust and WASM restored the modeled stanza list in '+report.structural+' cases. '+report.missingPrior+' lacked prior settings. Both engines blocked '+report.omissions+' omitted commands and '+report.wrongTargets+' wrong targets. Structural restoration does not prove effective settings, service continuity or an appliance rollback.','',
  '| Required check | Cases | Evidence still needed |','| --- | ---: | --- |',
  ...Object.entries(tasks).map(([key,[name,note]])=>'| '+name+' | '+report.reasons[key]+' | '+note+' |'),
  '',
  'The strict model verified '+report.modeled+' inverses on their original modeled inventories. Each change still has an operational block. The other '+report.structuralOnly+' structural restorations remain under review.',
  '',
  'Cases 32–47 use the [original RC.30 receipt](test/rc30-asm-services.json) for all '+report.originalWafMatches+' ASM + GTM + LTM services. It records the exact proposals, successful merge validation and unchanged configuration. The later paired run used different module inventories. The local replay used nominal levels for the original three modules and checked both the generated and historical removal orders. The attached ASM policies are inactive. Neither validation nor modeled removal demonstrates WAF enforcement.',
  '','## Individual cases','',
  'The merge column shows the paired run unless it names RC.30. The inverse column describes local replay. Every case also needs a controlled commit, independent readback, rollback and service check before release.','',
  '| Case | Source | Original modules | Merge | Inverse | Required check |','| ---: | --- | --- | --- | --- |'
 ];
 for(const r of report.cases){
  const match=r.observation?'RC.30 same profile':(r.matchingProfile?'Same':'Other')+' profile'+(r.template?', template':'');
  const inverse=r.outcome==='MODELED_INVERSE'?'Modeled, blocked':r.outcome==='STRUCTURAL_ONLY'?'Structural only':'Missing prior';
  lines.push('| '+[r.case,r.source,r.modules,match,inverse,tasks[r.reason][0]].join(' | ')+' |');
 }
 lines.push('','Run `node scripts/rc91-review-audit.mjs --json` for the baseline, proposal and inverse digests. Use `--markdown` to regenerate this document from the recorded observations and installed engines. Neither command contacts a device.','');
 return lines.join('\n');
}

if(import.meta.main){
 assert.ok(process.argv.length===2||(process.argv.length===3&&['--json','--markdown'].includes(process.argv[2])));
 const report=matchReviews(await inverseAudit(),await recoveryDispositions());
 const {cases,...summary}=report;
 if(process.argv[2]==='--markdown')process.stdout.write(markdown(report));
 else console.log(JSON.stringify(process.argv[2]?report:summary,null,2));
}
