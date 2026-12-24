// Paired inputs only. This exercise omits a complete provision stanza in
// memory. It never changes provisioning or imports device configuration.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import matrix from '../public/rc91-matrix-data.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';
import {prepareFull,selectCases} from '../test/ve-corpus.mjs';
import {teardown} from '../test/qualification-recovery.mjs';
import {parts,profiles,readObservation} from './rc91-matrix.mjs';
import {receiptSum,reviewed} from './rc91-matrix-index.mjs';
import {objectFamilies} from './rc91-module-coverage.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const provision='sys provision sslo { level nominal }\n';
const {version,build}=matrix;
const hold={status:'HOLD',blocked:true,eligible:false,rollbackVerified:false,
 nativeVerified:false,deploymentEnabled:false,freshDeviceEvidence:false};

function verifier(){
 const source=readFileSync('public/offline-worker.js','utf8').replaceAll('\r\n','\n');
 assert.equal(hash(source),matrix.activeStrictWorker);
 const ctx={TextEncoder,TextDecoder,atob,postMessage:tx=>ctx.tx=tx};
 runInNewContext(source,ctx);
 return async(base,change,undo=null)=>{
  const supplied=undo!==null;
  ctx.tx=null;
  await ctx.onmessage({data:{base,change,mode:supplied?9:1,network:'',strict:true,
   target:supplied?version+'\n'+undo:version}});
  const tx=structuredClone(ctx.tx),r=tx.change_report;
  assert.equal(tx.native_verified,false);
  assert.equal(tx.target_version,version);
  assert.equal(tx.network_objects,0);
  assert.equal(r.schema,'bigip-offline/change-review-v1');
  assert.equal(r.target,version);
  for(const report of [tx,r]){
   assert.equal(report.mode,'merge');
   assert.equal(report.strict,true);
   assert.equal(report.status,tx.status);
   assert.equal(report.forward_status,tx.forward_status);
   assert.equal(report.finding_count,tx.findings.length);
  }
  assert.equal(r.sha256.baseline,hash(base));
  assert.equal(r.sha256.proposal,hash(change));
  assert.equal(r.sha256.network,null);
  if(supplied)assert.equal(r.sha256.rollback,hash(undo));
  assert.deepEqual(tx.rollback_gate,r.rollback.gate);
  assert.equal(tx.rollback_gate.verified,tx.status==='PASS');
  return tx;
 };
}

// The 17 reviewed residuals are independent creates. Restrict the three
// additional delete forms to the exact standalone objects in the pair set.
function inverse(change){
 const undo=teardown(change);
 if(undo)return undo;
 const match=/^((?:sys application service|cm device-group) \/Common\/rc91_[a-z]+|auth partition qa_tenant) \{ [a-z-]+ [a-z-]+ \}\n$/.exec(change);
 assert.ok(match,'Unexpected residual declaration');
 return 'delete '+match[1];
}

async function residualCheck(run,base,other,change,undo){
 const tx=await run(base,change);
 assert.ok(['PASS','REVIEW'].includes(tx.status));
 assert.equal(tx.status,tx.forward_status);
 const pass=tx.status==='PASS',r=tx.change_report;
 const commands=undo.split('\n');
 assert.ok(commands.every(line=>line.startsWith('delete ')&&!line.includes('provision')));
 assert.ok(tx.changes.every(c=>c.action==='create'));
 assert.deepEqual(tx.changes.map(c=>'delete '+c.object).sort(),[...commands].sort());
 if(pass){
  assert.ok(await boundMergeRecovery(tx,base,change));
  assert.equal(await boundMergeRecovery(tx,other,change),false);
  assert.equal(await boundMergeRecovery(tx,base,change+provision),false);
  assert.equal(tx.generated_rollback.script.trimEnd(),undo);
 }else{
  assert.equal(r.decision,'BLOCK');
  assert.equal(tx.generated_rollback.status,'NOT_RUN');
  assert.ok(tx.findings.some(f=>f.code==='ROLLBACK_REQUIRED'));
 }
 const replay=await run(base,change,undo);
 const manual=replay.manual_rollback;
 assert.equal(replay.status,tx.status);
 assert.equal(replay.rollback_gate.source,'supplied');
 assert.equal(manual.status,tx.status);
 assert.equal(manual.matches_baseline,true);
 assert.deepEqual(manual.residual_objects,[]);
 assert.deepEqual(manual.steps.map(s=>s.action+' '+s.object),commands);
 assert.ok(manual.steps.every(s=>s.status==='STAGED'));
 if(!pass)assert.ok(replay.findings.some(f=>f.code==='UNDO_STRUCTURE_ONLY'));

 // Omit each command separately. A one-command plan becomes a comment
 // so WASM cannot silently substitute a generated inverse for the omission.
 for(const i of commands.keys()){
  const partial=commands.filter((_,j)=>j!==i).join('\n')||'# omitted\n';
  const omitted=await run(base,change,partial);
  assert.equal(omitted.status,commands.length===1?'ERROR':'FAIL');
  assert.equal(omitted.rollback_gate.verified,false);
  assert.ok(omitted.findings.some(f=>f.code===(commands.length===1?'INPUT':'ROLLBACK_INCOMPLETE')));
 }
 const wrong=await run(base,change,'delete ltm node /Common/sslo_control_absent');
 assert.equal(wrong.status,'FAIL');
 assert.ok(wrong.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'));
 return {...hold,baselineSha256:hash(base),strict:tx.status,risk:r.decision,
  reasons:r.factors.map(f=>f.code),findings:[...new Set(tx.findings.map(f=>f.code))],
  inverseSha256:hash(undo),recovery:pass?'MODELED_INVERSE':'STRUCTURAL_ONLY',
  omittedCommands:commands.length,wrongTargetRejected:true};
}

function totals(cases,key){
 const rows=cases.map(c=>c[key]).filter(Boolean);
 return {residuals:rows.length,strictPass:rows.filter(r=>r.strict==='PASS').length,
  riskBlockedPass:rows.filter(r=>r.strict==='PASS'&&r.risk==='BLOCK').length,
  readyForReview:rows.filter(r=>r.risk==='READY_FOR_REVIEW').length,
  structuralOnly:rows.filter(r=>r.recovery==='STRUCTURAL_ONLY').length,
  omittedCommands:rows.reduce((n,r)=>n+r.omittedCommands,0),
  wrongTargets:rows.filter(r=>r.wrongTargetRejected).length};
}

export async function ssloOmission(){
 assert.equal(arguments.length,0,'Only the pinned SSLO subset is supported');
 assert.equal(receiptSum(),reviewed);
 await prepareFull();
 const run=verifier(),cases=[];
 for(const part of parts){
  const fixtures=selectCases('rc88-full-asm-'+part);
  if(!fixtures.some(r=>r.text.includes(provision)))continue;
  const receipt=await readObservation(part);
  for(const [ordinal,row] of fixtures.entries()){
   const {text:change,sha256:proposalSha256}=row;
   if(!change.includes(provision)||!receipt.reports.some(rows=>rows[ordinal][1]==='ACCEPTED'))continue;
   assert.equal(hash(change),proposalSha256);
   assert.equal(change.split(provision).length,2);
   const residual=change.replace(provision,'');
   assert.ok(!residual||change===provision+residual||change===residual+provision);
   assert.doesNotMatch(residual,/provision|sslo/i);
   for(const [p,modules] of profiles.entries()){
    if(receipt.reports[p][ordinal][1]!=='ACCEPTED')continue;
    assert.deepEqual(receipt.reports[p][ordinal],[0,'ACCEPTED']);
    const base=modeledBaseline(modules),nominal=base+provision;
    const query={version,build,modules,proposalSha256,baselineSha256:hash(base)};
    const observed=matrixLookup(query);
    assert.ok(observed.exact&&!observed.eligible&&!observed.rollback&&observed.native==='ACCEPTED');
    assert.equal(observed.strict,'REVIEW');
    assert.equal(Date.parse(observed.latestCheck?.at??observed.recordedAt),receipt.finished);
    assert.equal(matrixLookup({...query,baselineSha256:hash(nominal)}),null);
    const original=await run(base,change),duplicate=await run(nominal,change);
    assert.equal(original.status,'REVIEW');
    assert.equal(original.change_report.decision,'BLOCK');
    assert.ok(original.findings.some(f=>f.code==='FIRST_USE_RESIDUE'));
    assert.ok(original.findings.some(f=>f.code==='ROLLBACK_REQUIRED'));
    assert.equal(duplicate.status,'REVIEW');
    assert.ok(duplicate.changes.some(c=>c.object==='sys provision sslo'&&c.action==='unchanged'));
    assert.ok(!duplicate.findings.some(f=>f.code==='FIRST_USE_RESIDUE'));
    const entry={...hold,...query,part,ordinal,evidence:receipt.evidence,observed:observed.native,
     originalStrict:original.status,nominalBaselineSha256:hash(nominal),
     component:residual?objectFamilies(residual):null,residualSha256:residual?hash(residual):null};
    if(!residual){
     assert.equal(duplicate.rollback_gate.status,'NO_CHANGE');
     cases.push({...entry,withoutSslo:null,nominal:null});
     continue;
    }
    assert.equal(duplicate.rollback_gate.status,'BLOCKED');
    const undo=inverse(residual);
    // The component inverse must fail on the original combined proposal.
    const incomplete=await run(base,change,undo);
    assert.equal(incomplete.status,'FAIL');
    assert.equal(incomplete.manual_rollback.matches_baseline,false);
    assert.deepEqual(incomplete.manual_rollback.residual_objects,['sys provision sslo']);
    assert.ok(incomplete.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'));
    const withoutSslo=await residualCheck(run,base,nominal,residual,undo);
    const withNominal=await residualCheck(run,nominal,base,residual,undo);
    cases.push({...entry,withoutSslo,nominal:withNominal,originalInverseRejected:true});
   }
  }
 }
 const summary={...hold,version,build,worker:matrix.activeStrictWorker,receipts:reviewed,
  observations:cases.length,distinctInputs:new Set(cases.map(c=>c.proposalSha256)).size,
  standalone:cases.filter(c=>!c.component).length,
  incompleteOriginals:cases.filter(c=>c.originalInverseRejected).length,
  withoutSslo:totals(cases,'withoutSslo'),nominal:totals(cases,'nominal'),
  strictDifferences:cases.filter(c=>c.withoutSslo?.strict!==c.nominal?.strict).length};
 assert.deepEqual([summary.observations,summary.distinctInputs,summary.standalone,summary.incompleteOriginals],
  [36,18,2,34]);
 return {summary,cases};
}

if(import.meta.main){
 assert.ok(process.argv.length===2||(process.argv.length===3&&process.argv[2]==='--details'));
 const report=await ssloOmission();
 console.log(JSON.stringify(process.argv[2]?report:report.summary,null,2));
}
