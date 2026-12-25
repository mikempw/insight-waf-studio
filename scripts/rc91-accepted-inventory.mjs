// Reconcile paired verify-merge observations with the current strict worker.
// Only fixed synthetic examples run. No names, declarations, commands or
// credentials appear in the inventory. A structural match never clears a hold.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';
import matrix from '../public/rc91-matrix-data.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {selectCases} from '../test/ve-corpus.mjs';
import {parts,profiles,readObservation} from './rc91-matrix.mjs';
import {receiptSum,reviewed} from './rc91-matrix-index.mjs';
import {missingProvisionFlags} from './rc91-matrix-coverage.mjs';
import {objectFamilies} from './rc91-module-coverage.mjs';
import {checkAccepted,inverseProof,start} from './rc91-review-baseline.mjs';
import {structuralInverse} from './rc91-accepted-inverses.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const digest=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const hold={status:'HOLD',freshDeviceEvidence:false,blocked:true,eligible:false,nativeVerified:false,rollbackVerified:false,deploymentEnabled:false};
const increment=(group,key,n=1)=>{group[key]=(group[key]??0)+n};

function verifier(){
 const source=readFileSync('public/offline-worker.js','utf8').replaceAll('\r\n','\n');
 assert.equal(hash(source),matrix.activeStrictWorker);
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.tx=r};
 runInNewContext(source,ctx);
 return async data=>{
  ctx.tx=null;
  await ctx.onmessage({data});
  return structuredClone(ctx.tx);
 };
}

function bind(tx,query,receipt,p,i){
 const record=matrixLookup(query),r=tx.change_report;
 assert.ok(record&&!record.conflict&&!record.eligible);
 const [,status,...codes]=receipt.reports[p][i];
 assert.equal(record.native,status);
 assert.deepEqual(record.latestCheck?.codes??record.codes,codes);
 assert.equal(Date.parse(record.latestCheck?.at??record.recordedAt),receipt.finished);
 assert.equal(record.engine,receipt.worker);
 assert.equal(tx.native_verified,false);
 assert.equal(tx.network_objects,0);
 assert.equal(tx.target_version,query.version);
 assert.equal(r.schema,'bigip-offline/change-review-v1');
 assert.equal(r.target,query.version);
 for(const report of [tx,r]){
  assert.equal(report.strict,true);
  assert.equal(report.mode,'merge');
  assert.equal(report.status,record.strict);
  assert.equal(report.forward_status,record.strict);
  assert.equal(report.finding_count,tx.findings.length);
 }
 assert.equal(r.sha256.baseline,query.baselineSha256);
 assert.equal(r.sha256.proposal,query.proposalSha256);
 assert.equal(r.sha256.network,null);
 assert.deepEqual([...new Set(tx.findings.map(f=>f.code))],record.warnings);
 assert.equal(record.rollback,tx.rollback_gate.verified);
 assert.equal(record.rollback,tx.status==='PASS');
 return record;
}

function heldReport(tx){
 const r=tx.change_report,c=tx.coverage,findings={};
 assert.equal(r.decision,'BLOCK');
 assert.equal(r.sha256.rollback,null);
 assert.equal(tx.generated_rollback.status,'NOT_RUN');
 assert.ok(!tx.generated_rollback.script);
 assert.equal(tx.manual_rollback.status,'NOT_REQUESTED');
 for(const gate of [tx.rollback_gate,r.rollback.gate]){
  assert.equal(gate.verified,false);
  assert.equal(gate.status,'BLOCKED');
  assert.equal(gate.required,true);
  assert.equal(gate.source,'generated');
 }
 const objects=new Set(tx.changes.map(o=>o.object));
 assert.equal(objects.size,tx.changes.length);
 assert.equal(objects.size,r.net_changes);
 assert.equal(objects.size,c.in_scope);
 assert.ok(tx.changes.every(o=>o.action==='create'));
 for(const f of tx.findings){
  assert.equal(f.level,'REVIEW');
  assert.match(f.code,/^[A-Z0-9_]+$/);
  if(f.source==='candidate')assert.ok(objects.has(f.object));
  else assert.ok((f.code==='STRICT_COVERAGE'&&f.source==='coverage')||
   (f.code==='ROLLBACK_REQUIRED'&&f.source==='rollback'));
  increment(findings,f.code);
 }
 assert.deepEqual(findings,r.finding_codes);
 assert.equal(findings.ROLLBACK_REQUIRED,1);
 // This gate is mandatory for every row. Count the underlying blockers
 // separately, once per affected observation and once per finding.
 delete findings.ROLLBACK_REQUIRED;
 const blockers=Object.keys(findings).sort();
 assert.ok(blockers.length);
 assert.equal(c.scope,'change_and_dependencies');
 assert.equal(c.truncated,false);
 assert.equal(c.gap_count,c.gaps.length);
 assert.equal(c.gap_count,r.coverage_gaps);
 assert.equal(c.clear+c.gap_count,c.in_scope);
 assert.equal(c.indexed_only,c.gaps.filter(g=>g.indexed_only).length);
 const kinds={},gaps=c.gaps.map(g=>{
  assert.ok(objects.delete(g.object)&&!g.removed&&g.source==='candidate');
  assert.match(g.kind,/^[a-z][a-z0-9 -]*$/);
  assert.ok(g.codes.length&&g.codes.every(code=>blockers.includes(code)||
   (code==='PARTIAL_MODEL'&&blockers.includes('STRICT_COVERAGE'))));
  increment(kinds,g.kind);
  return {objectSha256:hash(g.object),kind:g.kind,codes:g.codes,indexedOnly:g.indexed_only};
 });
 assert.deepEqual(kinds,c.by_kind);
 return {blockers,findings,objects:c.in_scope,indexedOnly:c.indexed_only,gaps};
}

function inverseEvidence(result){
 for(const [key,value] of Object.entries(hold))assert.equal(result[key],value);
 const {outcome,inverse,structuralMatch,negativeControls}=result;
 assert.ok(['STRUCTURAL_ONLY','UNSUPPORTED','MISSING_PRIOR'].includes(outcome));
 assert.equal(structuralMatch,outcome==='STRUCTURAL_ONLY');
 assert.ok(Number.isSafeInteger(negativeControls));
 assert.ok(structuralMatch?digest(inverse)&&negativeControls>0:inverse===null&&negativeControls===0);
 return {outcome,inverseSha256:inverse,structuralMatch,negativeControls};
}

function summarize(proposals){
 const summary={version:matrix.version,build:matrix.build,activeStrictWorker:matrix.activeStrictWorker,
  receiptSha256:reviewed,parts:parts.length,observations:0,distinctProposals:proposals.length,
  templates:0,templateProposals:0,byProfile:{},byPart:{},singleBlocker:0,multipleBlockers:0,
  findingOccurrences:0,byBlocker:{},blockerSets:{},objects:0,objectGaps:0,indexedOnly:0,
  byGapKind:{},withProvisionGaps:0,missingProvisionFlags:{},byInverse:{},structuralMatches:0,
  missingInverseEvidence:0,negativeControls:0,validationOnly:true,...hold};
 for(const proposal of proposals){
  if(proposal.template)summary.templateProposals++;
  const unique=new Set();
  for(const row of proposal.observations){
   const {blockers,findings,gaps,missingProvisionFlags:missing,inverse}=row;
   summary.observations++;
   if(proposal.template)summary.templates++;
   increment(summary.byProfile,row.modules);
   increment(summary.byPart,proposal.part);
   increment(summary.blockerSets,blockers.join('+'));
   const single=blockers.length===1;
   if(single)summary.singleBlocker++;else summary.multipleBlockers++;
   for(const code of blockers){
    const bucket=summary.byBlocker[code]??={observations:0,distinctProposals:0,alone:0,overlapping:0,findings:0};
    bucket.observations++;
    if(!unique.has(code)){unique.add(code);bucket.distinctProposals++}
    if(single)bucket.alone++;else bucket.overlapping++;
    bucket.findings+=findings[code];
    summary.findingOccurrences+=findings[code];
   }
   summary.objects+=row.objects;
   summary.objectGaps+=gaps.length;
   summary.indexedOnly+=row.indexedOnly;
   for(const gap of gaps)increment(summary.byGapKind,gap.kind);
   if(missing.length)summary.withProvisionGaps++;
   for(const key of missing)increment(summary.missingProvisionFlags,key);
   increment(summary.byInverse,inverse.outcome);
   if(inverse.structuralMatch)summary.structuralMatches++;else summary.missingInverseEvidence++;
   summary.negativeControls+=inverse.negativeControls;
  }
 }
 return summary;
}

export async function acceptedInventory(){
 assert.equal(arguments.length,0,'Only fixed matrix inputs are supported');
 assert.equal(receiptSum(),reviewed);
 const inspect=verifier(),seen=new Set(),proposals=[];
 let scanned=0,accepted=0;
 for(const part of parts){
  const receipt=await readObservation(part);
  const {version,build,evidence}=receipt;
  const frozen=start.results.find(r=>r.part===part);
  assert.equal(frozen.inputs,receipt.inputs);
  assert.ok(digest(evidence)&&!seen.has(evidence));
  seen.add(evidence);
  for(const [ordinal,{text:change,sha256:proposalSha256}] of selectCases('rc88-full-asm-'+part).entries()){
   assert.equal(hash(change),proposalSha256);
   assert.ok(!seen.has(proposalSha256));
   seen.add(proposalSha256);
   const families=objectFamilies(change).split(' + '),template=change.includes('@EPHEMERAL@');
   const observations=[];
   for(const [p,modules] of profiles.entries()){
    const base=modeledBaseline(modules),baselineSha256=hash(base);
    const tx=await inspect({base,change,mode:1,strict:true,network:'',target:version});
    const record=bind(tx,{version,build,modules,baselineSha256,proposalSha256},receipt,p,ordinal);
    scanned++;
    assert.equal(record.template,template);
    if(record.native!=='ACCEPTED')continue;
    accepted++;
    // Compare the same fixed declarations to the original forecast.
    // An accepted review can leave the inventory only with a pinned inverse.
    const prior=frozen.rows[p].strict[ordinal];
    if(inverseProof(part,ordinal)?.[2]&(1<<p)){
     checkAccepted(part,ordinal,p,tx);
     continue;
    }
    assert.equal(tx.status,prior==='P'?'PASS':'REVIEW');
    if(tx.status==='PASS')continue;
    assert.equal(prior,'R');
    assert.equal(tx.status,'REVIEW');
    assert.equal(record.exact,!template);
    assert.equal(record.decision,template?'TEMPLATE':'ACCEPTED');
    const detail=heldReport(tx);
    const inverse=inverseEvidence(await structuralInverse({base,change,modules,tx,inspect}));
    assert.equal(inverse.outcome==='UNSUPPORTED',template);
    observations.push({modules,baselineSha256,exact:record.exact,strict:tx.status,
     missingProvisionFlags:missingProvisionFlags(families,modules),...detail,inverse,...hold});
   }
   if(observations.length)proposals.push({part,ordinal,proposalSha256,template,families,
    evidence,recordedAt:new Date(receipt.finished).toISOString(),observations});
  }
 }
 const summary={scanned,accepted,...summarize(proposals)};
 assert.deepEqual([scanned,accepted,summary.observations,proposals.length],[4202,2734,837,456]);
 assert.deepEqual(summary.byInverse,{STRUCTURAL_ONLY:793,MISSING_PRIOR:42,UNSUPPORTED:2});
 assert.deepEqual([summary.findingOccurrences,summary.objectGaps,summary.indexedOnly,summary.withProvisionGaps],
  [2085,1863,804,825]);
 return {summary,proposals};
}

if(import.meta.main){
 assert.ok(process.argv.length===2||(process.argv.length===3&&process.argv[2]==='--details'));
 const report=await acceptedInventory();
 console.log(JSON.stringify(process.argv[2]?report:report.summary,null,2));
}
