import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {createHash} from 'node:crypto';
import {tripleAudit} from '../scripts/rc91-triple-audit.mjs';
import {rehearsalAudit} from '../scripts/rc91-rehearsal-audit.mjs';
import {profiles,readObservation} from '../scripts/rc91-matrix.mjs';
import {coverageParts} from './rc91-triple-coverage.mjs';
import extended from '../public/rc91-extended-data.mjs';
import {buildTriple} from '../public/rc91-triple-builder.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';
import {recordedMerge} from '../public/merge-generator.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const version='17.5.1.6',build='0.0.25';
const parts=['triples',...coverageParts];
test('all selected three-family references, controls and profiles have paired observations',async()=>{
 const report=await tripleAudit();
 assert.deepEqual(report.pending,[]);
 assert.deepEqual(report.mismatches,[]);
 assert.equal(report.complete,true);
 assert.equal(report.checked,816);
 assert.equal(report.observations,3264);
 assert.equal(report.serviceTested,false);
 assert.equal(report.deploymentEnabled,false);
 for(const [part,pin] of Object.entries(report.pins))assert.equal(pin,extended.receipts[part]);
 for(const row of Object.values(report.results)){
  assert.equal(row.accepted,816);
  assert.equal(row.strictPass,10);
  assert.equal(row.strictReview,806);
  assert.equal(row.mcpd+row.input+row.syntax,816);
 }
 for(const d of report.diagnostics){
  assert.equal(d.variant,'control');
  assert.ok(buildTriple({index:d.index,variant:d.variant}).proposal.includes('pool /Common/rc91_missing'));
  assert.deepEqual([...d.codes,...d.peer].sort(),['01020036','01020056']);
 }
});

test('every builder selection is bound to a profile, declaration, version and strict status',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.tx=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 let position=0,prior=0;
 for(const part of parts){
  const record=await readObservation(part);
  for(const [i,first] of record.reports[0].entries()){
   const index=Math.floor(position++/2),variant=i%2?'control':'standard';
   for(const [j,profile] of profiles.entries()){
    const {baseline:base,proposal:change}=buildTriple({index,variant,profile});
    const query={version,build,modules:profile,proposalSha256:hash(change),baselineSha256:hash(base)};
    const ref=matrixLookup(query);
    const [,status,...codes]=record.reports[j][i];
    assert.ok(ref?.exact&&!ref.eligible&&!ref.template);
    assert.equal(ref.native,status);
    if(!extended.lookup[query.proposalSha256])prior++;
    else{
     assert.deepEqual(ref.codes,codes);
     assert.equal(ref.recordedAt,new Date(record.finished).toISOString());
    }
    for(const edit of [{version:'17.5.1.5'},{build:'0.0.26'},{modules:profiles[1-j]},
     {baselineSha256:hash(base+'\n')},{proposalSha256:hash(change+'\n')}]){
     assert.equal(matrixLookup({...query,...edit}),null);
    }
    ctx.tx=null;
    await ctx.onmessage({data:{mode:1,strict:true,target:version,base,change,network:''}});
    const tx=structuredClone(ctx.tx);
    assert.equal(tx.status,ref.strict);
    const result=await recordedMerge(base,change,profile,version,tx);
    assert.ok(result.match&&!result.eligible);
    assert.equal(result.record.native,status);
    assert.equal(status==='ACCEPTED',first[0]===0);
    if(variant==='control'||tx.status!=='PASS')assert.equal(result.blocked,true);
    if(variant==='control')assert.notEqual(tx.rollback_gate.verified,true);
   }
  }
 }
 assert.equal(position,1632);
 assert.equal(prior,6);
});

test('first SSLO use and incomplete recovery still block every accepted three-family review',async()=>{
 const report=await rehearsalAudit(false,parts);
 assert.equal(report.total,1612);
 assert.equal(report.counts.FIRST_USE_BLOCKED,272);
 assert.equal(report.structural,1340);
 assert.equal(report.deploymentEnabled,false);
});
