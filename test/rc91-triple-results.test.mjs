import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {createHash} from 'node:crypto';
import {tripleAudit} from '../scripts/rc91-triple-audit.mjs';
import {rehearsalAudit} from '../scripts/rc91-rehearsal-audit.mjs';
import {profiles,readObservation} from '../scripts/rc91-matrix.mjs';
import {checkAccepted,inverseProof,start} from '../scripts/rc91-review-baseline.mjs';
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
 assert.deepEqual(report.results,{
  'asm,ltm':{accepted:816,mcpd:739,syntax:77,input:0,strictPass:120,strictReview:696},
  'apm,ltm':{accepted:816,mcpd:739,syntax:77,input:0,strictPass:105,strictReview:711}
 });
 for(const d of report.diagnostics){
  assert.equal(d.variant,'control');
  assert.ok(buildTriple({index:d.index,variant:d.variant}).proposal.includes('pool /Common/rc91_missing'));
  assert.deepEqual([...d.codes,...d.peer].sort(),['01020036','01020056']);
 }
});

test('every builder selection is bound to a profile, declaration, version and strict status',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.tx=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 let position=0,prior=0,categories=0,filters=0,both=0;
 const promoted=[0,0],riskHeld=[0,0],previous=[0,0];
 for(const part of parts){
  const record=await readObservation(part);
  const saved=start.results.find(r=>r.part===part);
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
    if(variant==='standard'){
     const before=saved.rows[j].strict[i];
     const newlyModeled=Boolean(inverseProof(part,i)?.[2]&(1<<j));
     if(before==='P')previous[j]++;
     if(newlyModeled){
      checkAccepted(part,i,j,tx);
      promoted[j]++;
     }else assert.equal(tx.status,before==='P'?'PASS':'REVIEW');
    }
    const result=await recordedMerge(base,change,profile,version,tx);
    assert.ok(result.match&&!result.eligible);
    assert.equal(result.record.native,status);
    assert.equal(status==='ACCEPTED',first[0]===0);
    if(variant==='control'||tx.status!=='PASS')assert.equal(result.blocked,true);
    if(tx.status==='PASS'){
     assert.equal(variant,'standard');
     assert.equal(result.blocked,tx.change_report.decision==='BLOCK');
     // A category can now be removed in the model on the APM inventory.
     // No URL classification or committed restoration was measured.
     const category=profile==='apm,ltm'&&/^sys url-db url-category /m.test(change);
     const hazard=tx.change_report.factors.filter(f=>f.code==='URL_CATEGORY_UNTESTED');
     assert.equal(hazard.length,category?1:0);
     if(category){
      assert.equal(result.blocked,true);
      assert.equal(hazard[0].points,80);
      assert.equal(tx.native_verified,false);
      assert.match(tx.generated_rollback.script,/^delete sys url-db url-category \/Common\/rc91_category$/m);
      categories++;
     }
     const filter=profile==='apm,ltm'&&/^apm url-filter /m.test(change);
     const points=tx.change_report.factors.filter(f=>f.code==='URL_FILTER_UNTESTED').map(f=>f.points);
     assert.deepEqual(points,filter?[80]:[]);
     if(filter){
      assert.equal(result.blocked,true);
      assert.equal(tx.native_verified,false);
      assert.match(tx.generated_rollback.script,/^delete apm url-filter \/Common\/rc91_filter$/m);
      if(category)both++;
      filters++;
     }
     const missingAsm=profile==='apm,ltm'&&/^asm policy /m.test(change);
     assert.deepEqual(tx.change_report.factors.filter(f=>f.code==='ASM_PROVISIONING').map(f=>f.points),
      missingAsm?[80]:[]);
     if(missingAsm)assert.equal(result.blocked,true);
     if(result.blocked)riskHeld[j]++;
    }
    if(variant==='control')assert.notEqual(tx.rollback_gate.verified,true);
   }
  }
 }
 assert.equal(position,1632);
 assert.equal(prior,6);
 assert.deepEqual(previous,[10,10]);
 assert.deepEqual([categories-both,both,filters],[21,7,28]);
 assert.deepEqual(promoted,[110,95]);
 assert.deepEqual(riskHeld,[36,85]);
});

test('first SSLO use and incomplete recovery still block every accepted three-family review',async()=>{
 const report=await rehearsalAudit(false,parts);
 assert.equal(report.total,1407);
 assert.deepEqual(report.counts,{FIRST_USE_BLOCKED:272,STRUCTURAL_ONLY:308,OTHER_PROFILE:827});
 assert.equal(report.structural,1135);
 assert.equal(report.alternatives,827);
 assert.equal(report.deploymentEnabled,false);
});
