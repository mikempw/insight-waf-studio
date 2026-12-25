// Read-only local audit of the 14 paired validation-only receipts. Neither
// receipt acceptance nor byte reconstruction verifies committed recovery.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {parts,profiles,readObservation} from './rc91-matrix.mjs';
import {receiptSum,reviewed} from './rc91-matrix-index.mjs';
import {selectCases} from '../test/ve-corpus.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {rehearseStructure} from '../public/rc91-structural-inverse.mjs';
import matrix from '../public/rc91-matrix-data.mjs';
import {checkAccepted,inverseProof,start} from './rc91-review-baseline.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
const held={status:'HOLD',blocked:true,eligible:false,rollbackVerified:false,
 nativeVerified:false,deploymentEnabled:false,freshDeviceEvidence:false};

export async function structuralInverse({base,change,modules,tx,inspect}){
 const proof=await rehearseStructure({base,change,modules,tx},inspect);
 if(!proof)return {...held,outcome:change.includes('@EPHEMERAL@')?'UNSUPPORTED':'INCOMPLETE',
  inverse:null,structuralMatch:false,negativeControls:0};
 const {outcome,structuralMatch,inverse,negativeControls}=proof;
 assert.ok(proof.blocked&&!proof.eligible&&!proof.rollbackVerified&&!proof.nativeVerified&&!proof.deploymentEnabled);
 return {...held,outcome,structuralMatch,inverse,negativeControls};
}

export async function acceptedInverses(){
 assert.equal(arguments.length,0);
 assert.equal(receiptSum(),reviewed);
 const worker=readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(hash(worker),matrix.activeStrictWorker);
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(worker,ctx);
 async function inspect(data){
  ctx.result=null;
  await ctx.onmessage({data});
  return structuredClone(ctx.result);
 }
 const cases=[],evidence=new Set(),seen=new Set();
 const asmBlocks=new Map();
 for(const part of parts){
  const record=await readObservation(part);
  const prior=start.results.find(row=>row.part===part);
  assert.equal(prior.inputs,record.inputs);
  assert.ok(!evidence.has(record.evidence));
  evidence.add(record.evidence);
  assert.deepEqual(record.profiles.map(r=>r.modules),profiles);
  const proposals=selectCases('rc88-full-asm-'+part);
  assert.equal(record.inputs,hash(JSON.stringify(proposals.map(r=>r.sha256))));
  for(const [p,modules] of profiles.entries()){
   const base=modeledBaseline(modules);
   const baseline=hash(base);
   assert.equal(baseline,matrix.baselines[p]);
   for(const [i,{text:change,sha256:proposal}] of proposals.entries()){
    if(record.reports[p][i][1]!=='ACCEPTED')continue;
    assert.deepEqual(record.reports[p][i],[0,'ACCEPTED']);
    assert.equal(hash(change),proposal);
    const tx=await inspect({base,change,strict:true,target:matrix.version,mode:1,network:''});
    assert.deepEqual([tx.change_report.sha256.baseline,tx.change_report.sha256.proposal],[baseline,proposal]);
    if(tx.status==='PASS'){
     if(prior.rows[p].strict[i]==='R')checkAccepted(part,i,p,tx);
     const factor=tx.change_report.factors.find(f=>['ASM_ASSOCIATION','ASM_DISABLED'].includes(f.code));
     if(factor){
      assert.equal(modules,'asm,ltm');
      assert.equal(inverseProof(part,i)?.[2],1);
      assert.equal(factor.points,80);
      assert.equal(tx.change_report.decision,'BLOCK');
      asmBlocks.set(proposal,factor.code);
     }
     continue;
    }
    assert.equal(prior.rows[p].strict[i],'R');
    assert.ok(!(inverseProof(part,i)?.[2]&(1<<p)));
    // The same declaration still lacks ASM on the APM inventory.
    if(asmBlocks.has(proposal)){
     assert.equal(modules,'apm,ltm');
     assert.ok(tx.findings.some(f=>f.code===asmBlocks.get(proposal)));
    }
    assert.deepEqual([tx.forward_status,tx.status,tx.change_report.decision,tx.rollback_gate.verified],
     ['REVIEW','REVIEW','BLOCK',false]);
    assert.ok(!seen.has(modules+'/'+proposal));
    seen.add(modules+'/'+proposal);
    const opaque=tx.findings.some(f=>f.code==='OPAQUE');
    const result=await structuralInverse({base,change,modules,tx,inspect});
    assert.notEqual(result.outcome,'INCOMPLETE',part+'/'+p+'/'+i);
    cases.push({part,ordinal:i,modules,baseline,proposal,opaque,...result});
   }
  }
 }
 assert.equal(asmBlocks.size,22);
 assert.equal(cases.filter(c=>c.modules==='apm,ltm'&&asmBlocks.has(c.proposal)).length,22);
 const count=rows=>({reviews:rows.length,structural:rows.filter(r=>r.structuralMatch).length,
  missingPrior:rows.filter(r=>r.outcome==='MISSING_PRIOR').length,
  templates:rows.filter(r=>r.outcome==='UNSUPPORTED').length,
  negativeControls:rows.reduce((n,r)=>n+r.negativeControls,0)});
 return {...held,version:matrix.version,build:matrix.build,worker:matrix.activeStrictWorker,
  receipts:reviewed,slices:evidence.size,all:count(cases),opaque:count(cases.filter(r=>r.opaque)),cases};
}

if(import.meta.main){
 assert.equal(process.argv.length,2);
 const {cases,...summary}=await acceptedInverses();
 console.log(JSON.stringify({...summary,digest:hash(JSON.stringify(cases))},null,2));
}
