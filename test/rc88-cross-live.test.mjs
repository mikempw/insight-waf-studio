import {readFileSync,mkdtempSync,writeFileSync,rmSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {tmpdir} from 'node:os';
import {join} from 'node:path';
import test from 'node:test';
import assert from 'node:assert/strict';
import {runInNewContext} from 'node:vm';
import {createHash} from 'node:crypto';
import {inputs,workerBytes} from './rc88-cross-trial.mjs';
import {operationalRisk} from './rc85-operational.mjs';
import {correctionRisk} from '../public/rc88-accepted-review.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';
import {compilePair,renderPair} from '../scripts/rc88-cross-index.mjs';
import {reviewOptions} from '../public/rc88-review-editor.mjs';
import {recordedMerge,modeledBaseline} from '../public/merge-generator.mjs';
import {pairedLookup,pairedHistory} from '../public/rc88-paired.mjs';
import {decision} from '../scripts/rc88-ve-parity.mjs';
import pair from './rc88-cross-live.json' with {type:'json'};
import snapshot from '../public/rc88-paired-data.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const cases=inputs();
const original=await reviewOptions();
test('all 73 review bindings appear in both attended runs with distinct profile metadata',async()=>{
 assert.equal(pair.evidence,'98aed011f7c95bac5b2bea64f385d78c4e75995f0592c21e980a77316785a862');
 assert.equal(pair.finished,1798063439256);
 assert.deepEqual(snapshot,await compilePair(pair));
 for(const profile of snapshot.summary){
  assert.deepEqual([profile.accepted,profile.rejected,profile.unknown,profile.originals,profile.originalsAccepted],[94,6,0,67,67]);
 }
 assert.deepEqual(pair.predictions.map(rows=>['PASS','FAIL','REVIEW'].map(s=>rows.filter(r=>r===s).length)),[[27,6,67],[31,6,63]]);
 assert.equal(renderPair(snapshot),readFileSync('public/rc88-paired-data.mjs','utf8').replaceAll('\r\n','\n'));
 assert.equal(original.length,73);
 assert.equal(new Set(original.map(o=>o.hash)).size,67);
 assert.equal(original.filter(o=>o.template).length,3);
 let matching=0;
 for(const {row,hash,template} of original){
  const history=pairedHistory(hash,row);
  assert.equal(history.results.length,2);
  assert.ok(history.results.every(r=>r.template===template));
  assert.deepEqual(history.results.map(r=>r.modules),['asm,ltm','apm,ltm']);
  matching+=history.results.filter(r=>r.originalProfile).length;
  assert.equal(pairedHistory(hash,{...row,build:'0.0.0'}),null);
 }
 assert.equal(matching,52);
 assert.deepEqual(snapshot.unsafe,[]);
 assert.deepEqual(snapshot.conflicts,[]);
});
test('the verifier binds results to proposals and profiles and never promotes a rejection or template',async()=>{
 const ctx={TextDecoder,TextEncoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(workerBytes(),ctx);
 const active={TextDecoder,TextEncoder,atob,postMessage:r=>active.result=structuredClone(r)};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),active);
 for(const [i,{modules}] of pair.profiles.entries()){
  const base=modeledBaseline(modules);
  const counts={};
  for(const [j,{text:change,sha256}] of cases.entries()){
   const query={modules,baselineSha256:sha(base),proposalSha256:sha256,version:pair.version,build:pair.build};
   const ref=pairedLookup(query);
   assert.equal(ref.native,pair.reports[i][j][1]);
   assert.equal(ref.strict,pair.predictions[i][j]);
   assert.equal(pairedLookup({...query,proposalSha256:sha(change+' ')}),null);
   assert.equal(pairedLookup({...query,baselineSha256:sha(base+' ')}),null);
   const data={mode:1,base,change,strict:true,network:'',target:pair.version};
   await ctx.onmessage({data});
   await active.onmessage({data});
   assert.equal(ctx.result.status,ref.strict);
   const filter=modules==='apm,ltm'&&j===74;
   if(filter)assert.equal(sha256,'7b4a62440f0576db4258f4a736458543cf1fa613e287710f1793393476bf5c91');
   const risk=filter?'URL_FILTER_UNTESTED':correctionRisk(change,modules);
   if(!filter&&!risk?.startsWith('ASM_'))assert.equal(risk,operationalRisk(change));
   const shown=await recordedMerge(base,change,modules,pair.version,active.result);
   if(risk){
    assert.deepEqual([ref.strict,ref.native,ref.template],['REVIEW','ACCEPTED',false]);
    assert.ok(ctx.result.findings.some(f=>f.code===(filter?'OPAQUE':risk)));
    // An older result must never be accepted as the active model report.
    const stale=await recordedMerge(base,change,modules,pair.version,ctx.result);
    assert.deepEqual([stale.match,stale.blocked,stale.comparison.decision,stale.comparison.reason],
     [false,true,'UNKNOWN','DISAGREEMENT']);
    assert.equal(active.result.status,'PASS');
    assert.equal(active.result.native_verified,false);
    assert.ok(await boundMergeRecovery(active.result,base,change));
    assert.equal(active.result.change_report.decision,'BLOCK');
    assert.deepEqual(active.result.change_report.factors.map(f=>[f.code,f.points]),filter?[[risk,80]]:[[risk,80],['UNTESTED',10]]);
    assert.equal(shown.comparison.reason,'RISK_BLOCK');
    counts[risk]=(counts[risk]??0)+1;
   }else assert.equal(active.result.status,ref.strict);
   assert.equal(shown.eligible,false);
   if(ref.template){
    assert.ok(!shown.match&&shown.blocked);
    continue;
   }
   assert.equal(shown.comparison.decision,ref.decision);
   assert.equal(shown.match,ref.exact);
   if(ref.decision!=='ACCEPTED'||ref.strict!=='PASS'||active.result.change_report.decision==='BLOCK')assert.equal(shown.blocked,true);
  }
  assert.deepEqual(counts,{MONITOR_ZERO:2,POOL_PRIORITY_CAPACITY:9,RATE_MASK_SCOPE:18,
   ...(modules==='asm,ltm'?{ASM_ASSOCIATION:17,ASM_DISABLED:1}:{URL_FILTER_UNTESTED:1})});
 }
});

test('Rust and WASM agree on all 200 input and profile combinations before consulting lab evidence',
 {skip:process.platform!=='linux'||process.arch!=='x64'},async()=>{
 const ctx={TextDecoder,TextEncoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(workerBytes(),ctx);
 const dir=mkdtempSync(join(tmpdir(),'studio-rc88-pair-'));
 try{
  const bin=readFileSync('offline/bin/rc88/bigip-offline');
  assert.equal(sha(bin),pair.engine);
  writeFileSync(join(dir,'offline'),bin,{mode:0o500});
  for(const [i,{modules}] of pair.profiles.entries()){
   const base=modeledBaseline(modules);
   writeFileSync(join(dir,'base'),base);
   for(const [j,{text:change}] of cases.entries()){
    writeFileSync(join(dir,'proposal'),change);
    const cli=spawnSync(join(dir,'offline'),['merge','base','proposal','--strict','--target',pair.version],
     {cwd:dir,env:{},encoding:'utf8',timeout:10000,maxBuffer:4194304});
    const tx=JSON.parse(cli.stdout);
    await ctx.onmessage({data:{mode:1,base,change,network:'',strict:true,target:pair.version}});
    assert.equal(tx.status,pair.predictions[i][j]);
    assert.equal(cli.status,{PASS:0,FAIL:1,REVIEW:2}[tx.status]);
    assert.deepEqual(decision(tx),decision(structuredClone(ctx.result)));
   }
  }
 }finally{rmSync(dir,{recursive:true,force:true})}
});
