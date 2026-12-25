import {limits} from './rc91-limit-history.mjs';
import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {buildRejectionIndex} from '../scripts/rc88-rejection-index.mjs';
import {readReceipt,start} from '../scripts/rc91-review-baseline.mjs';
import {checkStrict} from '../scripts/rc91-matrix-index.mjs';
import data from '../public/rc88-full-data.mjs';
import matrix from '../public/rc91-matrix-data.mjs';
import {fullLookup,matrixLookup} from '../public/rc88-full-lookup.mjs';
import {rejectionReview} from '../public/rc88-rejection-review.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {forecast} from '../public/rc88-forecast.mjs';
import {refresh} from './rc30-coverage.mjs';
import {DatabaseSync} from 'node:sqlite';

const hash=text=>createHash('sha256').update(text).digest('hex');
const filterSha='7b4a62440f0576db4258f4a736458543cf1fa613e287710f1793393476bf5c91';
test('the historical filter replay is confined to its APM inventory and cannot elevate another opaque declaration',()=>{
 const query=(modules,proposalSha256=filterSha)=>({version:data.version,build:data.build,modules,
  proposalSha256,baselineSha256:hash(modeledBaseline(modules))});
 const asm=query('asm,ltm'),apm=query('apm,ltm');
 const active=matrix.activeStrict;
 const filterProof=active[filterSha+'-1'];
 assert.deepEqual(filterProof,['PASS',[]]);
 assert.equal(matrixLookup(apm).strict,'PASS');
 assert.equal(matrixLookup(asm).strict,'REVIEW');
 assert.equal(matrixLookup({...apm,baselineSha256:asm.baselineSha256}),null);
 const other=Object.keys(data.lookup).find(sha=>sha!==filterSha&&
  JSON.stringify(data.lookup[sha])===JSON.stringify(data.lookup[filterSha]));
 assert.ok(other);
 assert.equal(matrixLookup(query('apm,ltm',other)).strict,'REVIEW');
 // Simulate corrupted overlay data in this process only.
 try{
  matrix.activeStrict={...active,[filterSha+'-0']:filterProof,[other+'-1']:filterProof};
  assert.equal(matrixLookup(asm),null);
  assert.equal(matrixLookup(apm),null);
  assert.equal(matrixLookup(query('apm,ltm',other)),null);
  assert.equal(fullLookup(apm).strict,'REVIEW');
 }finally{matrix.activeStrict=active}
});
test('regenerate all paired rejection remedies from the reviewed fixture links',async()=>{
 const source=await buildRejectionIndex();
 assert.equal(source,readFileSync('public/rc88-rejection-data.mjs','utf8').replaceAll('\r\n','\n'));
 assert.equal(hash(source),'b53556adb094007c5d84fb89f6db07573d62c1dc81138b0637e2ca73b50a875b');
 assert.doesNotMatch(source,/@EPHEMERAL@|admin-encrypted-password|-----BEGIN/i);
});

test('replay 364 rejected observations and 12 warnings, checking both VEs for every alternative',async()=>{
 const fixtures=new Map(),db=new DatabaseSync(':memory:');
 try{await refresh(db,null,(id,text)=>fixtures.set(id.split('/').at(-1),text))}finally{db.close()}
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.tx=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 let promoted=0,dependencies=0,syntax=0,inputsRejected=0;
 const diagnosticChanges=[],newInverses=[];
 const tally={REJECTED:0,WARNING:0,TEMPLATE:0,discarded:0,ldap:0,PASS:0,REVIEW:0};
 const distinct=new Set();
 for(const modules of data.profiles){
  const base=modeledBaseline(modules);
  async function run(change){
   ctx.tx=null;
   await ctx.onmessage({data:{mode:1,strict:true,target:data.version,base,change,network:''}});
   return ctx.tx;
  }
  for(const proposalSha256 of Object.keys(data.lookup)){
   const query={version:data.version,build:data.build,modules,proposalSha256,baselineSha256:hash(base)};
   const ref=fullLookup(query);
   const current=matrixLookup(query);
   assert.ok(current,modules+' '+proposalSha256);
   if(proposalSha256===filterSha){
    // The filter remains an archived acceptance on both profiles. Only APM can model its removal.
    assert.deepEqual([ref.native,ref.strict,ref.warnings],['ACCEPTED','REVIEW',['OPAQUE','ROLLBACK_REQUIRED']]);
    assert.deepEqual([current.strict,current.warnings],modules==='apm,ltm'?['PASS',[]]:['REVIEW',ref.warnings]);
    const tx=await run(fixtures.get(proposalSha256));
    const result=await forecast(query,tx);
    assert.deepEqual([result.strict,result.blocked,result.eligible],[current.strict,true,false]);
    if(modules==='apm,ltm'){
     assert.equal(result.reason,'RISK_BLOCK');
     assert.deepEqual(Array.from(tx.change_report.factors,f=>[f.code,f.points]),[['URL_FILTER_UNTESTED',80]]);
    }else assert.equal(tx.rollback_gate.verified,false);
   }
   const input={...query,status:current.strict,findings:current.warnings};
   const review=rejectionReview(input);
   if(ref.strict!=='REVIEW'||ref.native==='ACCEPTED'){
    assert.equal(review,null);
    continue;
   }
   const source=fixtures.get(proposalSha256);
   assert.equal(hash(source),proposalSha256);
   const tx=await run(source);
   const model=await forecast(query,tx);
   assert.deepEqual(model.review,review);
   assert.equal(model.strict,current.strict);
   assert.equal(current.strict,ref.native.endsWith('_REJECTED')?'FAIL':'REVIEW');
   assert.equal(model.rollbackVerified,false);
   if(current.strict==='FAIL'){
    // Locate the archived declaration by the exact ordered input digests.
    // A repeated code such as 01070734 alone cannot identify the rule.
    const part=data.lookup[proposalSha256][0];
    const inputs=Object.keys(data.lookup).filter(key=>data.lookup[key][0]===part);
    const index=inputs.indexOf(proposalSha256);
    const receipt=readReceipt(part),plan=start.results.find(row=>row.part===part);
    assert.equal(receipt.inputs,hash(JSON.stringify(inputs)));
    assert.equal(plan.inputs,receipt.inputs);
    assert.deepEqual(receipt.profiles.map(row=>row.modules),data.profiles);
    assert.equal(current.rollback,false);
    assert.equal(current.exact,!ref.template);
    assert.equal(ref.exact,!ref.template);
    if(ref.template){
     assert.deepEqual([part,index,ref.native,...ref.codes],[5,88,'MCPD_REJECTED','01071381']);
     assert.ok(tx.findings.some(f=>f.code==='LDAP_POOL_SELECTION'&&f.level==='FAIL'));
     assert.equal(model.match,false);
     assert.equal(model.source,'TEMPLATE');
     assert.equal(model.reason,'TEMPLATE_ONLY');
    }
    for(const [p,reports] of receipt.reports.entries()){
     const profile={...query,modules:data.profiles[p],baselineSha256:data.baselines[p]};
     const archive=fullLookup(profile),latest=matrixLookup(profile);
     assert.equal(archive.template,ref.template);
     assert.equal(latest.template,ref.template);
     assert.equal(archive.exact,!ref.template);
     assert.equal(latest.exact,!ref.template);
     assert.equal(latest.rollback,false);
     assert.equal(archive.native,ref.native);
     assert.deepEqual(archive.codes,ref.codes);
     assert.deepEqual(reports[index],[1,archive.native,...latest.latestCheck.codes]);
     if(p===data.profiles.indexOf(modules)&&archive.codes.join()!==latest.latestCheck.codes.join()){
      assert.deepEqual(archive.codes,['01020056']);
      assert.deepEqual(latest.latestCheck.codes,['01020036']);
      assert.ok(tx.findings.some(f=>f.level==='FAIL'&&f.code==='UNRESOLVED'));
      diagnosticChanges.push([part,index,p]);
     }
    }
    checkStrict(part,index,ref.strict,receipt.reports[data.profiles.indexOf(modules)][index],tx);
    const limit=limits.find(x=>x.digest===proposalSha256);
    const dependency=plan.rows.every(row=>row.strict[index]==='R');
    if(dependency){
     const failed=code=>tx.findings.some(f=>f.level==='FAIL'&&f.code===code);
     if(ref.native==='SYNTAX_REJECTED'){
      const expected={
       '2/154':'POOL_BALANCE_MODE','3/22':'SOURCE_PREFIX','3/116':'SOURCE_PREFIX',
       '3/131':'ADMIN_STATE_SYNTAX','3/136':'ADMIN_STATE_SYNTAX',
       '4/30':'SSL_RENEGOTIATION','4/38':'SSL_RENEGOTIATION','4/148':'SELF_ADDRESS',
       '5/85':'WEBTOP_PROPERTY','5/132':'ANALYTICS_TCP_ADDRESS','5/133':'AFM_LIST_FORMAT',
       '5/137':'AFM_LIST_FORMAT','5/148':'URL_SCHEDULE_OBJECT'
      }[part+'/'+index];
      assert.ok(expected&&failed(expected));
      assert.deepEqual(ref.codes,[]);
      syntax++;
     }else if(ref.native==='INPUT_REJECTED'){
      assert.equal(part,5);
      assert.ok([146,147].includes(index));
      assert.ok(failed(index===146?'LINK_DATACENTER':'LINK_ROUTER_ADDRESSES'));
      assert.deepEqual(ref.codes,[]);
      inputsRejected++;
     }else assert.equal(ref.native,'MCPD_REJECTED');
     // A typed replacement must retain the exact prior finding. Duplicated
     // edges in the worker are collapsed in both published indexes.
     assert.deepEqual(current.warnings,[...new Set(tx.findings.map(f=>f.code))]);
     assert.deepEqual(ref.warnings,[...new Set(tx.findings.map(f=>f.prior_code??f.code))]);
     assert.ok(tx.findings.some(f=>f.level==='FAIL'&&f.scope?.startsWith('Modeled empty lab inventory only.')));
     dependencies++;
    }else if(limit){
     assert.equal(ref.native,'INPUT_REJECTED');
     assert.deepEqual(ref.codes,[]);
     assert.deepEqual(current.warnings,[limit.failure,...limit.reviews,'ROLLBACK_REQUIRED']);
    }else{
     assert.equal(ref.native,'MCPD_REJECTED');
     if(ref.codes[0]==='01070734'){
      assert.ok(['FASTL4_CONFLICT','HTTP2_TLS_COMPATIBILITY'].includes(ref.warnings[0]));
      assert.deepEqual(current.warnings,[ref.warnings[0],'ROLLBACK_REQUIRED']);
      assert.deepEqual(current.warnings,ref.warnings);
      assert.deepEqual(ref.codes,['01070734']);
     }else assert.ok(['0107003b','01070096'].includes(ref.codes[0]));
    }
    assert.equal(rejectionReview({...input,status:ref.strict,findings:ref.warnings}),null);
    if(!dependency){
     assert.ok(plan.rows.every(row=>row.strict[index]==='F'));
     promoted++;
    }
   }
   assert.equal(model.blocked,true);
   assert.equal(model.match,review.kind==='REJECTED');
   assert.equal(review.kind,ref.decision);
   assert.ok(Object.isFrozen(review));
   assert.equal(review.native,ref.native);
   assert.deepEqual(review.codes,ref.codes);
   assert.ok(review.title&&review.action);
   tally[review.kind]++;
   for(const patch of [{proposalSha256:hash(source+' ')},{baselineSha256:hash(base+' ')},
    {version:'17.5.1.5'},{build:'0.0.23'},{modules:'ltm'},{status:'PASS'},{findings:[]}]){
    assert.equal(rejectionReview({...input,...patch}),null);
   }
   for(const result of [review,review.correction].filter(Boolean)){
    assert.equal(result.blocked,true);
    for(const k of ['eligible','nativeVerified','rollbackVerified','deploymentEnabled'])assert.equal(result[k],false);
   }
   const alt=review.correction;
   if(!alt){
    if(source.startsWith('apm aaa ldap ')){
     assert.match(review.action,/temporary LDAP/);
     tally.ldap++;
    }else{
     assert.match(source,/^security firewall /);
     assert.match(review.action,/discarded transaction/);
     tally.discarded++;
    }
    continue;
   }
   assert.equal(alt.kind,'LAB_ALTERNATIVE');
   assert.ok(Object.isFrozen(alt));
   assert.match(review.action,/may change service behavior/);
   assert.equal(hash(alt.text),alt.sha256);
   assert.notEqual(alt.text,source);
   distinct.add(alt.sha256);
   const q={...query,proposalSha256:alt.sha256};
   const replay=await run(alt.text);
   const check=await forecast(q,replay);
   if(fullLookup(q).strict!==check.strict){
    assert.equal(replay.generated_rollback.matches_baseline,true);
    assert.equal(replay.rollback_gate.verified,true);
    if(alt.text.startsWith('sys url-db url-category ')){
     assert.equal(modules,'apm,ltm');
     assert.deepEqual([fullLookup(q).strict,check.strict,check.reason,check.blocked],
      ['REVIEW','PASS','RISK_BLOCK',true]);
     assert.deepEqual(Array.from(replay.change_report.factors,f=>[f.code,f.points]),[['URL_CATEGORY_UNTESTED',80]]);
     for(const report of readReceipt(5).reports)assert.deepEqual(report[149],[0,'ACCEPTED']);
    }
    newInverses.push([modules,alt.text.trim(),replay.generated_rollback.script.trim()]);
   }
   assert.equal(check.decision,'ACCEPTED');
   assert.equal(check.match,true);
   assert.equal(check.strict,alt.strict);
   assert.equal(check.eligible,false);
   if(check.strict==='REVIEW')assert.equal(check.blocked,true);
   tally[alt.strict]++;
  }
 }
 assert.deepEqual(tally,{REJECTED:362,WARNING:12,TEMPLATE:2,discarded:6,ldap:4,PASS:271,REVIEW:95});
 assert.deepEqual(newInverses.sort(),[
  ['apm,ltm','cm device-group /Common/qa_group { type sync-only }','delete cm device-group /Common/qa_group'],
  ['apm,ltm','sys url-db url-category /Common/qa_category { display-name qa }','delete sys url-db url-category /Common/qa_category']
 ]);
 assert.equal(distinct.size,104);
 assert.equal(promoted,24);
 assert.equal(dependencies,340);
 assert.equal(syntax,26);
 assert.equal(inputsRejected,4);
 assert.deepEqual(diagnosticChanges.sort(),[[1,73,1],[4,152,0]]);
});
