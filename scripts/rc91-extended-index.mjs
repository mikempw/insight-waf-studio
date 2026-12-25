// Supplemental exact lookup. Preserve the timestamps and diagnostic history
// of earlier runs when a new test repeats a previously indexed input.
import {readFileSync,writeFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {verifyTriplePlan,readObservation,predict,comparePart,profiles} from './rc91-matrix.mjs';
import {coverageParts} from '../test/rc91-triple-coverage.mjs';
import {selectCases} from '../test/ve-corpus.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import original from '../public/rc88-full-data.mjs';
import matrix from '../public/rc91-matrix-data.mjs';
import remedies from '../public/rc91-remedy-data.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const read=name=>readFileSync(name,'utf8').replaceAll('\r\n','\n');
const path='public/rc91-extended-data.mjs';
const pins={
 state:'90cec8052bab8a0a3b674dd696145270f7b8a122d3a3d3485ae76c09adb45dec',
 triples:'f3c2c5518a20513699a1dab59806a3496b45c56906b2070bb911bf62d59355c9',
 cover1:'7c4bb56de34849621aa0a07ddff5cb6803a2f2a675e9b81b6961808eec488a64',
 cover2:'bafa87d270fcff45dd2161bdb66be37591038cb8ceb7f07e42820c235598715a',
 cover3:'51f63525a9d9db0944a8a1d9ef8bc326dc582108a7511a80200868dfd71d0ec0',
 cover4:'619c4effa4ea5b3a19b3905a9d4db9bcff75a4a46c8f36da5f66f598197e6c9d',
 cover5:'04bf3107901ec2d2bc0df237dc4cc0aed23fc430e1621b99de846a099ac75bc9',
 cover6:'291fee3131c9c942b77f713dbfe6211e374a8f40a90dde689842f7401a15c3ec',
 links:'9aadd2075d28184f93bb4a5407b3e0cb8ab3b4745a2c249df481a1ac56adfb59',
 contexts:'6f29b7e3c8a5374aaf2889d213f705edcee1bb93ee120c248ec74a54d63c29d6',
 listeners:'e45cafdf5da40f1f5fef9c5f012ed3bd877c353d2daeb828f3db31c5051c5e03',
 explicit:'13b4f58c2830efc404340bc6b14c305406b526bd93c9e6b52a222b307b715761',
 selection:'3612c3695c51eb9b9e82dfcd2fa6170a5510a3a2a6440698dcaf7f989668fc35',
 tiers:'09d74e83f7b462d43587d9cf232d007e6c46efda1dc6f520c981188ea251c295',
 weights:'370902fd825d1a55a77dbb447c10278318e0541055300f382f1197f5aa08d83f',
 routes:'9a3b1f317d211708075ac8a1b3f48fa57407f1aa5bfea7058308fb401fe62903',
 waf:'6e0c629d7e768d5f26dc8e55d325d13f38b6159867d88e4e4d8857ef45c0776a',
 guards:'7a93ceda8c32c9b82fa4bd57f0157cc7fc55c9fcfbd178c890bfd5f0aabb4889',
 firewall:'6f3f9ade5a7302a45279bd326fab75117f3ece8219d53dfd438d87f22d4d4713',
 filter:'b5543f2a02fbd16e2262f22f69a291035b3d8854ce2cfe0f3cdd114c1fcecd2f',
 aclmerge:'ff447a25e70010cad783fdf41ccb11ffd2acae3daff55a588788a1d54fe891b6',
 persistence:'6d08e46058dc55e3d14d6e95fb5d714eb7c189ab915a352d09a11ba1adcd688c',
 derived:'4926fda2984160fbe21ccb3253ce447f9e1ddbfbbe793f92581fd3cc877f5687',
 snat:'0b37cd4bb91ad668493d63ec10b31f7e2d978bcdf314ae3b3440bf0abf128c4d',
 translations:'22f6a023993bacbbf5567fb39474a2daf825d9e7e8ee717f5f08fd9b5036410e',
 novel:'e9e9f452ad6cfee040e779454a40d14ef32144146507c84d2f739bdb594c4ebe',
 holdout:'27bcfda0905ee5ccbcabaf943f6d6ca29fafbf8abfb979cd301096580588c05d',
 repairs:'bc0b7618ecc78b28f7123cf24ce081c414f1662570e62913cfbd2997371adb03',
 sites:'85a3e0457437abbe65a5960c3421b44d2fcc0ae03fd3a9de47ee7d5aff4fbc95',
 queries:'d6580026870dd64b374054080f26c3a0a1344ffd75db46e88e71dc810f4bd45f',
 access:'06c4b198387e4cadb62ef079ca6e4bc2397138bf9f2ac94c04d425434d7e010f',
 affinity:'8329d79fd0a97dc41d5442d583bee5b6a4d0a8ef1acdcd5daf9038302a27841d',
 dual:'971c53058235fbe75711a20b98d09cfcef8fffc7d5538ea08711cf3f72dd0e09',
 edge:'0df00d5f1cf6367d5871d06f74b1fc51fe24541a3196327bb9f0f886ae0ced71',
 private:'de94ad06a289e22e2c7b065a38a6ea5e1ead186cafe370c2cbec17f6c00e9792',
 bindings:'f6c51ec52e96e13755a87882b2074b376ba51a2b82c33e896a2ab442ad164167',
 sni:'d19ef6e287c4439984f48cd8c4223301b28c75d257e2a0b2b3bc006d5756d596',
 tlsstack:'7f8e45ea6b483a7a58db57fbcdd41d808f4dde67375cae51de3242d35aca9dc8',
 tlsfix:'3c3c3e8233bec51ba73c54f7ba3d16dd78b2ae919de98880e6b829f4b27996a0',
 hostnames:'140d61b1e7a42e6a13ec28c131d8ebb3cf3c47e8f048d9f967846ac6ed92c2d6',
 tlsparent:'06ce66beac4fa54eb1f0461201f4cd1477703e03ad49c1506a00234c242ac244',
 tlssequence:'0ba575e4848fc193284ceb88b939b2cfd1331f49324f83a355571d59a5f2ea4d',
 h2:'046be0eb53dff250ee2d6c72a73fe1d3abb953bb00706da6cb548304f98ed3cf',
 h2mode:'72004eb18491c467d3eaaaa04935b1d05d5b0866adb243bc11c6d9c16a809bdf',
 h2router:'a92f097ca7d850a909cb58fb9c8cca4281cc80fe7e93b8a23f0d71a81dc6ab5b',
 h2extra:'336144f28af0cb7ae41cffc782a456b6e26f91c4708f22262e83dfe71a565917',
 fastpath:'eee7d8fb996926feb9243dffc01562d7f52882b4ad5aaf18a147ab7e82488a2e',
 fpcontrol:'ae8ccc902fa76bdc4425d70397688012b27dc956755517c105c0ce5827ff276b',
 limits:'86e761f61f59c9853d47465e28d00c23611a71a4da83420cc606bd325a7f9a09',
 ceilings:'2b9d62f677d9b5d0901e562791adca02fd1358cadce1de621b0ff7548256f264',
 probes:'5679e6bd7105cca37659d21517c478a8c2b7b659cb2f5756212be9aaf3d7f8b4',
 cadence:'f6e2cc503d1feeaf08b11db7a3838a5a204de0344e48263a1062510c7f0121b5',
 health:'287d85562399e5ca931070fc12e2256c784c555b2b441654e78b1ae4aa100ffc',
 accessfix:'c530a85d5e7cefcd06b3104da3ba71c6355bc9d2f1b9d6683a3b5393f237c7a6',
 dnswaf:'d5a75c96afc60ad4d585443bb7439b7d73b3decb39ed1cd84d47944bc5732686',
 dnswafcustom:'61e10a67878f0d2e92cc9bc45bcdac40952af51775d88c3543c0f86b08cc43c9',
 iroutes:'5aef9906a2de8ddfc1ffc0558399906f9a5a5e94ceaf6c7c1e898f2f6cf66bd8',
 iroutecustom:'97c2c07410c5e5329d8982062426c606f535ff926fead1d2d2d9e429826c734c',
 gateways:'7e5c6639c5715fbf1ca90ace99a9f223b53ece585e7441cf02ce54714249f598',
 gatewaycustom:'22c7700c2ef099f9a28eec6096d5a46b9a57d6c82255b1fefbaf1122ca432034',
 vsix:'45790c6d091af9d489fa90bf924820f85e6c0090944cf45d40a914607318159c',
 vsixcustom:'abae6b015dd543cc1fae6b7c072c6a2eabca0514f1a67c6848c6bfe429b64064',
 adminflags:'b59aa9f5a728ad88801fb19f01d7436c143f385a7c7c05e994f4950497a32a44',
 statuswords:'041ddc97735cd9e79a700985ff203bd82889e3c0efa6c4cd61a21e055ef1530d',
 fireports:'703e362e76f4f1433499e6b35c06aa26af9b5c4a7a4ae48b96d332c871f4904c',
 firefix:'4ea651d7355dc7b1599ecc4529412d41e57ea294312e1ebd78e9b48187322e9b',
 methods:'37bf099b9643ab6e79c5917e3a299ba470ec9cd7c48ae4d10730c3ca48011423',
 methodguard:'f9b9883a0ebad7f11876a23f47128b4ca558b3a2fa9aaaf125fd6580e50e3fdd',
 methodmore:'de138d43fa48ba677965b2c4b0360cc7813bd709d6757a45d4441c03e4e7ce86',
 failover:'9a3f3ffa31f67c4c1439c2ab800277c3e79f1d6135811679fdf32ce722438d4f',
 sourcemask:'dd3398c4de35837477d81f03b64c8005cfd5795d1ca29f710832e24c3fe0313d',
 sourcemore:'c646d9a5625fad7835f9a9c095e9505ce0a8e5b28be274fd767d9f3bde66783b',
 cookieprofile:'d736194d7a6355b8baab098d75f30ea20802e048baf90ae68a2537647b2a9f11',
 cookielimits:'532aac5f90355dd291be574c6ec4fc442a4c3ae576de2c8f584490bd55baff46',
 httpoptions:'5170f011c81cf79a3e49dd80dffb9a3b3daa67ee2cce1b355d5e83bfd5ef9537',
 httpchains:'82f3bdcc29d8a07ada9fd85612c4b393cbf4459f9f680a4280c3516ed2e04a71',
 httpproxy:'9bab296ae517889e1943091884c54de1cd9f1d6f37a1eadf51b3b84036cfc36d',
 httpmore:'e99e74004897d2d90e89d6d8b693b434f55aa731020843d1ec6c1783ad21d174',
 cookiemore:'787c9d598c0939289d6ae33cecdaf493eb7824983d1d247a8d0cfc51a3c5c780',
 failmore:'70964a54882325eb9a0697ab00406db7287d80aa8449200fab54950774ac19b0'
};
export async function extendedIndex(native=false){
 const worker=read('public/offline-worker.js');
 assert.equal(hash(worker),matrix.activeStrictWorker);
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.tx=r};
 runInNewContext(worker,ctx);
 const {version,build,baselines}=matrix;
 const times=[],lookup={},results=[],counts={};
 const parts=Object.keys(pins);
 const current=await predict(parts,native);
 const planText=read('test/rc91-triple-coverage-plan.json');
 assert.equal(hash(planText),'ee014b735fc6208ef56c62b2d9adbdb1caeb56c35f7e988616034b690d484c5d');
 verifyTriplePlan({...current,results:current.results.filter(r=>coverageParts.includes(r.part))},JSON.parse(planText));
 for(const plan of current.results){
  const {part}=plan;
  const raw=read('test/rc91-ve-matrix-'+part+'.json');
  assert.equal(hash(raw),pins[part]);
  const record=await readObservation(part);
  if(part==='triples'){
   const blind=read('test/rc91-triples-plan.json');
   assert.equal(hash(blind),'85d08dbbd956232fdf611561c3b97b403731d15a4058a571c4a269fef27a7f91');
   const initial=comparePart(JSON.parse(blind).results[0],record);
   assert.equal(initial.unknown.length,106);
   assert.deepEqual(initial.disagreements,[]);
   const candidate=read('test/rc91-triples-candidate.json');
   assert.equal(hash(candidate),'862f2bb892830313d823e2699c587189a943548da14b275924f95e1fed8a4b47');
   verifyTriplePlan({...current,results:[plan]},JSON.parse(candidate));
  }
  const score=comparePart(plan,record);
  assert.deepEqual([score.disagreements,score.unknown,score.strictConflicts],[[],[],[]]);
  counts[part]=score.counts;
  const time=times.push(record.finished)-1;
  for(const {text:change,sha256,index} of selectCases('rc88-full-asm-'+part)){
   const prior=[original,matrix,remedies,{lookup,results}].find(d=>d.lookup[sha256]);
   const entry=[time];
   for(const [j,modules] of profiles.entries()){
    const [,native,...codes]=record.reports[j][index];
    if(coverageParts.includes(part)){
     const peer=record.reports[1-j][index];
     assert.equal(native==='ACCEPTED',index%2===0);
     if(codes.join()!==peer.slice(2).join()){
      assert.ok(change.includes('pool /Common/rc91_missing'));
      assert.deepEqual([...codes,...peer.slice(2)].sort(),['01020036','01020056']);
     }
    }
    const base=modeledBaseline(modules);
    ctx.tx=null;
    await ctx.onmessage({data:{mode:1,strict:true,target:version,base,change,network:''}});
    const tx=ctx.tx;
    assert.equal(tx.change_report.sha256.baseline,baselines[j]);
    assert.equal(tx.change_report.sha256.proposal,sha256);
    assert.equal(tx.status[0],plan.rows[j].strict[index]);
    const warnings=[...new Set(Array.from(tx.findings,f=>f.code))];
    if(prior){
     const [template,previous,priorCodes,priorStrict]=prior.results[prior.lookup[sha256][j+1]];
     assert.ok(!template&&previous===native);
     if(prior.lookup===lookup){
      // Repeated minimal controls keep their original timestamp. Check
      // the entire pair again before accepting the new HTTP comparisons.
      assert.equal(part,'listeners');
      assert.equal(parts[prior.lookup[sha256][0]],'contexts');
      assert.deepEqual(priorCodes,codes);
      assert.equal(priorStrict,tx.status);
     }
     continue;
    }
    entry.push(results.push([false,native,codes,tx.status,warnings,[],false])-1);
   }
   if(!prior){
    assert.ok(!lookup[sha256]);
    lookup[sha256]=entry;
   }
  }
 }
 const data={version,build,profiles,times,lookup,results,baselines,worker:matrix.worker,activeStrictWorker:matrix.activeStrictWorker,
  receipts:pins,validationOnly:true,unchanged:true,deploymentEnabled:false};
 const source='// Generated by scripts/rc91-extended-index.mjs. Paired verify-merge observations.\nexport default '+JSON.stringify(data)+';\n';
 return {counts,unique:Object.keys(lookup).length,source};
}
if(import.meta.main){
 const {counts,unique,source}=await extendedIndex(process.argv.includes('--native'));
 if(process.argv.includes('--write'))writeFileSync(path,source);
 assert.equal(read(path),source);
 console.log({counts,unique});
}
