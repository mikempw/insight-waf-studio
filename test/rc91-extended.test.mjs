import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {stateIndex} from '../scripts/rc91-state-index.mjs';
import {extendedIndex} from '../scripts/rc91-extended-index.mjs';
import {rehearsalAudit} from '../scripts/rc91-rehearsal-audit.mjs';
import {readObservation,profiles} from '../scripts/rc91-matrix.mjs';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';
const hash=s=>createHash('sha256').update(s).digest('hex');
const source=name=>readFileSync('public/'+name,'utf8').replaceAll('\r\n','\n');

test('explicit settings and narrower components preserve the original blind forecast',async()=>{
 const r=await stateIndex();
 assert.equal(r.source,source('rc91-state-data.mjs'));
 assert.deepEqual(r.original.unknown.map(a=>a[2]),[37,38,40,41,43,44,37,38,40,41,43,44]);
 assert.deepEqual(r.audit.counts,{ACCEPTED:48,MCPD_REJECTED:34,SYNTAX_REJECTED:6,INPUT_REJECTED:2});
});
test('supplemental index contains only complete, paired results',async()=>{
 const r=await extendedIndex();
 assert.equal(r.source,source('rc91-extended-data.mjs'));
 assert.deepEqual(r.counts.sni,{ACCEPTED:110,MCPD_REJECTED:82});
 assert.deepEqual(r.counts.tlsstack,{ACCEPTED:18,MCPD_REJECTED:110});
 assert.deepEqual(r.counts.tlsfix,{ACCEPTED:16,MCPD_REJECTED:48});
 assert.deepEqual(r.counts.hostnames,{ACCEPTED:38,MCPD_REJECTED:66});
 assert.deepEqual(r.counts.tlsparent,{ACCEPTED:34,MCPD_REJECTED:14});
 assert.deepEqual(r.counts.tlssequence,{ACCEPTED:32,MCPD_REJECTED:8});
 assert.deepEqual(r.counts.h2,{MCPD_REJECTED:132,ACCEPTED:56,SYNTAX_REJECTED:40});
 assert.deepEqual(r.counts.h2mode,{ACCEPTED:30,MCPD_REJECTED:50,SYNTAX_REJECTED:48});
 assert.deepEqual(r.counts.h2router,{MCPD_REJECTED:88,ACCEPTED:40});
 assert.deepEqual(r.counts.h2extra,{ACCEPTED:38,MCPD_REJECTED:54});
 assert.deepEqual(r.counts.fastpath,{ACCEPTED:82,MCPD_REJECTED:110});
 assert.deepEqual(r.counts.fpcontrol,{ACCEPTED:36,MCPD_REJECTED:100});
 assert.deepEqual(r.counts.dnswaf,{ACCEPTED:78,MCPD_REJECTED:114});
 assert.deepEqual(r.counts.dnswafcustom,{ACCEPTED:24,MCPD_REJECTED:24});
 assert.deepEqual(r.counts.iroutes,{ACCEPTED:80,MCPD_REJECTED:112});
 assert.deepEqual(r.counts.iroutecustom,{ACCEPTED:26,MCPD_REJECTED:38});
 assert.deepEqual(r.counts.gateways,{ACCEPTED:72,MCPD_REJECTED:72});
 assert.deepEqual(r.counts.gatewaycustom,{ACCEPTED:44,MCPD_REJECTED:36});
 assert.deepEqual(r.counts.vsix,{ACCEPTED:84,MCPD_REJECTED:104,SYNTAX_REJECTED:4});
 assert.deepEqual(r.counts.methods,{ACCEPTED:64,MCPD_REJECTED:120,SYNTAX_REJECTED:8});
 assert.deepEqual(r.counts.methodguard,{ACCEPTED:80,MCPD_REJECTED:28,SYNTAX_REJECTED:4});
 assert.deepEqual(r.counts.methodmore,{ACCEPTED:56,SYNTAX_REJECTED:8,MCPD_REJECTED:16});
 assert.deepEqual(r.counts.failover,{ACCEPTED:72,MCPD_REJECTED:42,SYNTAX_REJECTED:12,INPUT_REJECTED:6});
 assert.deepEqual(r.counts.sourcemask,{ACCEPTED:96,MCPD_REJECTED:32,SYNTAX_REJECTED:24,INPUT_REJECTED:24});
 assert.deepEqual(r.counts.sourcemore,{ACCEPTED:54,SYNTAX_REJECTED:14,INPUT_REJECTED:12,MCPD_REJECTED:8});
 assert.deepEqual(r.counts.cookieprofile,{ACCEPTED:104,MCPD_REJECTED:44,INPUT_REJECTED:24,SYNTAX_REJECTED:20});
 assert.deepEqual(r.counts.cookielimits,{ACCEPTED:48,MCPD_REJECTED:6,INPUT_REJECTED:6});
 assert.deepEqual(r.counts.httpoptions,{"ACCEPTED":108,"SYNTAX_REJECTED":36,"MCPD_REJECTED":48});
 assert.deepEqual(r.counts.httpchains,{"ACCEPTED":72,"MCPD_REJECTED":60,"SYNTAX_REJECTED":36});
 assert.deepEqual(r.counts.httpproxy,{"ACCEPTED":20,"MCPD_REJECTED":40});
 assert.deepEqual(r.counts.httpmore,{"ACCEPTED":76,"SYNTAX_REJECTED":12,"MCPD_REJECTED":8});
 assert.deepEqual(r.counts.cookiemore,{ACCEPTED:56,INPUT_REJECTED:12,MCPD_REJECTED:20,SYNTAX_REJECTED:16});
 assert.deepEqual(r.counts.failmore,{ACCEPTED:30,SYNTAX_REJECTED:12,MCPD_REJECTED:18});
 assert.deepEqual(r.counts.fireports,{ACCEPTED:96,SYNTAX_REJECTED:88,MCPD_REJECTED:8});
 assert.deepEqual(r.counts.firefix,{ACCEPTED:96,SYNTAX_REJECTED:32});
 assert.deepEqual(r.counts.adminflags,{ACCEPTED:96,SYNTAX_REJECTED:8});
 assert.deepEqual(r.counts.statuswords,{ACCEPTED:48,SYNTAX_REJECTED:56});
 assert.deepEqual(r.counts.vsixcustom,{ACCEPTED:52,MCPD_REJECTED:52});
 assert.equal(r.unique,96+84+30+48+96+30+52+88+44+66+30+96+56+40+96+64+52+52+96+52+72+40+96+32+96+24+68+96+46+64+64+114+20+24+52+32+64+96+3957+108+66+97+32);
 assert.deepEqual(r.counts.limits,{ACCEPTED:134,MCPD_REJECTED:2,SYNTAX_REJECTED:32,INPUT_REJECTED:26});
 assert.deepEqual(r.counts.ceilings,{ACCEPTED:54,MCPD_REJECTED:10});
 assert.deepEqual(r.counts.probes,{ACCEPTED:144,MONITOR_WARNING:24,INPUT_REJECTED:24,SYNTAX_REJECTED:6,MCPD_REJECTED:18});
 assert.deepEqual(r.counts.cadence,{ACCEPTED:84,MONITOR_WARNING:6,MCPD_REJECTED:42});
});
test('every recorded result needs the original input, model profile and build',async()=>{
 await prepareFull();
 const ctx={TextDecoder,TextEncoder,atob,postMessage:r=>ctx.tx=r};
 runInNewContext(source('offline-worker.js'),ctx);
 for(const part of ['state','triples','novel','holdout','repairs','sites','queries','access','accessfix','affinity','dual','edge','private','bindings','health','probes','cadence','sni','tlsstack','tlsfix','hostnames','tlsparent','tlssequence','h2','h2mode','h2router','h2extra','fastpath','fpcontrol','gateways','gatewaycustom','vsix','vsixcustom','adminflags','statuswords','fireports','firefix','methods','methodguard','methodmore','failover','failmore','cookieprofile','cookielimits','httpoptions','httpchains','httpproxy','httpmore','cookiemore','sourcemask','sourcemore','iroutes','iroutecustom','dnswaf','dnswafcustom','limits','ceilings']){
  const observation=await readObservation(part);
  for(const {text:change,index,sha256} of selectCases('rc88-full-asm-'+part)){
   for(const [p,modules] of profiles.entries()){
    const base=modeledBaseline(modules),version='17.5.1.6',build='0.0.25';
    const query={modules,version,build,baselineSha256:hash(base),proposalSha256:sha256};
    const ref=matrixLookup(query);
    const [,native,...codes]=observation.reports[p][index];
    assert.equal(ref.native,native);
    const timing=['probes','cadence'].includes(part)&&native==='MONITOR_WARNING';
    assert.equal(ref.exact,!timing);
    assert.equal(ref.eligible,false);
    if(['edge','private','bindings','health','probes','cadence','sni','tlsstack','tlsfix','hostnames','tlsparent','tlssequence','h2','h2mode','h2router','h2extra','fastpath','fpcontrol','gateways','gatewaycustom','vsix','vsixcustom','adminflags','statuswords','fireports','firefix','methods','methodguard','methodmore','failover','failmore','cookieprofile','cookielimits','httpoptions','httpchains','httpproxy','httpmore','cookiemore','sourcemask','sourcemore','iroutes','iroutecustom','dnswaf','dnswafcustom','limits','ceilings'].includes(part)){
     assert.deepEqual(ref.codes,codes);
     assert.deepEqual(ref.peerCodes,observation.reports[1-p][index].slice(2));
    }
    if(part==='triples'){
     assert.deepEqual(ref.codes,codes);
     assert.equal(ref.native==='ACCEPTED',index%2===0);
     assert.equal(ref.peerCodes.join()!==codes.join(),index===21);
     if(index===21)assert.deepEqual([codes[0],ref.peerCodes[0]].sort(),['01020036','01020056']);
    }
    for(const altered of [{modules:profiles[1-p]},{build:'0.0.26'},{version:'17.5.1.5'},
      {proposalSha256:hash(change+'\n')},{baselineSha256:hash(base+'\n')}]){
     assert.equal(matrixLookup({...query,...altered}),null);
    }
    ctx.tx=null;
    await ctx.onmessage({data:{mode:1,strict:true,target:version,change,base,network:''}});
    const report=await recordedMerge(base,change,modules,version,structuredClone(ctx.tx));
    assert.equal(report.match,!timing,[part,index,p,report.message].join(' '));
    assert.equal(report.eligible,false);
    if(timing){
     assert.equal(report.timingWarning,true);
     assert.equal(report.comparison.reason,'RECORDED_WARNING');
     assert.equal(report.record,undefined);
    }else assert.equal(report.record.native,native);
    if(native!=='ACCEPTED'||ref.strict!=='PASS')assert.ok(report.blocked);
   }
  }
 }
});
test('accepted reviews have an offline explanation or rehearsal and stay blocked',async()=>{
 const result=await rehearsalAudit(false,['state','triples']);
 assert.equal(result.total,125);
 assert.equal(result.structural,95);
 assert.equal(result.counts.CURRENT_SETTING,12);
 assert.equal(result.alternatives,86);
 assert.equal(result.counts.MISSING_PRIOR,undefined);
 assert.equal(result.counts.FIRST_USE_BLOCKED,18);
 assert.equal(result.deploymentEnabled,false);
});
