import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {readObservation,predict,comparePart,profiles} from '../scripts/rc91-matrix.mjs';
import {limitsCases} from './rc91-limits-cases.mjs';
import {ceilingsCases} from './rc91-ceilings-cases.mjs';
import {probesCases} from './rc91-probes-cases.mjs';
import {cadenceCases} from './rc91-cadence-cases.mjs';
import {parseCorpus,prepareFull} from './ve-corpus.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {structuralCandidate} from '../public/rc91-structural-inverse.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';
import {serviceComparison} from '../public/rc91-service-comparison.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const read=name=>readFileSync(new URL(name,import.meta.url),'utf8').replaceAll('\r\n','\n');
const expectations={
 ceilings:{before:[64,0,0],counts:{ACCEPTED:54,MCPD_REJECTED:10},replays:[54,270],
  cases:ceilingsCases,missing:0,pin:'86d50b6dd3019b1c098dc27b26928dfd0199b0ff78a497639cb0d73a762b49ea'},
 limits:{before:[98,0,0],counts:{ACCEPTED:134,MCPD_REJECTED:2,SYNTAX_REJECTED:32,INPUT_REJECTED:26},replays:[134,670],
  cases:limitsCases,missing:0,pin:'de81aa71fa22c64d32bf8ea6194d5961c2a73055654be69c950bae7512100445'},
 probes:{before:[132,12,12],counts:{"ACCEPTED":144,"MONITOR_WARNING":24,"INPUT_REJECTED":24,"SYNTAX_REJECTED":6,"MCPD_REJECTED":18},replays:[144,876],
  cases:probesCases,missing:59,pin:'846bb91de3443fa7ba4e9f4d4aec8684786ad9e4bab7c7f07e9525673e7e3466'},
 cadence:{before:[104,6,6],counts:{"ACCEPTED":84,"MCPD_REJECTED":42,"MONITOR_WARNING":6},replays:[84,528],
  cases:cadenceCases,missing:29,pin:'84aed84a88437b3250bc3c587ee476877c941fdc6962e26dee341cd61199ab80'}
};
for(const [part,expected] of Object.entries(expectations)){
 test(part+' binds each outcome to its input and rejects unexpected warnings',async()=>{
  await prepareFull();
  assert.throws(()=>expected.cases({}));
  const rows=expected.cases();
  for(const profile of ['asm','apm']){
   const key='rc88-full-'+profile+'-'+part;
   const capture=rows.map(r=>r.sha256+' 0 ACCEPTED').join('\n')+'\nUNCHANGED\n';
   assert.equal(parseCorpus(capture,key).rows.length,rows.length);
   assert.throws(()=>parseCorpus(capture.replace('UNCHANGED',''),key));
   assert.throws(()=>parseCorpus(capture.replace(rows[0].sha256,rows[1].sha256),key));
   for(const kind of ['APM_LOG_WARNING','MONITOR_WARNING'])
    assert.throws(()=>parseCorpus(capture.replace('ACCEPTED',kind),key));
  }
 });
 test(part+' compares initial and corrected predictions with both VEs',async()=>{
  const record=await readObservation(part),raw=read('rc91-'+part+'-merge-plan.json');
  assert.equal(sha(raw),expected.pin);
  assert.deepEqual(record.reports[0],record.reports[1]);
  const before=JSON.parse(raw).results[0];
  for(const row of before.rows){
   assert.equal(row.nulls.length,expected.missing);
   assert.ok(row.nulls.every(i=>row.forecast[i]==='?'));
  }
  const prior=comparePart(before,record);
  assert.deepEqual([prior.unknown.length,prior.disagreements.length,prior.strictConflicts.length],expected.before);
  const current=(await predict([part],process.env.STUDIO_MONITOR_CLI==='1')).results[0];
  assert.deepEqual(comparePart(current,record),{
   counts:expected.counts,unknown:[],disagreements:[],strictConflicts:[]
  });
 });
 test(part+' binds the result to one profile and tests every missing rollback step',async()=>{
  const ctx={atob,TextEncoder,TextDecoder,postMessage:r=>ctx.tx=structuredClone(r)};
  runInNewContext(read('../public/offline-worker.js'),ctx);
  const record=await readObservation(part),{version,build}=record;
  let restored=0,omissions=0;
  for(const [p,modules] of profiles.entries()){
   const base=modeledBaseline(modules);
   for(const {index:i,module:id,text:change,sha256} of expected.cases()){
    const run=async undo=>{
     ctx.tx=null;
     await ctx.onmessage({data:{mode:undo?9:1,base,change,network:'',strict:true,target:version+(undo?'\n'+undo:'')}});
     const tx=ctx.tx;
     assert.equal(tx.native_verified,false,id);
     assert.equal(tx.change_report.sha256.proposal,sha256);
     assert.equal(tx.change_report.sha256.baseline,sha(base));
     if(undo)assert.equal(tx.change_report.sha256.rollback,sha(undo));
     return tx;
    };
    const tx=await run(),[,native,...codes]=record.reports[p][i];
    const query={version,build,modules,baselineSha256:sha(base),proposalSha256:sha256};
    const evidence=matrixLookup(query);
    assert.equal(evidence?.native,native,id);
    assert.deepEqual(evidence.codes,codes,id);
    assert.equal(evidence.strict,tx.status,id);
    assert.equal(evidence.eligible,false,id);
    assert.equal(matrixLookup({...query,proposalSha256:sha(change+' ')}),null);
    assert.equal(matrixLookup({...query,modules:profiles[1-p]}),null);
    if(native==='MONITOR_WARNING'){
     const warning=await recordedMerge(base,change,modules,version,tx);
     assert.equal(warning.timingWarning,true,id);
     assert.equal(warning.eligible,false);
     assert.equal(warning.match,false);
     assert.equal(warning.blocked,true);
     assert.equal(warning.comparison.nativeVerified,false);
     assert.equal(warning.comparison.decision,'WARNING');
     assert.equal(warning.comparison.rollbackVerified,false);
     const stale=await recordedMerge(base,change+' ',modules,version,tx);
     assert.equal(stale.match,false);
     assert.equal(stale.blocked,true);
     assert.equal(stale.timingWarning,undefined);
    }
    if(native!=='ACCEPTED'){
     const alternative=await serviceComparison(base,change,modules);
     assert.ok(alternative,id);
     const target=expected.cases().find(row=>row.text===alternative.text);
     if(part==='ceilings')assert.equal(target?.module,id.replace('enabled-','disabled-'),id);
     else assert.equal(target?.module.split('-')[0],id.split('-')[0],id);
     assert.equal(alternative.sha256,target.sha256);
     assert.equal(alternative.eligible,false);
     assert.equal(alternative.deploymentEnabled,false);
     assert.equal(alternative.rollbackVerified,false);
     for(const report of record.reports)assert.deepEqual(report[target.index],[0,'ACCEPTED']);
     assert.equal(await serviceComparison(base,change+' ',modules),null,id);
     assert.notEqual(tx.status,'PASS',id);
     assert.equal(tx.rollback_gate.verified,false,id);
     continue;
    }
    const pass=tx.status==='PASS';
    assert.equal(tx.rollback_gate.verified,pass,id);
    if(pass)assert.ok(await boundMergeRecovery(tx,base,change),id);
    else assert.equal(tx.status,'REVIEW',id);
    const undo=pass?tx.generated_rollback.script:await structuralCandidate({base,change,version,build,modules,tx});
    assert.ok(undo,id);
    const lines=undo.trimEnd().split('\n');
    assert.deepEqual(lines.toSorted(),tx.changes.map(c=>'delete '+c.object).toSorted(),id);
    const parent=lines.findIndex(l=>l.endsWith('_parent'));
    const child=lines.findIndex(l=>l.endsWith('_probe'));
    const pool=lines.findIndex(l=>l.startsWith('delete ltm pool '));
    if(['limits','ceilings'].includes(part)){
     const vip=lines.findIndex(l=>l.startsWith('delete ltm virtual '));
     assert.ok(vip>=0&&pool>vip,id);
     assert.equal(lines.filter((l,i)=>i>pool&&l.startsWith('delete ltm node ')).length,3,id);
    }else assert.ok(child>pool,id);
    if(parent>=0)assert.ok(parent>child,id);
    const replay=await run(lines.join('\n'));
    assert.equal(replay.manual_rollback.matches_baseline,true,id);
    assert.equal(replay.rollback_gate.verified,pass,id);
    restored++;
    for(const [j,line] of lines.entries()){
     const bad=await run(lines.toSpliced(j,1).join('\n'));
     assert.equal(bad.status,'FAIL',id+' '+line);
     assert.equal(bad.rollback_gate.verified,false,id);
     assert.equal(bad.manual_rollback.matches_baseline,false,id);
     omissions++;
    }
   }
  }
  assert.deepEqual([restored,omissions],expected.replays);
 });
}
