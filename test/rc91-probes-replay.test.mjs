import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {readObservation,predict,comparePart,profiles} from '../scripts/rc91-matrix.mjs';
import {transportReviewComparison} from '../public/rc91-service-comparison.mjs';
import {fastpathCases} from './rc91-fastpath-cases.mjs';
import {fpcontrolCases} from './rc91-fpcontrol-cases.mjs';
import {h2Cases} from './rc91-h2-cases.mjs';
import {h2routerCases} from './rc91-h2router-cases.mjs';
import {h2extraCases} from './rc91-h2extra-cases.mjs';
import {h2modeCases} from './rc91-h2mode-cases.mjs';
import {tlssequenceCases} from './rc91-tlssequence-cases.mjs';
import {tlsparentCases} from './rc91-tlsparent-cases.mjs';
import {hostnamesCases} from './rc91-hostnames-cases.mjs';
import {sniCases} from './rc91-sni-cases.mjs';
import {tlsstackCases} from './rc91-tlsstack-cases.mjs';
import {tlsfixCases} from './rc91-tlsfix-cases.mjs';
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
 fpcontrol:{before:[24,4,2],counts:{ACCEPTED:36,MCPD_REJECTED:100},replays:[36,120],
  cases:fpcontrolCases,missing:0,pin:'048fefcbde0f44f068da3757c51e29889fbf9b8dd1db8f842a58aae4d6fb8cbd'},
 fastpath:{before:[32,20,0],counts:{ACCEPTED:82,MCPD_REJECTED:110},replays:[82,290],
  cases:fastpathCases,missing:0,pin:'0ac50e8a07bdf26e181ec46dc066a27422a7b649df59876d7185dc11c4344a04'},
 h2extra:{before:[24,46,46],counts:{ACCEPTED:38,MCPD_REJECTED:54},replays:[38,162],
  cases:h2extraCases,missing:8,pin:'be565d66ca7825dbad27ae7c807c971984610687e7d339c0b9944c22455ce703'},
 h2router:{before:[16,20,4],counts:{MCPD_REJECTED:88,ACCEPTED:40},replays:[40,160],
  cases:h2routerCases,missing:8,pin:'32fb26d155431466872f3ae8c4153f390c0b46a0c545c92383df1fe5c27f579a'},
 h2mode:{before:[40,34,32],counts:{ACCEPTED:30,MCPD_REJECTED:50,SYNTAX_REJECTED:48},replays:[30,106],
  cases:h2modeCases,missing:0,pin:'7d18d902f1770515881fbf9ae0beac0be967bd7804d29f2c689f0b675837cfe1'},
 h2:{before:[56,96,96],counts:{MCPD_REJECTED:132,ACCEPTED:56,SYNTAX_REJECTED:40},replays:[56,212],
  cases:h2Cases,missing:4,pin:'1bc523e47670a4664b6b90297753bddab6caa2cdaef9de2d0573d73397405bf3'},
 tlssequence:{before:[40,0,0],counts:{ACCEPTED:32,MCPD_REJECTED:8},replays:[32,192],
  cases:tlssequenceCases,missing:20,pin:'1c3557255f89e6ac720b9399f524f28706899f9e67bd79d04c0d8ff249bca488'},
 tlsparent:{before:[48,0,0],counts:{ACCEPTED:34,MCPD_REJECTED:14},replays:[34,156],
  cases:tlsparentCases,missing:22,pin:'d5bedd93dd20f097886c58bcd99127b7ec447d91becdbfcac39785652a91d844'},
 hostnames:{before:[100,0,0],counts:{ACCEPTED:38,MCPD_REJECTED:66},replays:[38,180],
  cases:hostnamesCases,missing:48,pin:'b21d0d8f1393656b04d92a5d962d88e2948506acfd5f0c76cced7d234f01c7e8'},
 tlsfix:{before:[24,0,0],counts:{ACCEPTED:16,MCPD_REJECTED:48},replays:[16,232],
  cases:tlsfixCases,missing:0,pin:'e1e67de8140895bca74749dbccf9ad94d97f74be3e85dc1ee4a822adbfc29ff8'},
 tlsstack:{before:[50,0,0],counts:{ACCEPTED:18,MCPD_REJECTED:110},replays:[18,150],
  cases:tlsstackCases,missing:6,pin:'31bd9deb1ce1a67690c963ac9f36394261b6d03b123532ce600e920178863693'},
 sni:{before:[150,0,0],counts:{ACCEPTED:110,MCPD_REJECTED:82},replays:[110,620],
  cases:sniCases,missing:60,pin:'6113993a3e2e923cf8b81df92124824350263566162617bb44c3d2f47321eef0'},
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
  const [a,b]=record.reports;
  const differences=a.flatMap((entry,i)=>JSON.stringify(entry)===JSON.stringify(b[i])?[]:[[i,entry,b[i]]]);
  // Both VEs reject the dangling pool but return different diagnostics.
  assert.deepEqual(differences,part==='tlsstack'?[[7,[1,'MCPD_REJECTED','01020036'],[1,'MCPD_REJECTED','01020056']]]:[]);
  const before=JSON.parse(raw).results[0];
  for(const row of before.rows){
   // The original HTTP/2 plan has no nulls field. Four parent chains
   // passed forward checking but could not produce an automatic inverse.
   const missing=part==='h2'?[48,50,81,83]:part==='h2router'?[10,11,26,27,42,43,58,59]:
    part==='h2extra'?[19,20,21,22,42,43,44,45]:['h2mode','fastpath','fpcontrol'].includes(part)?[]:row.nulls;
   assert.equal(missing.length,expected.missing);
   assert.ok(missing.every(i=>row.forecast[i]==='?'));
   if(part.startsWith('h2'))assert.ok(missing.every(i=>row.strict[i]==='F'));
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
     assert.equal(tx.status,'REVIEW',id);
     assert.ok(tx.findings.some(f=>f.code==='MONITOR_TIMING'),id);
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
    const transportCode={
     h2mode:{23:'FASTL4_CONFLICT'},
     h2extra:{29:'UDP_SERVERSSL_REVIEW',30:'UDP_SERVERSSL_REVIEW'},
     fastpath:{13:'FASTL4_CONFLICT',30:'UDP_CLIENTSSL_REVIEW',32:'UDP_CLIENTSSL_REVIEW',
      54:'UDP_SERVERSSL_REVIEW',56:'UDP_SERVERSSL_REVIEW',78:'UDP_SERVERSSL_REVIEW',80:'UDP_SERVERSSL_REVIEW',
      31:'UDP_HTTP_REVIEW',33:'UDP_HTTP_REVIEW',35:'UDP_HTTP_REVIEW',
      55:'UDP_HTTP_REVIEW',57:'UDP_HTTP_REVIEW',59:'UDP_HTTP_REVIEW',
      79:'UDP_HTTP_REVIEW',81:'UDP_HTTP_REVIEW',83:'UDP_HTTP_REVIEW'},
     fpcontrol:{7:'FASTL4_CONFLICT',31:'UDP_CLIENTSSL_REVIEW',32:'UDP_CLIENTSSL_REVIEW',
      52:'UDP_SERVERSSL_REVIEW',53:'UDP_SERVERSSL_REVIEW'}
    }[part]?.[i];
    if(['fastpath','fpcontrol'].includes(part)||transportCode){
     const comparison=await transportReviewComparison(base,change,modules);
     assert.equal(!!comparison,!!transportCode,id);
     if(comparison){
      assert.equal(native,'ACCEPTED',id);
      assert.equal(tx.status,'PASS',id);
      assert.equal(tx.change_report.decision,'BLOCK',id);
      assert.deepEqual(Array.from(tx.change_report.factors,f=>f.code),[transportCode,'SINGLE_BACKEND','UNTESTED'],id);
      assert.equal(tx.change_report.factors[0].points,80,id);
      const shown=await recordedMerge(base,change,modules,version,tx);
      assert.ok(shown.match&&shown.blocked&&!shown.eligible,id);
      assert.equal(shown.comparison.reason,'RISK_BLOCK',id);
      assert.equal(shown.comparison.nativeVerified,false,id);
      assert.equal(comparison.deploymentEnabled,false);
      assert.equal(comparison.rollbackVerified,false);
      assert.equal(comparison.nativeVerified,false);
      assert.equal(comparison.strict,'PASS');
      const target=expected.cases().find(row=>row.text===comparison.text);
      assert.equal(target?.module.split('-')[0],id.split('-')[0],id);
      for(const report of record.reports)assert.deepEqual(report[target.index],[0,'ACCEPTED']);
      assert.equal(await transportReviewComparison(base,change+' ',modules),null);
      assert.equal(await transportReviewComparison(base+' ',change,modules),null);
     }
    }
    if(native!=='ACCEPTED'){
     const alternative=await serviceComparison(base,change,modules);
     assert.ok(alternative,id);
     let destination=record;
     let target=expected.cases().find(row=>row.text===alternative.text);
     if(part==='h2'&&!target){
      target=h2routerCases().find(row=>row.text===alternative.text);
      destination=await readObservation('h2router');
      assert.equal(target?.module.split('-')[0],id.split('-')[0].replace('h2/','h2router/'),id);
     }else if(part==='tlsstack'&&!target){
      target=tlsfixCases().find(row=>row.text===alternative.text);
      destination=await readObservation('tlsfix');
      assert.equal(target?.module.split('-')[0],id.startsWith('tlsstack/access-')?'tlsfix/classic':'tlsfix/protected',id);
     }
     else if(part==='ceilings')assert.equal(target?.module,id.replace('enabled-','disabled-'),id);
     else assert.equal(target?.module.split('-')[0],id.split('-')[0],id);
     assert.equal(alternative.sha256,target.sha256);
     assert.equal(alternative.eligible,false);
     assert.equal(alternative.deploymentEnabled,false);
     assert.equal(alternative.rollbackVerified,false);
     for(const report of destination.reports)assert.deepEqual(report[target.index],[0,'ACCEPTED']);
     assert.equal(await serviceComparison(base,change+' ',modules),null,id);
     assert.notEqual(tx.status,'PASS',id);
     assert.equal(tx.rollback_gate.verified,false,id);
     continue;
    }
    const pass=tx.status==='PASS';
    const tlsRisk={
     sni:[[44,45,57],'SNI_DUPLICATE_NAME'],
     hostnames:[[42],'SNI_DUPLICATE_NAME'],
     tlsparent:[[4,5,16,17],'SNI_DETACHED'],
     h2:[[44,77],'VERSION_SNI_GATEWAY'],
     h2router:[[31,47],'VERSION_SNI_GATEWAY'],
     h2extra:[[39,40],'VERSION_SNI_GATEWAY']
    }[part];
    if(tlsRisk?.[0].includes(i)){
     assert.equal(pass,true,id);
     assert.equal(tx.change_report.decision,'BLOCK',id);
     assert.equal(tx.change_report.factors[0].code,tlsRisk[1],id);
     assert.equal(tx.change_report.factors[0].points,80,id);
     const record=await recordedMerge(base,change,modules,version,tx);
     assert.ok(record.match&&record.blocked&&!record.eligible,id);
     assert.equal(record.comparison.nativeVerified,false,id);
    }
    if(part==='probes'&&/ (?:interval|timeout) 0 /.test(change)){
     assert.equal(native,'ACCEPTED',id);
     assert.equal(pass,true,id);
     assert.equal(tx.change_report.decision,'BLOCK',id);
     assert.ok(tx.change_report.factors.some(f=>f.code==='MONITOR_ZERO'&&f.points===80),id);
    }
    if(part==='tlsstack'&&[32,41,42,43].includes(i)){
     assert.equal(pass,modules==='asm,ltm',id);
     assert.equal(tx.change_report.decision,pass?'REVIEW':'BLOCK',id);
     if(!pass)assert.ok(tx.findings.some(f=>f.code==='WAF_ATTACHMENT_SCOPE'),id);
    }
    if(part==='tlsfix'){
     assert.equal(pass,modules==='apm,ltm'&&[0,9,10,11].includes(i),id);
     assert.equal(tx.change_report.decision,'BLOCK',id);
     if(pass)assert.ok(tx.change_report.factors.some(f=>f.code==='APM_PAIR'&&f.points===80),id);
    }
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
    if(['fastpath','fpcontrol','h2extra','h2router','h2','h2mode','tlssequence','tlsparent','hostnames','sni','tlsstack','tlsfix'].includes(part)){
     const vip=lines.findIndex(l=>l.startsWith('delete ltm virtual '));
     assert.ok(vip>=0&&pool>vip,id);
     for(const [j,line] of lines.entries()){
      if(line.startsWith('delete ltm profile '))assert.ok(j>vip,id);
      if(line.startsWith('delete ltm node '))assert.ok(j>pool,id);
      if(part==='h2extra'&&line.endsWith('_root')){
       const index=lines.indexOf(line.slice(0,-4)+'leaf');
       assert.ok(index>vip&&index<j,id);
      }
      if(part==='h2'&&line.endsWith('_parent')){
       const index=lines.indexOf(line.slice(0,-6)+'client');
       assert.ok(index>vip&&index<j,id);
      }else if(line.endsWith('_parent')||line.endsWith('/qa_tls_base')){
       const prefix=line.slice(0,line.endsWith('_parent')?-6:-4);
       for(const suffix of ['a','b']){
        const index=lines.indexOf(prefix+suffix);
        assert.ok(index>=0&&index<j,id+' '+line);
       }
      }
     }
    }else if(['limits','ceilings'].includes(part)){
     const vip=lines.findIndex(l=>l.startsWith('delete ltm virtual '));
     assert.ok(vip>=0&&pool>vip,id);
     assert.equal(lines.filter((l,i)=>i>pool&&l.startsWith('delete ltm node ')).length,3,id);
    }else assert.ok(child>pool,id);
    if(parent>=0)assert.ok(parent>child,id);
    const replay=await run(lines.join('\n'));
    assert.equal(replay.manual_rollback.matches_baseline,true,id);
    assert.equal(replay.rollback_gate.verified,pass,id);
    if(transportCode)assert.equal(replay.change_report.decision,'BLOCK',id);
    if(part==='tlsfix'&&pass){
     assert.equal(replay.change_report.decision,'BLOCK',id);
     assert.ok(replay.change_report.factors.some(f=>f.code==='APM_PAIR'&&f.points===80),id);
    }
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

test('a complete modeled inverse leaves every accepted TLS review blocked',async()=>{
 const {rehearsalAudit}=await import('../scripts/rc91-rehearsal-audit.mjs');
 const audit=await rehearsalAudit(process.env.STUDIO_MONITOR_CLI==='1',
  ['sni','tlsstack','tlsfix','hostnames','tlsparent','tlssequence']);
 // Eight per profile moved to the modeled removal checks above, with
 // independent traffic blocks. The remaining ten have no verified inverse.
 assert.equal(audit.total,20);
 assert.deepEqual(audit.counts,{STRUCTURAL_ONLY:20});
 assert.equal(audit.structural,20);
 assert.equal(audit.deploymentEnabled,false);
});

test('HTTP profile inverse coverage leaves traffic blocks independent of structural review',async()=>{
 const {rehearsalAudit}=await import('../scripts/rc91-rehearsal-audit.mjs');
 const result=await rehearsalAudit(process.env.STUDIO_MONITOR_CLI==='1',['h2','h2mode','h2router','h2extra']);
 // Six gateways and three transports per profile are checked above.
 assert.deepEqual(result.counts,{});
 assert.equal(result.total,0);
 assert.equal(result.structural,result.total);
 assert.equal(result.deploymentEnabled,false);
});

test('accepted transport stacks keep their traffic reviews after every modeled inverse',async()=>{
 const {rehearsalAudit}=await import('../scripts/rc91-rehearsal-audit.mjs');
 const result=await rehearsalAudit(process.env.STUDIO_MONITOR_CLI==='1',['fastpath','fpcontrol']);
 // All 21 traffic blocks per profile were checked against the worker above.
 assert.deepEqual(result.counts,{});
 assert.equal(result.total,0);
 assert.equal(result.structural,result.total);
 assert.equal(result.deploymentEnabled,false);
});
