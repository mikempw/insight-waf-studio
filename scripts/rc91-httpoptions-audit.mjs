import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {comparePart,predict,profiles,readObservation} from './rc91-matrix.mjs';
import {editInspector} from './rc91-edit-replay.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {httpOptionsPair} from '../public/rc91-httpoptions-builder.mjs';
import {httpoptionsExamples} from '../public/rc91-httpoptions-examples.mjs';
import {httpchainsExamples} from '../public/rc91-httpchains-examples.mjs';
import {httpproxyExamples} from '../public/rc91-httpproxy-examples.mjs';
import {httpmoreExamples} from '../public/rc91-httpmore-examples.mjs';
import {structuralCandidate,rehearseStructure} from '../public/rc91-structural-inverse.mjs';

const cases={httpoptions:httpoptionsExamples,httpchains:httpchainsExamples,httpproxy:httpproxyExamples,httpmore:httpmoreExamples};
const pins={
 'httpoptions-plan':'05f7ec0418f9120254384279e57d58d6d6993fcae2f05c50973d470cc3c9693b',
 'httpchains-plan':'0934318257bd039b0045307f06b0e4cfbff43773feec5afe3947301b7217c282',
 'httpproxy-plan':'2b3b719311a07d2f3dffdb2c2db4150afff6f8e513ac3dd8b334ac4610712167',
 'httpmore-plan':'0543a9cef908f0ff4d963e81cc7537bdb6f8ae7b4686a0a6825360b5bfdee6f0',
 'httpmore-candidate':'74806cf0805c54f26883f0840d42c5e9584e726b99ee6a04ea706e7f2ca2537d',
};
function frozen(name){
 const raw=readFileSync('test/rc91-'+name+'.json','utf8').replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(raw).digest('hex'),pins[name]);
 const {profiles:input,results}=JSON.parse(raw);
 assert.deepEqual(input,profiles);
 assert.equal(results.length,1);
 return results[0];
}
export async function auditHttpOptions(native=false){
 const {inspect,target}=editInspector(native,'merge');
 const current=await predict(Object.keys(cases),native);
 const report={},references=new Map(),receipts={};
 for(const [part,make] of Object.entries(cases)){
  receipts[part]=await readObservation(part);
  for(const [index,row] of make().entries()){
   assert.ok(!references.has(row.text),row.id);
   references.set(row.text,{part,index,row});
  }
 }
 for(const plan of current.results){
  const {part}=plan,rows=cases[part]();
  const receipt=receipts[part];
  assert.deepEqual(receipt.reports[0],receipt.reports[1]);
  assert.equal(receipt.reports[0].length,rows.length);
  const prior=frozen(part+'-plan');
  const baseline=comparePart(prior,receipt);
  const score=comparePart(plan,receipt);
  assert.deepEqual([score.disagreements,score.strictConflicts,score.unknown],[[],[],[]]);
  const stats=report[part]={counts:score.counts,originalErrors:baseline.disagreements.length,
   originalFalsePasses:baseline.strictConflicts.length,originalUnknown:baseline.unknown.length,
   originalBlockedAccepts:0,strictRejected:0,reviewRejected:0,modeled:0,structural:0,alternatives:0,omissions:0,premature:0,configured:0};
  if(part==='httpmore'){
   const saved=frozen('httpmore-candidate');
   const blind=comparePart(saved,receipt);
   assert.deepEqual([blind.disagreements,blind.strictConflicts,blind.unknown],[[],[],[]]);
   assert.deepEqual(saved,plan);
  }
  for(const [side,modules] of profiles.entries()){
   const base=modeledBaseline(modules);
   const results=receipt.reports[side];
   for(const [i,{id,text,group,mode}] of rows.entries()){
    const tx=await inspect(base,text);
    const ref=await recordedMerge(base,text,modules,target,tx);
    assert.ok(ref.match&&!ref.eligible,id);
    const status=results[i][1];
    assert.equal(ref.record.native,status,id);
    if(status==='ACCEPTED'&&prior.rows[side].strict[i]==='F')stats.originalBlockedAccepts++;
    const [reason,replacement]=httpOptionsPair(text)??[];
    const flow=JSON.stringify({source:'203.0.113.11',destination:part==='httpmore'?'198.51.100.149':'198.51.100.99',
     protocol:'tcp',port:group==='http'?80:443,hostname:'shop.example.invalid',uri:'/shop'});
    const trace=(await inspect(base,text,undefined,flow)).flow.after?.http_options;
    if(trace?.status==='CONFIGURED'){
     assert.equal(status,'ACCEPTED',id);
     assert.equal(trace.client_ssl,group!=='http',id);
     assert.equal(trace.profile,part==='httpmore'?'/Common/stick91_shop_front':'/Common/stick91_front',id);
     for(const field of ['native_verified','traffic_verified','headers_verified'])assert.equal(trace[field],false,id);
     stats.configured++;
    }
    const linked=part==='httpproxy'&&status==='ACCEPTED';
    const removable=part==='httpproxy'&&([0,3,6,9].includes(i)||
     (modules==='asm,ltm'?[12,15]:[18,21]).includes(i));
    if(part==='httpproxy'){
     // The VEs validated these declarations only. Neither a referenced but
     // absent resolver nor an unused declaration satisfies the proxy.
     assert.deepEqual(results[i],id.endsWith('-linked')?[0,'ACCEPTED']:[1,'MCPD_REJECTED','010717e8'],id);
     assert.equal(modules,receipt.profiles[side].modules);
     assert.ok(receipt.validationOnly&&receipt.unchanged&&!receipt.rollbackVerified);
     assert.ok(ref.blocked&&!ref.comparison.eligible&&!ref.comparison.deploymentEnabled,id);
     assert.equal(tx.change_report.decision,'BLOCK',id);
     if(linked){
      assert.equal(removable,['http','https'].includes(group)||
       group==='waf'&&modules==='asm,ltm'||group==='access'&&modules==='apm,ltm',id);
      assert.equal(tx.status,removable?'PASS':'REVIEW',id);
      assert.equal(ref.comparison.reason,removable?'RISK_BLOCK':'STRICT_REVIEW',id);
      assert.equal(trace?.status,'UNRESOLVED',id);
      for(const field of ['native_verified','traffic_verified','headers_verified'])assert.equal(trace[field],false,id);
      if(removable){
       assert.equal(tx.changes.length,['http','https'].includes(group)?6:8,id);
       assert.ok(tx.changes.every(change=>change.action==='create'),id);
       const hazards=tx.change_report.factors.filter(f=>f.points===80);
       assert.deepEqual(hazards.map(f=>f.code),['HTTP_OPTIONS_PROXY'],id);
       const caveat=group==='access'?'authentication':group==='waf'?'WAF enforcement':'header handling';
       assert.ok(hazards[0].reason.includes(caveat)&&hazards[0].reason.includes('resolver is empty'),id);
       assert.ok(tx.generated_rollback.matches_baseline&&!tx.generated_rollback.native_verified,id);
      }else{
       const issues=new Set(tx.findings.map(f=>f.code));
       if(group!=='access')assert.ok(issues.has('WAF_ATTACHMENT_SCOPE'),id);
       if(group!=='waf')assert.ok(issues.has('ACCESS_PROFILE_REVIEW'),id);
       assert.ok(issues.has('ROLLBACK_REQUIRED'),id);
      }
     }else assert.equal(tx.status,'FAIL',id);
    }
    if(status!=='ACCEPTED'){
     assert.ok(ref.blocked&&tx.status!=='PASS'&&!tx.rollback_gate.verified,id);
     // Exact alternative may add a resolver while keeping the proxy type.
     const alt=references.get(replacement);
     assert.ok(reason&&alt&&replacement!==text,id);
     assert.equal(alt.row.group,group,id);
     assert.equal(alt.row.mode,mode,id);
     assert.equal(receipts[alt.part].reports[side][alt.index][1],'ACCEPTED',id);
     if(id.endsWith('-explicit')||part==='httpproxy'){
      assert.equal(alt.part,'httpproxy',id);
      assert.equal(alt.row.key,'linked',id);
      assert.equal(alt.row.id,id.replace(/-(absent|unused)$/,'')+'-linked',id);
     }
     stats[tx.status==='FAIL'?'strictRejected':'reviewRejected']++;
     stats.alternatives++;
     continue;
    }
    assert.ok(!replacement,id);
    const modeled=tx.status==='PASS';
    if(part==='httpoptions'&&[12,35,46,47].includes(i%48)){
     const expected=i%48===46?'HTTP_OPTIONS_PARENT':i%48===47?'HTTP_OPTIONS_TRANSPORT':'HTTP_OPTIONS_PROXY';
     assert.ok(modeled&&ref.blocked,id);
     assert.equal(tx.change_report.decision,'BLOCK',id);
     assert.equal(tx.change_report.factors[0].code,expected,id);
     assert.equal(trace?.status,'UNRESOLVED',id);
    }
    if(part==='httpchains'&&(group==='access'||group==='combined')){
     assert.equal(modeled,modules==='apm,ltm'&&group==='access',id);
     assert.ok(ref.blocked&&!ref.eligible,id);
     assert.equal(tx.change_report.decision,'BLOCK',id);
     if(modeled)assert.ok(tx.change_report.factors.some(f=>f.code==='ACCESS_PROFILE_REVIEW'&&f.points===80),id);
     else assert.ok(tx.findings.some(f=>f.code==='ACCESS_PROFILE_REVIEW'),id);
    }
    if(part==='httpchains'&&group==='waf'){
     assert.equal(modeled,modules==='asm,ltm',id);
     assert.equal(tx.change_report.decision,modeled?'REVIEW':'BLOCK',id);
     if(!modeled)assert.ok(tx.findings.some(f=>f.code==='WAF_ATTACHMENT_SCOPE'),id);
    }
    assert.equal(tx.rollback_gate.verified,modeled,id);
    const undo=modeled?tx.generated_rollback.script:await structuralCandidate({base,change:text,modules,tx});
    assert.ok(undo,id);
    if(!modeled){
     const rehearsal=await rehearseStructure({base,change:text,modules,tx},req=>
      inspect(base,text,req.target.split('\n').slice(1).join('\n')||undefined));
     assert.equal(rehearsal?.outcome,'STRUCTURAL_ONLY',id);
     assert.ok(rehearsal.blocked&&!rehearsal.rollbackVerified,id);
    }
    const lines=undo.replace(/\n$/,'').split('\n');
    assert.deepEqual(lines.toSorted(),text.trimEnd().split('\n').map(line=>'delete '+line.split(' {')[0]).sort(),id);
    if(linked){
     const listener=lines.indexOf('delete ltm virtual /Common/stick91_service');
     const profile=lines.indexOf('delete ltm profile http /Common/stick91_front');
     const resolver=lines.indexOf('delete net dns-resolver /Common/stick91_resolver');
     assert.ok(listener>=0&&listener<profile&&profile<resolver,id);
     if(removable&&(group==='access'||group==='waf')){
      const [consumer,provider]=group==='waf'?
       ['ltm policy /Common/stick91_enforce','asm policy /Common/stick91_guard']:
       ['apm profile access /Common/stick91_access','apm policy access-policy /Common/stick91_ap'];
      const a=lines.indexOf('delete '+consumer),b=lines.indexOf('delete '+provider);
      assert.ok(listener<a&&a<b,id);
      const bad=lines.toSpliced(b,1);
      bad.splice(a,0,lines[b]);
      const early=await inspect(base,text,bad.join('\n'));
      assert.equal(early.status,'FAIL',id);
      assert.equal(early.rollback_gate.verified,false,id);
      assert.equal(early.manual_rollback.steps[a].status,'FAILED',id);
      stats.premature++;
     }
    }
    const restored=await inspect(base,text,undo);
    if(linked){
     assert.equal(restored.change_report.decision,'BLOCK',id);
     assert.deepEqual(restored.manual_rollback.residual_objects,[],id);
     if(removable){
      assert.deepEqual(restored.change_report.factors.filter(f=>f.points===80),
       tx.change_report.factors.filter(f=>f.points===80),id);
      // A fully restored configuration does not establish how an empty
      // resolver and protected proxy would handle an actual request.
      const traced=await inspect(base,text,undo,flow);
      const protectedProxy=group==='waf'||group==='access';
      assert.equal(traced.status,protectedProxy?'REVIEW':'PASS',id);
      assert.equal(traced.findings.some(f=>f.code==='FLOW_REVIEW'),protectedProxy,id);
      assert.equal(traced.change_report.decision,'BLOCK',id);
      assert.ok(traced.rollback_gate.verified&&traced.manual_rollback.matches_baseline,id);
      assert.equal(traced.flow.review,true,id);
      assert.equal(traced.flow.rollback.matches_modeled_path,true,id);
      assert.equal(traced.flow.before.outcome,'NO_MATCH',id);
      assert.equal(traced.flow.rollback.trace.outcome,'NO_MATCH',id);
      assert.deepEqual(traced.flow.after.http_options,trace,id);
      assert.equal(trace.proxy_type,null,id);
     }
    }
    assert.equal(restored.manual_rollback.matches_baseline,true,id);
    assert.equal(restored.rollback_gate.verified,modeled,id);
    assert.equal(restored.status,modeled?'PASS':'REVIEW',id);
    stats[modeled?'modeled':'structural']++;
    for(const [j,line] of lines.entries()){
     const rest=lines.filter((_,k)=>k!==j);
     const partial=await inspect(base,text,rest.join('\n'));
     assert.ok(!partial.rollback_gate.verified&&!partial.manual_rollback.matches_baseline,id);
     if(linked&&line.startsWith('delete net dns-resolver ')){
      assert.equal(partial.status,'FAIL',id);
      assert.deepEqual(partial.manual_rollback.residual_objects,[line.slice(7)],id);
     }
     stats.omissions++;
     // A listener must be removed before any of its direct dependencies.
     if(!line.startsWith('delete net dns-resolver ')&&!text.split('ltm virtual ').at(-1).includes(line.split(' ').at(-1)+' '))continue;
     if(line.startsWith('delete ltm virtual '))continue;
     const early=await inspect(base,text,[line,...rest].join('\n'));
     assert.ok(!early.rollback_gate.verified&&!early.manual_rollback.matches_baseline,id);
     if(linked&&line.startsWith('delete net dns-resolver ')){
      assert.equal(early.status,'FAIL',id);
      assert.equal(early.manual_rollback.steps[0].status,'FAILED',id);
      assert.equal(early.manual_rollback.steps[0].object,line.slice(7),id);
     }
     stats.premature++;
    }
   }
  }
 }
 return report;
}
if(import.meta.main)console.log(JSON.stringify(await auditHttpOptions(process.argv.includes('--native')),null,2));
