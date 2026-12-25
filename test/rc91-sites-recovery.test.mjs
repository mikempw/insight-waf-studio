// VE evidence covers forward verification only. Every removal below is a
// synthetic structural rehearsal with the real strict and deployment holds.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {dnswafExamples} from '../public/rc91-dnswaf-examples.mjs';
import {dnswafcustomExamples} from '../public/rc91-dnswafcustom-examples.mjs';
import {iroutesExamples} from '../public/rc91-iroutes-examples.mjs';
import {iroutecustomExamples} from './rc91-iroutecustom-examples.mjs';
import {sitesExamples} from '../public/rc91-sites-examples.mjs';
import {privateExamples} from '../public/rc91-private-examples.mjs';
import {bindingsExamples} from '../public/rc91-bindings-examples.mjs';
import {edgeExamples} from '../public/rc91-edge-examples.mjs';
import {queriesExamples} from '../public/rc91-queries-examples.mjs';
import {failoverExamples} from '../public/rc91-failover-examples.mjs';
import {adjustedExample} from '../public/rc91-remedies.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {acceptedReview} from '../public/rc88-accepted-review.mjs';
import {rehearseStructure,structuralCandidate} from '../public/rc91-structural-inverse.mjs';
import {profiles,readObservation} from '../scripts/rc91-matrix.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const ctx={atob,TextEncoder,TextDecoder,postMessage:r=>ctx.tx=structuredClone(r)};
runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),ctx);
const examples=sitesExamples();
const version='17.5.1.6',build='0.0.25';
async function inspect(data,modeled=false,serviceCode=null){
 ctx.tx=null;
 await ctx.onmessage({data});
 const tx=ctx.tx;
 assert.ok(tx&&!tx.error,tx?.error);
 assert.equal(tx.strict,true);
 assert.equal(tx.native_verified,false);
 assert.notEqual(tx.applied,true);
 assert.equal(tx.rollback_gate.verified,modeled);
 const untestedListener=data.change.includes('ltm virtual ');
 const listener=data.change.split('\n').find(line=>line.startsWith('ltm virtual '));
 const risk=serviceCode||modeled&&data.change.includes('ltm rule ')&&listener&&(
  !listener.includes(' rules {')?'IRULE_DETACHED':
  / rules \{ (\S+) \1 \}/.test(listener)?'DUPLICATE_REF':
  listener.includes('/Common/fastL4 { } /Common/http { }')?'FASTL4_CONFLICT':
  /\/Common\/(udp|fastL4) \{/.test(listener)?'IRULE_TRANSPORT':
  data.change.includes(' if { ')&&!listener.includes(' pool ')?'IRULE_FALLBACK':null);
 if(serviceCode){
  assert.deepEqual(tx.change_report.factors.filter(f=>f.points>=80&&f.code!=='ROLLBACK_BLOCKED')
   .map(f=>[f.code,f.points]),[[serviceCode,80]]);
 }else if(risk)assert.equal(tx.change_report.factors[0].code,risk);
 assert.equal(tx.change_report.decision,modeled&&!risk?(untestedListener?'REVIEW':'READY_FOR_REVIEW'):'BLOCK');
 if(modeled)assert.equal(tx.status,'PASS');
 return tx;
}
async function fixture(change,modules=profiles[0],modeled=false){
 const base=modeledBaseline(modules);
 const tx=await inspect({mode:1,target:version,base,change,network:'',strict:true},modeled);
 return {modules,base,change,version,build,tx};
}
async function replay({base,change},lines,modeled=false){
 const undo=lines.join('\n');
 const tx=await inspect({mode:9,target:version+'\n'+undo,base,change,network:'',strict:true},modeled);
 assert.equal(tx.change_report.sha256.rollback,hash(undo));
 return tx;
}
function blocked(proof){
 assert.ok(Object.isFrozen(proof)&&proof.blocked&&proof.structuralMatch);
 assert.equal(proof.alternative,null);
 for(const flag of ['eligible','deploymentEnabled','nativeVerified','rollbackVerified'])assert.equal(proof[flag],false);
}
function ordered(undo,tx){
 const lines=undo.split('\n');
 assert.deepEqual(lines.toSorted(),tx.changes.map(c=>'delete '+c.object).toSorted());
 const positions=kind=>lines.flatMap((line,i)=>line.startsWith('delete '+kind+' ')?[i]:[]);
 const before=(consumer,dependency)=>{
  const left=positions(consumer),right=positions(dependency);
  assert.ok(left.length&&right.length&&Math.max(...left)<Math.min(...right),consumer+' before '+dependency);
 };
 if(!positions('ltm rule').length||lines.some(s=>s.startsWith('delete gtm '))){
  before('gtm wideip a','gtm pool a');
  before('gtm pool a','gtm server');
  before('gtm server','gtm datacenter');
  before('gtm server','gtm monitor tcp');
 }
 if(positions('ltm pool').length){
  before('ltm virtual','ltm pool');
  before('ltm pool','ltm node');
 }
 if(positions('ltm rule').length){
  before('ltm virtual','ltm rule');
  before('ltm rule','ltm pool');
 }
 if(positions('ltm profile dns').length)before('ltm virtual','ltm profile dns');
 if(positions('security firewall policy').length)before('ltm virtual','security firewall policy');
 if(positions('asm policy').length){
  before('ltm virtual','ltm policy');
  before('ltm policy','asm policy');
 }
 return lines;
}

function modeledRule(part,{group,key}){
 if(!['iroutes','iroutecustom'].includes(part))return false;
 return ['standard','https','explicit-http','same-pool'].includes(key)||
  group==='client'&&['no-http','tls-no-http','fast','udp'].includes(key)||
  ['no-default','detached','detached-tcp','fast-http','duplicate'].includes(key);
}
const provisioned=(modules,group)=>
 [...new Set([...modules.split(','),'gtm',...(group==='waf'?['asm']:[])])].sort().join(',');
function siteProfile(part,{id,group},modules){
 if(!(part==='sites'&&['standard','braced','prober','west-first','reverse-members'].includes(id.slice(group.length+1))
   ||part==='sites'&&id==='dns-mismatch-address'
   ||part==='queries'&&['query-both','query-builtins'].includes(id.slice(group.length+1))))return null;
 return provisioned(modules,group);
}

async function profileExercise(data,profile){
 const base=modeledBaseline(profile);
 assert.notEqual(base,data.base);
 const alternate=await fixture(data.change,profile,true);
 const script=alternate.tx.generated_rollback.script;
 const lines=ordered(script.trimEnd(),alternate.tx);
 const review=await acceptedReview(data,request=>{
  if(request.base===data.base)return inspect(request);
  assert.equal(request.base,base);
  assert.equal(request.change,data.change);
  return inspect(request,request.mode===1||request.target===version+'\n'+script);
 });
 assert.equal(review?.kind,'OTHER_PROFILE');
 assert.ok(review.blocked&&review.structuralMatch&&!review.eligible&&!review.rollbackVerified&&!review.deploymentEnabled);
 const alt=review.alternative;
 assert.equal(alt.modules,profile);
 assert.equal(alt.base,base);
 assert.equal(alt.change,data.change);
 assert.equal(alt.undo,script);
 assert.ok(alt.strict&&alt.negativeControlRejected&&alt.blocked&&!alt.eligible&&!alt.deploymentEnabled&&!alt.rollbackVerified);
 assert.equal(alt.recordedAlternativeAt,null);
 const original=await replay(data,lines);
 assert.equal(original.status,'REVIEW');
 assert.equal(original.manual_rollback.matches_baseline,true);
 for(const i of lines.keys()){
  const missing=await replay(alternate,lines.toSpliced(i,1));
  assert.equal(missing.status,'FAIL');
  assert.equal(missing.manual_rollback.matches_baseline,false);
 }
}
// Separate nominal GTM inventory only. Neither recorded VE profile contained
// these provisioning entries. Do not offer a script for the selected inventory.
const siteRisks={
 'round-robin':'DNS_SITE_METHOD','failover-round-robin':'DNS_SITE_METHOD',
 'late-dc':'DNS_SITE_ORDER','late-monitor':'DNS_SITE_ORDER','late-servers':'DNS_SITE_ORDER',
 'late-pool':'DNS_SITE_ORDER','query-late':'DNS_SITE_ORDER',
 'query-udp':'DNS_QUERY_TRANSPORT','query-tcp':'DNS_QUERY_TRANSPORT','query-alternate':'DNS_QUERY_TRANSPORT'
};
async function riskExercise(data,{id,group},code=siteRisks[id.slice(group.length+1)]){
 const profile=provisioned(data.modules,group),base=modeledBaseline(profile);
 assert.notEqual(base,data.base,id);
 assert.equal(data.tx.status,'REVIEW',id);
 assert.equal(data.tx.rollback_gate.verified,false,id);
 assert.equal(data.tx.change_report.decision,'BLOCK',id);
 const runs=[];
 let script;
 const proof=await acceptedReview(data,async request=>{
  if(request.base===data.base)return inspect(request);
  assert.equal(request.base,base,id);
  assert.equal(request.change,data.change,id);
  const success=request.mode===1||request.target===version+'\n'+script;
  const tx=await inspect(request,success,code);
  if(request.mode===1)script=tx.generated_rollback.script;
  runs.push({target:request.target,tx});
  return tx;
 });
 assert.equal(proof?.kind,'STRUCTURAL_ONLY',id);
 blocked(proof);
 const inv=proof.inventory;
 assert.ok(inv&&Object.isFrozen(inv)&&inv.blocked&&inv.modeledRestoration&&inv.negativeControlRejected,id);
 assert.ok(!('undo' in inv)&&!('script' in inv),id);
 for(const flag of ['eligible','deploymentEnabled','nativeVerified','rollbackVerified'])assert.equal(inv[flag],false,id);
 assert.equal(inv.modules,profile,id);
 assert.equal(inv.base,base,id);
 assert.equal(inv.baselineSha256,hash(base),id);
 assert.equal(inv.proposalSha256,hash(data.change),id);
 assert.equal(inv.serviceCode,code,id);
 const [generated,full,...controls]=runs;
 assert.equal(inv.serviceReason,generated.tx.change_report.factors.find(f=>f.code===code).reason,id);
 assert.ok(proof.message.includes(inv.serviceReason),id);
 const lines=ordered(script.trimEnd(),generated.tx);
 assert.equal(full.target,version+'\n'+script,id);
 assert.equal(full.tx.change_report.sha256.rollback,hash(script),id);
 assert.ok(full.tx.manual_rollback.matches_baseline&&!generated.tx.generated_rollback.native_verified,id);
 assert.equal(inv.omissions,lines.length,id);
 assert.equal(controls.length,lines.length+1,id);
 for(const [i,{tx,target}] of controls.entries()){
  const wrong=i===lines.length;
  const commands=wrong?lines.with(0,lines[0]+'_absent'):lines.toSpliced(i,1);
  assert.equal(target,version+'\n'+commands.join('\n')+'\n',id);
  assert.equal(tx.status,'FAIL',id);
  assert.equal(tx.manual_rollback.matches_baseline,false,id);
  assert.ok(tx.manual_rollback.residual_objects.includes(lines[wrong?0:i].slice(7)),id);
 }
 const original=await replay(data,lines);
 assert.equal(original.status,'REVIEW',id);
 assert.equal(original.manual_rollback.matches_baseline,true,id);
 assert.equal(original.rollback_gate.verified,false,id);
}
async function catalog(part,rows,expected,expectedOmissions){
 const evidence=await readObservation(part);
 assert.equal(evidence.inputs,hash(JSON.stringify(rows.map(r=>hash(r.text)))));
 for(const [p,modules] of profiles.entries()){
  let accepted=0,omissions=0,conditional=0;
  for(const [i,{id,text}] of rows.entries()){
   const modeled=modeledRule(part,rows[i]);
   const data=await fixture(text,modules,modeled);
   const undo=await structuralCandidate(data);
   if(evidence.reports[p][i][1]!=='ACCEPTED'){
    assert.equal(undo,null,id);
    assert.equal(await rehearseStructure(data,inspect),null,id);
    continue;
   }
   accepted++;
   let lines;
   if(modeled){
    assert.equal(undo,null,id);
    const generated=data.tx.generated_rollback;
    assert.equal(generated.status,'PASS');
    assert.equal(generated.matches_baseline,true);
    assert.equal(generated.native_verified,false);
    lines=ordered(generated.script.trimEnd(),data.tx);
    const manual=await replay(data,lines,true);
    assert.equal(manual.manual_rollback.matches_baseline,true);
    assert.equal(await acceptedReview(data,inspect),null,id);
   }else{
    assert.equal(data.tx.status,'REVIEW',id);
    assert.ok(undo,id);
    lines=ordered(undo,data.tx);
    const proof=await rehearseStructure(data,inspect);
    assert.equal(proof?.outcome,'STRUCTURAL_ONLY',id);
    blocked(proof);
    assert.equal(proof.inverse,hash(undo));
    assert.equal(proof.negativeControls,1);
    const other=siteProfile(part,rows[i],modules);
    // Match the complete ordered web graph on a fresh inventory only.
    const publication=part==='dnswaf'||part==='dnswafcustom';
    const {key,group}=rows[i];
    if(publication&&(['standard','west-first'].includes(key)||key==='different-host'&&group!=='host')){
     await riskExercise(data,{id,group:'waf'},'DNS_WAF_SITE');
     conditional++;
    }else if(other)await profileExercise(data,other);
    else if(['sites','queries'].includes(part)&&siteRisks[id.slice(rows[i].group.length+1)]){
     await riskExercise(data,rows[i]);
     conditional++;
    }else if(['edge','private','bindings'].includes(part)){
     const separate=modeledBaseline(p?'afm,apm,asm,gtm,ltm':'afm,asm,gtm,ltm');
     const review=await acceptedReview(data,async request=>{
      if(request.base===data.base)return inspect(request);
      assert.equal(request.base,separate);
      ctx.tx=null;
      await ctx.onmessage({data:request});
      const tx=ctx.tx;
      assert.equal(tx.strict,true);
      assert.equal(tx.native_verified,false);
      assert.equal(tx.change_report.decision,'BLOCK');
      if(tx.status==='PASS'){
       for(const code of ['AFM_ATTACHMENT_REVIEW','DNS_FIREWALL_SITE']){
        assert.deepEqual(tx.change_report.factors.filter(f=>f.code===code).map(f=>f.points),[80]);
       }
      }else assert.equal(tx.rollback_gate.verified,false);
      return tx;
     });
     assert.equal(review?.kind,'STRUCTURAL_ONLY',id);
     blocked(review);
     const missing=part==='edge'?i>=72:part==='bindings'&&[2,3,4,6,7,9,11,13,18,19,20,24,25,26,30,31,32].includes(i);
     if(missing)assert.equal(review.inventory,undefined,id);
     else{
      assert.equal(review.inventory.base,separate);
      assert.equal(review.inventory.omissions,16);
      assert.equal(review.inventory.deploymentEnabled,false);
      conditional++;
     }
    }else{
     const review=await acceptedReview(data,inspect);
     assert.equal(review?.kind,'STRUCTURAL_ONLY',id);
     blocked(review);
     assert.equal(review.inventory,undefined,id);
    }
   }
   for(const [j,omitted] of lines.entries()){
    const bad=await replay(data,lines.toSpliced(j,1));
    assert.equal(bad.status,'FAIL',id);
    assert.equal(bad.manual_rollback.matches_baseline,false);
    assert.ok(bad.manual_rollback.residual_objects.includes(omitted.slice(7)),omitted);
    assert.ok(bad.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'),id);
    omissions++;
   }
  }
  assert.equal(conditional,({sites:15,queries:12,dnswaf:8,dnswafcustom:5,edge:36,private:27,bindings:5})[part]??0,modules);
  assert.equal(accepted,expected,modules);
  assert.equal(omissions,expectedOmissions,modules);
 }
}

test('round-robin prober services keep a deployment block after synthetic GTM removal',async()=>{
 const rows=failoverExamples(),evidence=await readObservation('failover');
 assert.equal(evidence.inputs,hash(JSON.stringify(rows.map(r=>hash(r.text)))));
 for(const [p,modules] of profiles.entries())for(const i of [10,32,54]){
  const row=rows[i];
  assert.equal(row.id,row.group+'-failover-round-robin');
  assert.deepEqual(evidence.reports[p][i],[0,'ACCEPTED']);
  await riskExercise(await fixture(row.text,modules),row);
 }
});

test('DNS listeners on port 53 never suggest changing the published service or VIP on port 443',async()=>{
 const rows=failoverExamples(),evidence=await readObservation('failover');
 assert.equal(evidence.inputs,hash(JSON.stringify(rows.map(r=>hash(r.text)))));
 for(const id of ['dns-failover-mismatch-port','ltm-failover-alternate-port','waf-failover-alternate-port']){
  const index=rows.findIndex(row=>row.id===id),{text}=rows[index];
  assert.match(text,/:443 /);
  assert.equal(adjustedExample(text),null);
  for(const [p,modules] of profiles.entries()){
   assert.equal(evidence.reports[p][index][1],'ACCEPTED');
   const data=await fixture(text,modules);
   const review=await acceptedReview(data,inspect);
   assert.equal(review?.kind,'STRUCTURAL_ONLY',id);
   blocked(review);
  }
 }
});

test('every accepted iRule declaration needs its complete inverse',
 ()=>catalog('iroutes',iroutesExamples(),40,240));

test('changed iRule configurations still require complete recovery',
 ()=>catalog('iroutecustom',iroutecustomExamples(),13,78));

test('each iRule service dependency must outlive its consumer',async()=>{
 let checks=0;
 for(const [part,examples] of [['iroutes',iroutesExamples()],['iroutecustom',iroutecustomExamples()]]){
  const evidence=await readObservation(part);
  for(const [i,{id,text,key}] of examples.entries()){
   for(const [p,profile] of profiles.entries()){
    if(evidence.reports[p][i][1]!=='ACCEPTED')continue;
    const modeled=modeledRule(part,examples[i]);
    const data=await fixture(text,profile,modeled);
    const lines=ordered(modeled?data.tx.generated_rollback.script.trimEnd():await structuralCandidate(data),data.tx);
    const [vip,rule]=lines;
    const [node1,main,node2,shop]=text.split('\n').slice(0,4).map(s=>'delete '+s.split(' {')[0]);
    assert.equal(lines.length,6);
    // The default pool can mask another consumer. When checking the rule,
    // remove the listener first so the rule is the only remaining consumer.
    const edges=[[main,node1],[shop,node2],[rule,key==='same-pool'?main:shop]];
    if(!key.startsWith('detached'))edges.push([vip,rule]);
    if(key!=='no-default')edges.push([vip,main]);
    for(const [consumer,dependency] of edges){
     const index=lines.indexOf(consumer);
     const bad=lines.filter(s=>s!==dependency).toSpliced(index,0,dependency);
     const tx=await replay(data,bad);
     assert.equal(tx.status,'FAIL',id+' '+dependency+' before '+consumer);
     assert.equal(tx.manual_rollback.matches_baseline,false);
     assert.equal(tx.manual_rollback.steps[index].status,'FAILED');
     checks++;
    }
    if(key==='standard')for(const changed of [text+' ',text.replace('when ','when  ')]){
     const extraSpace=changed.endsWith(' ');
     assert.equal(await structuralCandidate(await fixture(changed,profile,extraSpace)),null);
    }
   }
  }
 }
 assert.equal(checks,498);
});

test('only exact accepted sites can rehearse and each omitted removal leaves the rollback blocked',
 ()=>catalog('sites',examples,48,467));

test('recorded site and query listener declarations never gain strict recovery from a structural match',
 ()=>catalog('queries',queriesExamples(),21,257));

test('all paired DNS and WAF acceptances need every inverse and retain their holds',
 ()=>catalog('dnswaf',dnswafExamples(),39,676));

test('renamed DNS and WAF cases preserve the same structural constraints',
 ()=>catalog('dnswafcustom',dnswafcustomExamples(),12,208));

test('do not delete a selected pool before its policy or release published dependencies early',async()=>{
 for(const examples of [dnswafExamples(),dnswafcustomExamples()]){
  for(const {text,id} of examples.filter(r=>r.key==='standard')){
   const data=await fixture(text);
   const lines=ordered(await structuralCandidate(data),data.tx);
   for(const kind of [/^delete ltm pool .*_shop$/,/^delete gtm pool a /,/^delete gtm monitor tcp /,/^delete gtm datacenter /]){
    const early=lines.find(s=>kind.test(s));
    assert.ok(early,id);
    const bad=await replay(data,[early,...lines.filter(s=>s!==early)]);
    assert.equal(bad.status,'FAIL',id+' '+early);
    assert.equal(bad.manual_rollback.matches_baseline,false);
    assert.equal(bad.manual_rollback.steps[0].status,'FAILED');
   }
  }
 }
});

test('premature deletion of a DNS dependency cannot count as restoration',async()=>{
 for(const group of ['dns','ltm','waf']){
  const data=await fixture(examples.find(r=>r.id===group+'-standard').text);
  const lines=ordered(await structuralCandidate(data),data.tx);
  for(const kind of ['gtm pool a','gtm server','gtm datacenter','gtm monitor tcp']){
   const premature=lines.find(s=>s.startsWith('delete '+kind+' '));
   const tx=await replay(data,[premature,...lines.filter(s=>s!==premature)]);
   assert.equal(tx.status,'FAIL',kind);
   assert.equal(tx.manual_rollback.matches_baseline,false);
   assert.ok(tx.findings.some(f=>f.level==='FAIL'&&f.code==='DNS_SITE_DELETE_ORDER'),kind);
  }
 }
});

test('no rehearsal for unrecorded text, inventory drift or missing and reordered evidence',async()=>{
 const valid=await fixture(examples[0].text);
 for(const change of [valid.change.replaceAll('site91_','custom_'),valid.change+' ',
  valid.change.replaceAll('198.51.100.111','198.51.100.150')]){
  const external=await fixture(change);
  assert.equal(await structuralCandidate(external),null);
  let ran=false;
  assert.equal(await rehearseStructure(external,()=>{ran=true}),null);
  assert.equal(ran,false);
 }
 for(const alter of [
  x=>x.base+='gtm datacenter /Common/site91_east { }\n',
  x=>x.modules='gtm,asm,ltm',x=>x.build='0.0.26',x=>x.tx.changes.pop(),
  x=>x.tx.change_report.changes[0].action='modify',x=>x.tx.rollback_gate.verified=true
 ]){
  const data=structuredClone(valid);
  alter(data);
  assert.equal(await structuralCandidate(data),null);
 }
 const proof=await rehearseStructure(valid,async data=>{
  const tx=await inspect(data);
  tx.manual_rollback.steps.reverse();
  return tx;
 });
 assert.equal(proof,null);
});

test('edge services require every consumer to be removed before the referenced object',async()=>{
 for(const {id,text} of [...edgeExamples(),...privateExamples(),...bindingsExamples()].filter(row=>row.repair===null)){
  for(const modules of profiles){
   const data=await fixture(text,modules);
   const lines=ordered(await structuralCandidate(data),data.tx);
   const dependencies=lines.filter(line=>!/^delete (?:ltm virtual|gtm wideip a) /.test(line));
   assert.equal(dependencies.length,12);
   for(const dependency of dependencies){
    const tx=await replay(data,[dependency,...lines.filter(line=>line!==dependency)]);
    assert.equal(tx.status,'FAIL',id+' '+dependency);
    assert.equal(tx.manual_rollback.matches_baseline,false);
    assert.equal(tx.manual_rollback.steps[0].status,'FAILED');
    assert.ok(tx.manual_rollback.steps.slice(1).every(step=>step.status==='SKIPPED'));
   }
  }
 }
});

for(const [part,examples,n] of [['edge',edgeExamples,38],['private',privateExamples,27],['bindings',bindingsExamples,22]]){
 test(part+' preserves review on complete structural removal and blocks each missing delete',
  ()=>catalog(part,examples(),n,n*16));
}
