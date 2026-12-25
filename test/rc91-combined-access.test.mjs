// Recorded validation concerns only the two original lab inventories.
// Additional provisioning and rollback are deliberately synthetic.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {profiles,readObservation} from '../scripts/rc91-matrix.mjs';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {acceptedReview} from '../public/rc88-accepted-review.mjs';

const version='17.5.1.6',build='0.0.25',supplement='apm,asm,ltm';
const synthetic=modeledBaseline(supplement);
const digest=value=>createHash('sha256').update(value).digest('hex');
const ctx={atob,TextEncoder,TextDecoder,postMessage:r=>ctx.tx=structuredClone(r)};
runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),ctx);
async function inspect(data){
 ctx.tx=null;
 await ctx.onmessage({data});
 const tx=ctx.tx;
 assert.ok(tx&&!tx.error,tx?.error);
 assert.equal(tx.native_verified,false);
 return tx;
}
function run(base,change){
 return inspect({mode:1,strict:true,base,change,network:'',target:version});
}
function held(report){
 assert.equal(report.blocked,true);
 for(const field of ['eligible','deploymentEnabled','nativeVerified','rollbackVerified'])
  assert.equal(report[field],false);
 assert.ok(!('undo' in report));
}
const controls={
 stacks:[4,6,36,38],constraints:[8],transport:[4,6,36,38],
 contexts:[14,21,26,126,133,138],explicit:[2,18],
 persistence:[72,73,74,75,85,86,88,89,90,91,92,93,103,104,106,107],
 snat:[72,73,74,75,76,77,90,91,92,93,94,95],
 novel:[48,49,50,51,52,60,61,62,63,64],holdout:[48,49,50,60,61,62],
 repairs:[20,21,22,23,24,25,26,27,28,29,46,47,48,49,50,51,52,53],
 access:[1,21,42],
 httpchains:[28,29,30,31,32,35,42,43,44,45,46,49,56,57,58,59,60,63,70,71,72,73,74,77]
};
test('paired HTTPS access examples rehearse on an isolated APM + ASM inventory and retain the operational hold',async()=>{
 await prepareFull();
 const seen=new Set();
 let heldReports=0,originalModels=0;
 for(const [part,indices] of Object.entries(controls)){
  const rows=selectCases('rc88-full-asm-'+part);
  const receipt=await readObservation(part);
  assert.equal(receipt.inputs,digest(JSON.stringify(rows.map(row=>digest(row.text)))));
  for(const index of indices){
   const change=rows[index].text,tag=part+'/'+index;
   assert.ok(receipt.reports.every(r=>r[index][1]==='ACCEPTED'),tag);
   assert.ok(!seen.has(change),tag);
   seen.add(change);
   const combined=change.includes('asm policy ');
   const tx=await run(synthetic,change);
   assert.equal(tx.status,'PASS',tag);
   assert.equal(tx.rollback_gate.verified,true,tag);
   assert.equal(tx.change_report.decision,'BLOCK');
   const factor=tx.change_report.factors[0];
   assert.equal(factor.code,'ACCESS_PROFILE_REVIEW');
   assert.equal(factor.points,80);
   assert.match(factor.reason,/no configured decision path/);
   assert.match(factor.reason,/authentication/);
   if(combined)assert.match(factor.reason,/WAF/);
   const undo=tx.generated_rollback.script.trimEnd().split('\n');
   assert.equal(undo.length,tx.changes.length);
   assert.ok(undo[0].startsWith('delete ltm virtual '));
   for(const [parent,child] of [['apm profile access','apm policy access-policy'],
    ...(combined?[['ltm policy','asm policy']]:[])]){
    const a=undo.findIndex(s=>s.startsWith('delete '+parent+' '));
    const b=undo.findIndex(s=>s.startsWith('delete '+child+' '));
    assert.ok(a>0&&a<b,tag);
   }
   for(const modules of profiles){
    const base=modeledBaseline(modules),original=await run(base,change);
    assert.equal(original.change_report.decision,'BLOCK');
    if(modules==='apm,ltm'&&!combined){
     assert.equal(original.status,'PASS',tag);
     assert.equal(original.change_report.factors[0].code,'ACCESS_PROFILE_REVIEW');
     originalModels++;
     continue;
    }
    assert.equal(original.status,'REVIEW',tag);
    assert.equal(original.rollback_gate.verified,false);
    const proof=await acceptedReview({version,build,base,modules,change},inspect);
    assert.equal(proof?.kind,'STRUCTURAL_ONLY',tag+'/'+modules);
    held(proof);
    assert.equal(proof.alternative,null);
    const inv=proof.inventory;
    assert.ok(inv,tag+'/'+modules);
    held(inv);
    assert.equal(inv.modules,supplement);
    assert.equal(inv.serviceCode,'ACCESS_PROFILE_REVIEW');
    assert.equal(inv.proposalSha256,digest(change));
    assert.equal(inv.baselineSha256,digest(synthetic));
    assert.notEqual(inv.baselineSha256,digest(base));
    assert.equal(inv.omissions,undo.length);
    assert.ok(inv.modeledRestoration&&inv.negativeControlRejected);
    heldReports++;
   }
  }
 }
 assert.equal(seen.size,106);
 assert.equal(originalModels,52);
 assert.equal(heldReports,160);
});

test('detached Web Security and separate access hazards stay unresolved on this combined inventory',async()=>{
 await prepareFull();
 for(const [part,indices] of Object.entries({
  contexts:[19,131],explicit:[0,16],snat:[87],holdout:[58]
 })){
  const rows=selectCases('rc88-full-asm-'+part);
  const receipt=await readObservation(part);
  for(const index of indices){
   const tag=part+'/'+index,change=rows[index].text;
   assert.ok(receipt.reports.every(r=>r[index][1]==='ACCEPTED'),tag);
   const tx=await run(synthetic,change);
   assert.equal(tx.status,'REVIEW',tag);
   assert.equal(tx.change_report.decision,'BLOCK');
   assert.equal(tx.rollback_gate.verified,false);
   assert.ok(tx.findings.some(f=>f.code==='ACCESS_PROFILE_REVIEW'),tag);
  }
 }
});

const hazards={
 snat:{98:'SNAT',99:'SNAT_MODE_REVIEW',100:'SNAT_MODE_REVIEW',102:'SNAT_DUPLICATE_REVIEW',
  104:'SNAT_FAMILY',105:'SNAT_FAMILY'},
 novel:{68:'SNAT_DUPLICATE_REVIEW',70:'SNAT_FAMILY'},
 holdout:{65:'SNAT',66:'SNAT_MODE_REVIEW',67:'SNAT_MODE_REVIEW',69:'SNAT_FAMILY',70:'SNAT_FAMILY'},
 persistence:{102:'PERSIST_DEFAULT',105:'PERSIST_DUPLICATE_COOKIE'}
};
test('the synthetic inventory keeps both the access block and the exact service hazard',async()=>{
 await prepareFull();
 const seen=new Set();
 for(const [part,expected] of Object.entries(hazards)){
  const rows=selectCases('rc88-full-asm-'+part);
  const receipt=await readObservation(part);
  assert.equal(receipt.inputs,digest(JSON.stringify(rows.map(row=>digest(row.text)))));
  for(const [index,code] of Object.entries(expected)){
   const tag=part+'/'+index,change=rows[index].text;
   assert.ok(receipt.reports.length===2&&receipt.reports.every(r=>r[index][1]==='ACCEPTED'),tag);
   seen.add(change);
   const tx=await run(synthetic,change);
   assert.equal(tx.status,'PASS',tag);
   assert.equal(tx.rollback_gate.verified,true,tag);
   assert.equal(tx.change_report.decision,'BLOCK');
   const blocks=tx.change_report.factors.filter(f=>f.points>=80);
   assert.deepEqual(blocks.map(f=>[f.code,f.points]).sort(),[['ACCESS_PROFILE_REVIEW',80],[code,80]],tag);
   const access=blocks.find(f=>f.code==='ACCESS_PROFILE_REVIEW').reason;
   const additional=blocks.find(f=>f.code===code).reason;
   assert.match(access,/no configured decision path.*WAF/);
   assert.match(additional,part==='persistence'?/cookie|persist/i:/IPv6|translat|pool/i);
   const undo=tx.generated_rollback.script.trimEnd().split('\n');
   assert.equal(undo.length,tx.changes.length);
   assert.ok(undo[0].startsWith('delete ltm virtual '),tag);
   for(const modules of profiles){
    const base=modeledBaseline(modules),original=await run(base,change);
    assert.equal(original.status,'REVIEW',tag);
    assert.equal(original.rollback_gate.verified,false);
    assert.equal(original.change_report.decision,'BLOCK');
    const proof=await acceptedReview({version,build,base,modules,change},inspect);
    assert.equal(proof?.kind,'STRUCTURAL_ONLY',tag+'/'+modules);
    assert.equal(proof.alternative,null);
    const inv=proof.inventory;
    assert.ok(inv&&inv.modeledRestoration&&inv.negativeControlRejected,tag);
    for(const p of [proof,inv]){held(p);assert.ok(Object.isFrozen(p))}
    assert.equal(inv.modules,supplement);
    assert.equal(inv.baselineSha256,digest(synthetic));
    assert.equal(inv.proposalSha256,digest(change));
    assert.equal(inv.omissions,undo.length);
    assert.equal(inv.serviceCode,'ACCESS_PROFILE_REVIEW');
    assert.equal(inv.serviceReason,access);
    assert.equal(inv.secondaryCode,code);
    const setting=inv.setting;
    const stock=code.startsWith('PERSIST')?'persistence':'snat';
    const target={SNAT:90,SNAT_MODE_REVIEW:90,SNAT_DUPLICATE_REVIEW:94,SNAT_FAMILY:94,
     PERSIST_DEFAULT:103,PERSIST_DUPLICATE_COOKIE:90}[code];
    const sample=selectCases('rc88-full-asm-'+stock)[target];
    assert.ok(Object.isFrozen(setting)&&setting.blocked&&!setting.eligible&&!setting.nativeVerified&&
     !setting.rollbackVerified&&!setting.deploymentEnabled&&!setting.undo&&!setting.change);
    assert.equal(setting.sameService,stock===part);
    assert.equal(setting.proposalSha256,sample.sha256);
    assert.ok(setting.advice.length>20);
    for(const reports of (await readObservation(stock)).reports)assert.deepEqual(reports[target],[0,'ACCEPTED']);
    assert.equal(inv.secondaryReason,additional);
    assert.ok(proof.message.includes(access)&&proof.message.includes(additional));
   }
  }
 }
 assert.equal(seen.size,15);
});

test('missing, substituted or downgraded service blocks withhold the rehearsal at every stage',async()=>{
 await prepareFull();
 const modules='asm,ltm',base=modeledBaseline(modules);
 for(const [part,index] of [['snat',98],['holdout',70],['persistence',105]]){
  const change=selectCases('rc88-full-asm-'+part)[index].text;
  const input={modules,base,version,build,change};
  const code=hazards[part][index];
  for(const [stage,mutate] of [
   ['generated',r=>r.factors=r.factors.filter(f=>f.code!==code)],
   ['generated',r=>r.factors=r.factors.filter(f=>f.code!=='ACCESS_PROFILE_REVIEW')],
   ['generated',r=>r.factors.find(f=>f.code===code).code='SNAT_MODE_REVIEW'],
   ['generated',r=>{r.factors=[];r.decision='READY_FOR_REVIEW';r.score=0}],
   ['generated',r=>r.factors.push({...r.factors.find(f=>f.code===code)})],
   ['generated',r=>r.factors.push({...r.factors.find(f=>f.code===code),points:1})],
   ['supplied',r=>r.factors.find(f=>f.code===code).points=79],
   ['supplied',r=>r.factors.find(f=>f.code===code).reason=''],
   ['omitted',r=>r.factors=r.factors.filter(f=>f.code!==code)],
   ['wrong',r=>r.factors.find(f=>f.code===code).reason='Different reason']
  ]){
   let altered=false;
   const proof=await acceptedReview(input,async data=>{
    const t=await inspect(data);
    if(data.change===change&&data.base===synthetic&&!altered&&stage===(data.mode===1?'generated':
     t.status==='PASS'?'supplied':data.target.includes('_absent')?'wrong':'omitted')){
     mutate(t.change_report);
     altered=true;
    }
    return t;
   });
   assert.ok(altered,part+'/'+stage);
   assert.equal(proof,null,part+'/'+stage);
  }
  // A comparison is a separate input with its own access block.
  for(const mode of [1,9]){
   let altered=false;
   const proof=await acceptedReview(input,async data=>{
    const t=await inspect(data);
    if(data.base===synthetic&&data.change!==change&&data.mode===mode){
     t.change_report.factors=t.change_report.factors.filter(f=>f.code!=='ACCESS_PROFILE_REVIEW');
     altered=true;
    }
    return t;
   });
   assert.ok(altered,part+'/comparison/'+mode);
   assert.equal(proof,null);
  }
  for(const altered of [{change:change+' '},{base:base+' '},{version:'17.5.1.5'},{build:'0.0.26'}])
   assert.equal(await acceptedReview({...input,...altered},inspect),null);
 }
});

test('the additional inventory cannot confer rollback proof on a paired refusal',async()=>{
 await prepareFull();
 for(const [part,index] of [
  ['stacks',7],['contexts',22],['explicit',3],['persistence',94],['snat',96],['httpchains',61]
 ]){
  const receipt=await readObservation(part);
  const change=selectCases('rc88-full-asm-'+part)[index].text;
  assert.ok(receipt.reports.every(r=>r[index][1]==='MCPD_REJECTED'),part);
  for(const modules of profiles){
   const original=await run(modeledBaseline(modules),change);
   assert.equal(original.status,'FAIL',part+'/'+modules);
   assert.equal(original.rollback_gate.verified,false);
  }
  const syntheticReport=await run(synthetic,change);
  assert.notEqual(syntheticReport.status,'PASS',part);
  assert.equal(syntheticReport.rollback_gate.verified,false);
  assert.equal(syntheticReport.change_report.decision,'BLOCK');
 }
});
