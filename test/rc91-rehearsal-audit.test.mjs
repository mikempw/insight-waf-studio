// Rehearse only recorded, validation-only examples. Do not turn acceptance
// of a different declaration or synthetic inventory into a pass on the draft.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {rehearsalAudit} from '../scripts/rc91-rehearsal-audit.mjs';
import {inverseProof} from '../scripts/rc91-review-baseline.mjs';
import {parts,profiles} from '../scripts/rc91-matrix.mjs';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {acceptedReview} from '../public/rc88-accepted-review.mjs';
import remedies from '../public/rc91-remedy-data.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
async function inspect(data){
 ctx.result=null;
 await ctx.onmessage({data});
 return structuredClone(ctx.result);
}
function input(change,modules='asm,ltm'){
 return {change,modules,base:modeledBaseline(modules),version:'17.5.1.6',build:'0.0.25'};
}
const cases=part=>selectCases('rc88-full-asm-'+part);
function held(proof){
 assert.ok(Object.isFrozen(proof));
 assert.equal(proof.blocked,true);
 for(const field of ['nativeVerified','rollbackVerified','eligible','deploymentEnabled'])
  assert.equal(proof[field],false);
}

test('the remaining 385 expanded and 430 archived reviews keep all recovery gates closed',{timeout:180000},async()=>{
 const audit=await rehearsalAudit();
 assert.deepEqual(audit,{
  total:815,counts:{OTHER_PROFILE:654,CREDENTIAL_REQUIRED:2,SERVICE_CORRECTION:28,CURRENT_SETTING:6,
   FIRST_USE_BLOCKED:36,STRUCTURAL_ONLY:89},
  expanded:{STRUCTURAL_ONLY:89,FIRST_USE_BLOCKED:34,OTHER_PROFILE:252,SERVICE_CORRECTION:10},
  structural:771,alternatives:688,pairedCorrections:10,comparisons:0,deploymentEnabled:false
 });
 assert.equal(Object.values(audit.expanded).reduce((a,b)=>a+b),385);
});

test('181 promoted observations keep traffic blocks separate from structural holds',async()=>{
 await prepareFull();
 let archived=0,expanded=0;
 for(const part of parts)for(const [i,row] of cases(part).entries()){
  const pin=inverseProof(part,i);
  if(!pin)continue;
  assert.equal(row.sha256,pin[0]);
  for(const [p,modules] of profiles.entries()){
   if(!(pin[2]&(1<<p)))continue;
   const original=input(row.text,modules);
   const requests=[];
   const proof=await acceptedReview(original,async request=>{
    const tx=await inspect(request);
    requests.push([request.mode,tx.status,tx.rollback_gate.verified]);
    return tx;
   });
   if([1,2,3,4,'variants','followup','transport'].includes(part)&&!(part==='transport'&&[4,36].includes(i))){
    held(proof);
    assert.equal(proof.kind,'SERVICE_CORRECTION');
    assert.match(proof.message,part==='transport'?/original change remains blocked/i:/blocked for traffic risk/);
    assert.deepEqual(requests.map(r=>r[1]).sort(),['FAIL','FAIL','PASS','PASS','PASS','PASS']);
    assert.ok(requests.every(([,s,verified])=>verified===(s==='PASS')));
   }else{
    assert.equal(proof,null);
    assert.deepEqual(requests,part===5?[[1,'PASS',true]]:[]);
   }
   if(Number.isInteger(part))archived++;else expanded++;
  }
 }
 assert.deepEqual([archived,expanded],[81,100]);
});

test('all 18 paired remedies bind to two profiles, preserve the original holds and check both negative controls',async()=>{
 await prepareFull();
 const seen=new Set();
 for(const part of parts.filter(p=>!Number.isInteger(p)))for(const [index,{text,sha256}] of cases(part).entries()){
  if(!Object.hasOwn(remedies.links,sha256))continue;
  assert.ok(!seen.has(sha256));
  seen.add(sha256);
  assert.equal(hash(text),sha256);
  for(const modules of profiles){
   const original=input(text,modules);
   const calls=[];
   const proof=await acceptedReview(original,async data=>{
    const tx=await inspect(data);
    calls.push({data,tx});
    return tx;
   });
   held(proof);
   assert.equal(proof.kind,'SERVICE_CORRECTION');
   assert.equal(proof.structuralMatch,true);
   const alt=proof.alternative;
   held(alt);
   assert.equal(alt.recordedAlternativeAt,remedies.finished);
   assert.notEqual(alt.change,text);
   assert.equal(alt.proposalSha256,remedies.links[sha256]);
   assert.equal(hash(alt.change),remedies.links[sha256]);
   assert.equal(alt.base,modeledBaseline(alt.modules));
   const needsAsm=modules==='apm,ltm'&&/^asm policy /m.test(alt.change);
   assert.equal(alt.modules,needsAsm?'asm,ltm':text.startsWith('ltm lsn-pool ')?'cgnat,'+modules:modules);
   if(needsAsm){
    assert.match(proof.message,/separate rollback uses the ASM/);
    assert.notEqual(alt.base,original.base);
    assert.ok(calls.filter(c=>c.data.change===alt.change).every(c=>c.data.base===alt.base));
   }
   assert.equal(alt.negativeControlRejected,true);
   assert.equal(alt.strict,true);
   const listener=part==='transport'&&[73,74,91].includes(index);
   const pass=listener||['variants','followup'].includes(part)&&(modules==='asm,ltm'?[21,22,41,42,57,77]:[41,42,57,77]).some(i=>cases(part)[i].text===text);
   if(pass)for(const {tx} of calls.slice(0,3))assert.equal(tx.change_report.decision,'BLOCK');
   if(listener){
    const code=text.includes('/Common/dns ')?'DNS_SCOPE':'UDP_CLIENTSSL_REVIEW';
    assert.ok(calls[0].tx.change_report.factors.some(f=>f.code===code&&f.points===80));
    assert.equal(calls[1].data.target,original.version+'\ndelete ltm virtual /Common/flow91_listener\n');
    assert.equal(calls[2].data.target,original.version+'\ndelete ltm virtual /Common/flow91_listener_absent\n');
    assert.deepEqual(calls[2].tx.manual_rollback.residual_objects,['ltm virtual /Common/flow91_listener']);
    assert.match(proof.message,/original change remains blocked/i);
   }
   assert.deepEqual(calls.map(c=>[c.data.mode,c.tx.status,c.tx.rollback_gate.verified]),[
    [1,pass?'PASS':'REVIEW',pass],[9,pass?'PASS':'REVIEW',pass],[9,'FAIL',false],
    [1,'PASS',true],[9,'PASS',true],[9,'FAIL',false]
   ]);
   for(const [i,{data,tx}] of calls.entries()){
    const expected=i<3?original:alt;
    assert.equal(data.change,expected.change);
    assert.equal(data.base,expected.base);
    assert.equal(tx.native_verified,false);
    if(i===1||i===4)assert.equal(tx.manual_rollback.matches_baseline,true);
    if(i===2||i===5){
     assert.equal(tx.manual_rollback.matches_baseline,false);
     assert.ok(tx.manual_rollback.residual_objects.length);
     assert.ok(tx.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'&&f.level==='FAIL'));
    }
   }
   assert.equal(calls[3].tx.generated_rollback.script,alt.undo);
   assert.equal(calls[4].data.target,original.version+'\n'+alt.undo);
   assert.equal(calls[4].tx.change_report.sha256.rollback,hash(alt.undo));
   assert.deepEqual(original,input(text,modules));
  }
 }
 assert.equal(seen.size,18);
 assert.deepEqual(seen,new Set(Object.keys(remedies.links)));
});

test('synthetic provisioning, structural restoration and missing prior settings remain distinct',async()=>{
 await prepareFull();
 const pairs=cases('pairs');
 const basic=await acceptedReview(input(pairs[1].text),inspect);
 held(basic);
 assert.deepEqual([basic.kind,basic.structuralMatch,basic.alternative],['STRUCTURAL_ONLY',true,null]);
 held(basic.inventory);
 assert.equal(basic.inventory.serviceCode,'NO_BACKEND');
 assert.equal(basic.inventory.omissions,3);
 const sslo=input(pairs[4].text),calls=[];
 assert.match(sslo.change,/sys provision sslo /);
 const missing=await acceptedReview(sslo,async request=>{calls.push(request.mode);return inspect(request)});
 held(missing);
 assert.deepEqual(calls,[1]);
 assert.deepEqual([missing.kind,missing.structuralMatch,missing.alternative],['FIRST_USE_BLOCKED',false,null]);
 const original=input(pairs[18].text);
 const other=await acceptedReview(original,inspect);
 held(other);held(other.alternative);
 assert.equal(other.kind,'OTHER_PROFILE');
 assert.equal(other.alternative.change,original.change);
 assert.equal(other.alternative.modules,'afm,asm,ltm');
 assert.notEqual(other.alternative.base,original.base);
 assert.equal(other.alternative.recordedAlternativeAt,null);
});

test('reject substituted drafts, changed build, wrong baseline, stale input and altered remedy links',async()=>{
 await prepareFull();
 const row=cases('variants')[57],original=input(row.text);
 for(const patch of [{change:row.text+' '},{change:row.text.replaceAll('vx_','unobserved_')},
  {base:original.base+' '},{build:'0.0.26'},{version:'17.5.1.5'},{modules:'apm,ltm'}]){
  let called=false;
  assert.equal(await acceptedReview({...original,...patch},()=>{called=true}),null);
  assert.equal(called,false);
 }
 const stale={...original};
 const pending=acceptedReview(stale,inspect);
 stale.change+=' ';
 assert.equal(await pending,null);
 const saved=remedies.links[row.sha256];
 try{
  remedies.links[row.sha256]=hash(original.change);
  assert.equal(await acceptedReview(original,inspect),null);
 }finally{remedies.links[row.sha256]=saved}
 for(const [key,value] of [['unchanged',false],['validationOnly',false],['deploymentEnabled',true]]){
  const before=remedies[key];
  try{
   remedies[key]=value;
   assert.equal(await acceptedReview(original,inspect),null);
  }finally{remedies[key]=before}
 }
});

test('tampered inverses, fabricated gates and damaged negative controls cannot produce a rehearsal',async()=>{
 await prepareFull();
 const original=input(cases('variants')[57].text);
 const runs=[];
 const result=await acceptedReview(original,async data=>{
  const tx=await inspect(data);
  runs.push(structuredClone(tx));
  return tx;
 });
 assert.equal(result.kind,'SERVICE_CORRECTION');
 assert.deepEqual(runs[5].manual_rollback.steps.map(s=>s.status),['FAILED','SKIPPED','SKIPPED']);
 const edits=[
  [0,t=>t.change_report.sha256.proposal='0'.repeat(64)],
  [0,t=>t.rollback_gate.verified=false],
  [0,t=>t.change_report.decision='REVIEW'],
  [0,t=>t.change_report.factors[0].points=0],
  [1,t=>t.change_report.factors[0].code='OTHER'],
  [1,t=>t.manual_rollback.steps[0].action='modify'],
  [1,t=>t.manual_rollback.matches_baseline=false],
  [1,t=>t.change_report.rollback.gate.required=false],
  [2,t=>t.manual_rollback.residual_objects=[]],
  [2,t=>t.manual_rollback.matches_baseline=true],
  [3,t=>t.generated_rollback.script+='delete ltm pool /Common/extra\n'],
  [3,t=>t.generated_rollback.command_count++],
  [3,t=>t.change_report.decision='BLOCK'],
  [4,t=>t.change_report.sha256.rollback=runs[5].change_report.sha256.rollback],
  [4,t=>t.manual_rollback.steps[0].object='ltm pool /Common/different'],
  [4,t=>t.rollback_gate.verified=false],
  [5,t=>t.native_verified=true],
  [5,t=>t.manual_rollback.matches_baseline=true],
  [5,t=>t.manual_rollback.residual_objects.fill('other')],
  [5,t=>t.manual_rollback.steps[0].action='modify'],
  [5,t=>t.manual_rollback.steps[0].object='ltm pool /Common/different'],
  [5,t=>t.manual_rollback.steps[0].status='DAMAGED'],
  [5,t=>t.manual_rollback.steps[1].action='delete'],
  [5,t=>t.manual_rollback.steps[1].object='ltm node /Common/different'],
  [5,t=>t.manual_rollback.steps[1].status='FAILED']
 ];
 for(const [stage,edit] of edits){
  let index=0;
  const bad=await acceptedReview(original,async()=>{
   const tx=structuredClone(runs[index]);
   if(index++===stage)edit(tx);
   return tx;
  });
  assert.equal(bad,null,'stage '+stage+' '+String(edit));
 }
});

test('a blocked inventory must keep the same service risk through every replay and control',async()=>{
 await prepareFull();
 for(const [part,index,code,steps] of [['pairs',1,'NO_BACKEND',3],['aclmerge',3,'AFM_DETACHED',1],['aclmerge',5,'AFM_DETACHED',2]]){
  const original=input(cases(part)[index].text);
  const requests=[],reports=[];
  const result=await acceptedReview(original,async data=>{
   requests.push(data);
   const tx=await inspect(data);
   reports.push(structuredClone(tx));
   return tx;
  });
  held(result);
  held(result.inventory);
  const {inventory}=result;
  assert.equal(inventory.serviceCode,code);
  assert.equal(result.alternative,null);
  const omissions=steps===1?0:steps;
  assert.equal(inventory.omissions,omissions);
  assert.equal(reports.length,6+omissions);
  assert.ok(requests.every(r=>r.change===original.change));
  assert.ok(requests.slice(0,3).every(r=>r.base===original.base));
  assert.ok(requests.slice(3).every(r=>r.base===inventory.base&&r.base!==original.base));
  assert.deepEqual(reports.map(r=>r.status),['REVIEW','REVIEW','FAIL','PASS','PASS',...Array(omissions+1).fill('FAIL')]);
  const lines=reports[3].generated_rollback.script.trimEnd().split('\n');
  assert.equal(lines.length,steps);
  for(let i=0;i<omissions;i++){
   assert.equal(requests[i+5].target,original.version+'\n'+lines.filter((_,j)=>j!==i).join('\n')+'\n');
  }
  assert.ok(requests.at(-1).target.includes('_absent'));
  for(let j=3;j<reports.length;j++){
   for(const edit of [
    tx=>tx.change_report.sha256.baseline=reports[0].change_report.sha256.baseline,
    tx=>tx.change_report.factors.find(f=>f.code===code).points=0,
    tx=>tx.change_report.factors.find(f=>f.code===code).reason='different',
    tx=>tx.change_report.decision='REVIEW',
    tx=>tx.native_verified=true,
    tx=>tx.rollback_gate.verified=!tx.rollback_gate.verified
   ]){
    const copy=structuredClone(reports);
    edit(copy[j]);
    assert.equal(await acceptedReview(original,async()=>copy.shift()),null,part+' '+j+' '+String(edit));
   }
  }
  const stale={...original};
  const copy=structuredClone(reports);
  assert.equal(await acceptedReview(stale,async()=>{
   if(copy.length===1)stale.change+=' ';
   return copy.shift();
  }),null);
 }
});
