import {start,readReceipt,refusalCodes,inverseProof} from '../scripts/rc91-review-baseline.mjs';
import {checkStrict} from '../scripts/rc91-matrix-index.mjs';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {limits} from './rc91-limit-history.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {readFileSync} from 'node:fs';
import index from '../public/rc88-mcpd-index.mjs';
import {forecast} from '../public/rc88-forecast.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';
import {generateMerge,replayConfig} from '../public/merge-generator.mjs';
import {refresh,replayBase} from './rc30-coverage.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
const worker=readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8').replaceAll('\r\n','\n');
const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.output=r};
runInNewContext(worker,ctx);
async function replay(change,base=replayConfig){
 ctx.output=null;
 await ctx.onmessage({data:{mode:1,strict:true,base,change,network:'',target:'17.5.1.6'}});
 return structuredClone(ctx.output);
}
const query=([version,build,modules,proposalSha256,baselineSha256])=>({version,build,modules,proposalSha256,baselineSha256});
function offline(r){
 assert.equal(r.nativeVerified,false);
 assert.equal(r.deploymentEnabled,false);
 assert.equal(r.eligible,false);
 assert.ok(Object.isFrozen(r)&&Object.isFrozen(r.codes)&&Object.isFrozen(r.findings));
 if(!r.blocked)assert.ok(r.match&&r.strict==='PASS'&&r.rollbackVerified&&r.decision==='ACCEPTED');
}

// Earlier RC.91 checks strengthened sixteen archived rejections and added an HTTP dependency
// finding on four already-failing declarations. The appliance facts stay fixed.
const changed=new Map([
 ...[573,581].map(n=>[n,['01020036','REVIEW',['UNRESOLVED','SSL_INHERITANCE'],null]]),
 [1353,['01020056','REVIEW',['UNRESOLVED'],null]],
 [1357,['01020036','REVIEW',['UNRESOLVED'],null]],
 [1359,['01070341','REVIEW',['UNRESOLVED'],null]],
 [1364,['01020036','REVIEW',['OPAQUE','DEVICE_GROUP_MEMBER'],null,'DEVICE_GROUP_MEMBER']],
 [1374,['01071af9','REVIEW',['OPAQUE','AVR_OFFBOX_TARGET','FIRST_USE_RESIDUE'],null,'AVR_OFFBOX_TARGET']],
 [1378,['01020036','REVIEW',['OPAQUE','AFM_SOURCE_LIST'],null,'AFM_SOURCE_LIST']],
 [1391,['01070233','REVIEW',['DNS_SCOPE','DNS_DEPENDENCY','WIDEIP_POOL_REFERENCE'],null,'WIDEIP_POOL_REFERENCE']],
 [1407,['01070734','REVIEW',['OPAQUE','URL_CATEGORY_DISPLAY_NAME'],null,'URL_CATEGORY_DISPLAY_NAME']],
 ...[211,576,580].map(n=>[n,['01070734','REVIEW',['HTTP2_TLS_COMPATIBILITY'],null]]),
 [212,['01070734','REVIEW',['FASTL4_CONFLICT'],null]],
 [168,['0107003b','REVIEW',['ADDRESS_CONFLICT'],null]],
 [206,['01070096','REVIEW',['COOKIE_HTTP'],'TCP_UDP_PROFILE']],
 ...[250,258].map(n=>[n,['01070734','FAIL',['ASM_BINDING_HTTP','ASM_HTTP_REQUIRED'],'WEBSECURITY_HTTP_PROFILE']]),
 ...[254,262].map(n=>[n,['01070309','FAIL',['ASM_BINDING_HTTP','ASM_HTTP_REQUIRED','COOKIE_HTTP'],'WEBSECURITY_HTTP_PROFILE']])
]);

// The original archive and the later, paired receipts have different row
// numbers. Bind by the proposal digest and verify the entire input order.
async function pairedInputs(){
 await prepareFull();
 const paired=new Map();
 for(const part of [0,1,2,3,4,5,6]){
  const receipt=readReceipt(part),plan=start.results.find(x=>x.part===part);
  const cases=selectCases('rc88-full-asm-'+part);
  assert.deepEqual(cases,selectCases('rc88-full-apm-'+part));
  assert.equal(hash(JSON.stringify(cases.map(c=>hash(c.text)))),receipt.inputs);
  assert.equal(receipt.inputs,plan.inputs);
  assert.deepEqual(receipt.profiles.map(p=>p.modules),start.profiles);
  assert.deepEqual([receipt.part,receipt.version,receipt.build,receipt.unchanged,receipt.validationOnly,receipt.deploymentEnabled],
   [part,'17.5.1.6','0.0.25',true,true,false]);
  for(const [i,c] of cases.entries()){
   assert.equal(c.sha256,hash(c.text));
   assert.ok(!paired.has(c.sha256));
   paired.set(c.sha256,{part,i,plan,observations:receipt.reports.map(rows=>rows[i])});
  }
 }
 assert.equal(paired.size,1353);
 return paired;
}

test('every VE record retains its outcome, rollback requirement, findings and separate risk decision',async()=>{
 assert.equal(hash(worker),'80e43416b5c1203985d7669545b271b4663d486fb9f120ff2cebb3f638b19e3d');
 const db=new DatabaseSync(':memory:'),inputs=new Map(),counts={};
 try{await refresh(db,undefined,(id,text)=>inputs.set(id,text))}finally{db.close()}
 let blocked=0,review=0,risk=0;
 const retainedPorts=new Set(),combinedDos=[];
 const holds={MONITOR_ZERO:0,POOL_PRIORITY_CAPACITY:0,RATE_MASK_SCOPE:0,ASM_ASSOCIATION:0,ASM_DISABLED:0};
 const paired=await pairedInputs(),seen=new Set(),deltas=[],extra=[];
 for(const row of index.rows){
  const q=query(row),id=row.slice(0,4).join('/');
  const tx=q.baselineSha256?await replay(inputs.get(id),replayBase(id)):null;
  const r=await forecast(q,tx);
  offline(r);
  const [, , , , ,template,native,strict,rollback,findings,codes,n]=row;
  const decision=template||!tx?'UNKNOWN':native==='ACCEPTED'?'ACCEPTED':native.endsWith('_WARNING')?'WARNING':'REJECTED';
  assert.equal(r.decision,decision,'row '+n+' '+r.reason);
  assert.equal(r.match,['ACCEPTED','REJECTED'].includes(decision));
  const pair=paired.get(q.proposalSha256);
  const mask=pair&&inverseProof(pair.part,pair.i)?.[2];
  const asm=mask===1&&q.modules==='asm,ltm';
  const historical=q.modules==='asm,gtm,ltm'&&n>=650&&n<670&&n%5!==4;
  const operational=historical||asm||mask===3;
  assert.equal(r.rollbackVerified,operational?true:rollback);
  const limit=limits.find(x=>x.row===n);
  if(historical){
   const prior=['ASM_ASSOCIATION','LTM_POLICY_SCOPE','ROLLBACK_REQUIRED'];
   if([1,3].includes(n%5))prior.unshift('ASM_LOG_REVIEW');
   assert.deepEqual([template,native,strict,rollback,codes,findings],[false,'ACCEPTED','REVIEW',false,[],prior]);
   assert.deepEqual(pair?.observations,[[0,'ACCEPTED'],[0,'ACCEPTED']]);
   assert.deepEqual([tx.status,r.strict,r.findings,r.blocked,r.risk,r.reason,r.source],
    ['PASS','PASS',[],true,'BLOCK','RISK_BLOCK','RECORDED_VE']);
   assert.deepEqual(tx.change_report.factors.map(f=>f.code),['ASM_ASSOCIATION','UNTESTED']);
   const wrong=structuredClone(tx);
   wrong.change_report.factors[0].code='ASM_DISABLED';
   assert.equal((await forecast(q,wrong)).reason,'DISAGREEMENT');
   const altered=structuredClone(tx);
   altered.generated_rollback.script=altered.generated_rollback.script.replace('qa_pool','other');
   altered.change_report.sha256.rollback=hash(altered.generated_rollback.script);
   assert.equal((await forecast(q,altered)).match,false);
   holds.ASM_ASSOCIATION++;
  }else if(operational){
   // The original ASM observation was accepted but had no modeled undo.
   // Retain its historical warning and require both later receipts to agree.
   const {part,i,observations}=pair;
   if(asm)assert.ok(part===3&&((i===142&&n===245)||(i===181&&n===267)));
   const code=asm?(i===142?'ASM_ASSOCIATION':'ASM_DISABLED'):
    part===2?'MONITOR_ZERO':part===3||i<=55?'POOL_PRIORITY_CAPACITY':'RATE_MASK_SCOPE';
   const prior=asm?[code,'LTM_POLICY_SCOPE']:part===2&&i===165?[code,'MONITOR_TIMING']:[code];
   assert.deepEqual([q.modules,template,native,strict,rollback,codes,findings],
    ['asm,ltm',false,'ACCEPTED','REVIEW',false,[],[...prior,'ROLLBACK_REQUIRED']]);
   assert.deepEqual(observations,[[0,'ACCEPTED'],[0,'ACCEPTED']]);
   checkStrict(part,i,strict,observations[start.profiles.indexOf(q.modules)],tx);
   assert.deepEqual(tx.change_report.factors.map(f=>f.code),[code,'UNTESTED']);
   assert.deepEqual([tx.status,tx.rollback_gate.required,r.strict,r.findings,r.blocked,r.risk,r.reason,r.source],
    ['PASS',true,'PASS',[],true,'BLOCK','RISK_BLOCK','RECORDED_VE']);
   holds[code]++;
  }else if(limit){
   assert.equal(q.proposalSha256,limit.digest);
   assert.deepEqual([q.modules,template,native,strict,rollback,codes,findings],
    ['asm,ltm',false,'INPUT_REJECTED','REVIEW',false,[],[...limit.prior,'ROLLBACK_REQUIRED']]);
   const current=[limit.failure,...limit.reviews,'ROLLBACK_REQUIRED'];
   assert.deepEqual(tx.findings.map(f=>f.code),current);
   assert.deepEqual([tx.status,r.strict,r.findings,r.blocked,r.risk,r.reason],
    ['FAIL','FAIL',current,true,'BLOCK','RECORDED_REJECTION']);
   seen.add(n);
  }else if(changed.has(n)){
   const [diagnostic,previous,prior,added,failure=added??prior[0]]=changed.get(n);
   assert.deepEqual([q.modules,template,native,strict,rollback,codes,findings],
    ['asm,ltm',false,'MCPD_REJECTED',previous,false,[diagnostic],[...prior,'ROLLBACK_REQUIRED']]);
   const current=[...prior,...(added?[added]:[]),'ROLLBACK_REQUIRED'];
   assert.deepEqual(tx.findings.map(f=>f.code),current);
   assert.ok(tx.findings.some(f=>f.source==='candidate'&&f.level==='FAIL'&&f.code===failure));
   assert.deepEqual([tx.status,r.strict,r.findings,r.blocked,r.risk,r.reason],
    ['FAIL','FAIL',current,true,'BLOCK','RECORDED_REJECTION']);
   seen.add(n);
  }else if(r.strict!==strict && paired.has(q.proposalSha256) &&
     refusalCodes[paired.get(q.proposalSha256).part]?.[paired.get(q.proposalSha256).i]){
   const {part,i,observations}=paired.get(q.proposalSha256);
   const profile=start.profiles.indexOf(q.modules);
   checkStrict(part,i,strict,observations[profile],tx);
   assert.equal(refusalCodes[part][i][0],q.proposalSha256);
   assert.deepEqual([strict,r.strict,r.blocked,r.rollbackVerified,tx.rollback_gate.verified],['REVIEW','FAIL',true,false,false]);
   assert.deepEqual(observations[profile],[1,native,...codes]);
   assert.deepEqual(r.findings,[...new Set(tx.findings.map(f=>f.code))]);
   assert.equal(r.reason,template?'TEMPLATE_ONLY':'RECORDED_REJECTION');
   extra.push(n);
  }else if(r.strict!==strict){
   const profile=start.profiles.indexOf(q.modules);
   assert.notEqual(profile,-1);
   const {part,i,plan,observations}=paired.get(q.proposalSha256);
   assert.deepEqual([template,strict,rollback,tx.status,tx.forward_status,r.strict],
    [false,'REVIEW',false,'FAIL','FAIL','FAIL']);
   for(const [j,obs] of observations.entries()){
    assert.deepEqual([plan.rows[j].strict[i],plan.rows[j].forecast[i]],['R','R']);
    assert.equal(obs[0],1);
    assert.ok(['MCPD_REJECTED','SYNTAX_REJECTED'].includes(obs[1]));
   }
   checkStrict(part,i,strict,observations[profile],tx);
   const record=matrixLookup(q);
   assert.deepEqual(observations[profile],[1,native,...record.latestCheck.codes]);
   assert.deepEqual(record.codes,r.codes);
   assert.deepEqual([tx.rollback_gate.required,tx.rollback_gate.verified,r.blocked,r.rollbackVerified,
    r.reviewRequired,r.risk,r.reason,r.source],[true,false,true,false,true,'BLOCK','RECORDED_REJECTION','RECORDED_VE']);
   assert.deepEqual(r.findings,[...new Set(tx.findings.map(f=>f.code))]);
   // Two proposals had multiple missing references. Preserve the original
   // diagnostic and the paired forecast. Row 443 changed back on the ASM VE.
   if(n===164||n===443){
    assert.deepEqual([q.modules,r.earlierCodes,r.codes],['asm,ltm',['01020036'],['01020056']]);
    assert.deepEqual(observations,[[1,native,n===443?'01020036':'01020056'],[1,native,'01020056']]);
   }else assert.deepEqual(r.codes,codes);
   deltas.push([n,q.modules,q.proposalSha256,native,strict,findings,codes,tx.status,
    tx.findings.map(f=>[f.code,f.level,f.source]),r.strict,r.reason,r.findings,r.codes]);
  }else{
   assert.equal(r.strict,strict,'row '+n+' '+r.reason);
   assert.deepEqual(r.findings,findings);
  }
  if(r.earlierCodes?.length){
   assert.deepEqual(r.earlierCodes,codes);
   assert.deepEqual(codes,['01020036']);
   assert.deepEqual(r.codes,['01020056']);
   assert.equal(native,'MCPD_REJECTED');
   assert.equal(r.blocked,true);
  }else assert.deepEqual(r.codes,template?[]:codes);
  if(template)assert.equal(r.source,'TEMPLATE');
  if(r.blocked)blocked++;
  if(r.reason==='STRICT_REVIEW')review++;
  if(r.reason==='RISK_BLOCK'){
   risk++;
   if(tx.change_report.factors.some(f=>f.code==='DOS_COMBINED_DELETE'&&f.points===80)){
    assert.equal(q.modules,'asm,ltm');
    assert.equal(inputs.get(id).trim(),'security dos profile /Common/qa_dos { description qa }');
    assert.deepEqual(pair?.observations,[[0,'ACCEPTED'],[0,'ACCEPTED']]);
    combinedDos.push(id);
   }
   if(tx.change_report.factors.some(f=>f.code==='DNAT_PORT_MISMATCH'&&f.points===80)){
    assert.deepEqual(pair?.observations,[[0,'ACCEPTED'],[0,'ACCEPTED']]);
    assert.match(inputs.get(id),/translate-port disabled/);
    assert.match(inputs.get(id),/:8443 /);
    retainedPorts.add(q.proposalSha256);
   }
   assert.equal(r.decision,'ACCEPTED');
   assert.ok(r.rollbackVerified&&r.blocked&&r.reviewRequired);
   tx.change_report.decision='READY_FOR_REVIEW';
   assert.equal((await forecast(q,tx)).reason,'INVALID_INPUT');
  }
  counts[r.decision]=(counts[r.decision]??0)+1;
 }
 // Ordered archive rows before and after the stricter rule, including
 // duplicate findings, their levels and sources and the returned VE IDs.
 assert.equal(extra.length,28);
 assert.equal(new Set(extra).size,28);
 assert.equal(deltas.length,95);
 assert.equal(hash(JSON.stringify(deltas)),'98a10dda4364b0c11cce071f99af61a3cb91d54caa7687ee57a7d7555f8ec3d4');
 assert.deepEqual(seen,new Set([...changed.keys(),...limits.map(x=>x.row)]));
 assert.deepEqual(counts,{ACCEPTED:1063,REJECTED:336,UNKNOWN:5,WARNING:6});
 assert.deepEqual(holds,{MONITOR_ZERO:2,POOL_PRIORITY_CAPACITY:9,RATE_MASK_SCOPE:18,ASM_ASSOCIATION:17,ASM_DISABLED:1});
 assert.equal(retainedPorts.size,109);
 assert.equal(combinedDos.length,1);
 assert.deepEqual({blocked,review,risk},{blocked:531,review:23,risk:161});
});

test('changed inputs, unsupported builds and substitute identities cannot inherit recorded acceptance',async()=>{
 const change=generateMerge({kind:'node',prefix:'qa',first:'192.0.2.37'});
 const q={version:'17.5.1.6',build:'0.0.25',modules:'asm,ltm',proposalSha256:hash(change),baselineSha256:hash(replayConfig)};
 const tx=await replay(change);
 assert.equal((await forecast(q,tx)).decision,'ACCEPTED');
 const custom=change.replace('qa_node','custom_node');
 const edited=await forecast({...q,proposalSha256:hash(custom)},await replay(custom));
 assert.equal(edited.source,'MODEL_ONLY');
 assert.equal(edited.rollbackVerified,true);
 assert.equal(edited.blocked,true);
 for(const patch of [{modules:'ltm,asm'},{modules:'ltm'},{modules:null},{version:'21.1'},{build:'0.0.26'},
  {proposalSha256:hash(custom)},{baselineSha256:hash('different')},{approved:true}]){
  const r=await forecast({...q,...patch},tx);
  offline(r);
  assert.ok(!r.match&&r.blocked&&r.decision==='UNKNOWN'&&!r.codes.length);
 }
 for(const change of [x=>x.mode='tmsh',x=>x.native_verified=true,x=>x.strict=false,
  x=>x.generated_rollback.script+=' ',x=>x.generated_rollback.matches_baseline=false,
  x=>x.generated_rollback.command_count++,x=>x.rollback_gate.required=false,x=>x.rollback_gate.verified=false,
  x=>x.change_report.rollback.gate.status='BLOCKED',x=>x.change_report.decision='ALLOW',
  x=>x.change_report.sha256.network=hash('extra'),x=>x.change_report.sha256.rollback=hash('other'),
  x=>x.findings.push({level:'FAIL',code:'INVALID'}),x=>x.forward_status='FAIL',x=>x.target_version='21.1']){
  const altered=structuredClone(tx);
  change(altered);
  const r=await forecast(q,altered);
  offline(r);
  assert.equal(r.reason,'INVALID_INPUT');
  assert.ok(r.blocked&&!r.rollbackVerified&&!r.match);
 }
 const pending=forecast(q,tx);
 tx.rollback_gate.required=false;
 assert.equal((await pending).reason,'INVALID_INPUT');
});

test('even a coherent modeled pass cannot replace a recorded rejection',async()=>{
 const rejected=generateMerge({kind:'missing',prefix:'qa'});
 const q={version:'17.5.1.6',build:'0.0.25',modules:'asm,ltm',proposalSha256:hash(rejected),baselineSha256:hash(replayConfig)};
 const refusal=await forecast(q,await replay(rejected));
 assert.equal(refusal.decision,'REJECTED');
 assert.ok(refusal.codes.includes('01020036'));
 const tx=await replay(generateMerge({kind:'dns',prefix:'qa'}));
 tx.change_report.sha256.proposal=q.proposalSha256;
 assert.equal((await forecast(q,tx)).reason,'DISAGREEMENT');
 for(const bad of [null,{},tx,{get status(){throw Error('private')}}]){
  const r=await forecast(q,bad);
  offline(r);
  assert.ok(r.blocked&&!r.rollbackVerified&&r.decision==='UNKNOWN');
 }
});
