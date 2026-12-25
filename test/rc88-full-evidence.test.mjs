import {limits} from './rc91-limit-history.mjs';
import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {report} from '../scripts/rc88-full-report.mjs';
import {start,readReceipt,refusalCodes,checkAccepted,inverseProof} from '../scripts/rc91-review-baseline.mjs';
import {selectCases} from './ve-corpus.mjs';
import {workerBytes} from './rc88-cross-trial.mjs';
import {fullLookup} from '../public/rc88-full-lookup.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import stored from './rc88-full-report.json' with {type:'json'};

const digest=x=>createHash('sha256').update(x).digest('hex');
// Each slice contains 194 rows. Keep exact proposal and diagnostic bindings
// for the four archived reviews now resolved as strict failures on both VEs.
const transport=new Map([
 [2*194+183,['27e214c17f0a7224d6a2534366b7398082ff5ba87791f3a15a3cf381f7664149','HTTP2_TLS_COMPATIBILITY']],
 [2*194+184,['bc2c72d5ca2dae38f913f65970cf2c68f223bc0a21070ad281e056bc83d39fd3','FASTL4_CONFLICT']],
 [4*194+31,['f564934714f541739309ce59d253b0836209f8d99ba907bcc8b380b2d567aa17','HTTP2_TLS_COMPATIBILITY']],
 [4*194+35,['505cd37abc17864da9f999754e7b006bd2ac4a5dd8cacd227d83e09062eca440','HTTP2_TLS_COMPATIBILITY']]
]);
// Only these original REVIEWs have a stronger missing-dependency finding
// in the modeled empty inventory. Preserve the original appliance codes.
const dependencies=new Map([
 [266,['WIDEIP_POOL_REFERENCE','01070233']],
 [804,['UNRESOLVED','01020036']],
 [812,['UNRESOLVED','01020036']],
 [1061,['WIDEIP_POOL_REFERENCE','01070233']],
 [1085,['UNRESOLVED','01020056']],
 [1089,['UNRESOLVED','01020036']],
 [1091,['UNRESOLVED','01070341']],
 [1094,['DEVICE_GROUP_MEMBER','01020036']],
 [1100,['AVR_OFFBOX_TARGET','01071af9']],
 [1104,['AFM_SOURCE_LIST','01020036']],
 [1120,['URL_CATEGORY_DISPLAY_NAME','01070734']]
]);
const live=await report();
test('all seven paired receipts reproduce the full catalog results and rejection codes',()=>{
 assert.deepEqual(live.report,stored);
 assert.equal(stored.receipts.length,7);
 assert.deepEqual(stored.different,[]);
 for(const [m,p] of Object.entries(stored.profiles)){
  assert.equal(p.cases,1353);
  assert.equal(p.templates,2);
  assert.deepEqual([p.unsafe,p.unknown,p.falseFailures,p.drift],[[],[],[],[]]);
  assert.deepEqual(p.tally.ACCEPTED,m==='asm,ltm'?[770,0,264]:[787,0,247]);
  assert.deepEqual(p.tally.MCPD_REJECTED,[0,85,161]);
  assert.deepEqual(p.tally.INPUT_REJECTED,[0,18,8]);
  assert.deepEqual(p.tally.SYNTAX_REJECTED,[0,28,13]);
  assert.deepEqual(p.tally.MONITOR_WARNING,[0,0,2]);
  assert.deepEqual(p.tally.APM_LOG_WARNING,[0,0,4]);
  assert.deepEqual(p.codeChanges,m==='asm,ltm'?[520,928].map(index=>({index,earlierCodes:['01020036'],codes:['01020056']})):[]);
 }
});

test('replay every live declaration in the browser and verify the matching appliance result, limits and holds',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 const archived={TextEncoder,TextDecoder,atob,postMessage:r=>archived.result=r};
 runInNewContext(workerBytes(),archived);
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 const parts=stored.receipts.map(({part})=>selectCases('rc88-full-asm-'+part));
 const dependencyChecks=new Map(Object.keys(stored.profiles).map(modules=>[modules,[]]));
 const closures=new Map(start.profiles.map(modules=>[modules,[]]));
 // Pin each further refusal separately to preserve the first replay digest.
 const further=new Map(start.profiles.map(modules=>[modules,[]]));
 const paired=stored.receipts.map(({part})=>readReceipt(part));
 let checks=0,blockedRejections=0,transportChecks=0;
 for(const {index,modules,sha256,template,strict,native,codes,earlierCodes} of live.rows){
  const base=modeledBaseline(modules),change=parts[Math.floor(index/194)][index%194].text;
  const q={modules,proposalSha256:sha256,baselineSha256:digest(base),version:stored.version,build:stored.build};
  const ref=fullLookup(q);
  assert.equal(ref.template,template);
  assert.equal(ref.native,native);
  assert.deepEqual(ref.codes,codes);
  assert.deepEqual(ref.earlierCodes,earlierCodes);
  assert.equal(ref.strict,strict);
  assert.ok(Date.parse(ref.recheckedAt)>Date.parse(ref.recordedAt));
  assert.deepEqual(ref.repeatCodes,index===284&&modules==='apm,ltm'?['01020036']:codes);
  for(const patch of [{modules:'ltm'},{version:'17.5.1.5'},{build:'0.0.23'},
   {proposalSha256:digest(change+' ')},{baselineSha256:digest(base+' ')}])
   assert.equal(fullLookup({...q,...patch}),null);
  ctx.result=null;
  const data={mode:1,strict:true,target:stored.version,base,change,network:''};
  await archived.onmessage({data});
  assert.equal(archived.result.status,strict);
  await ctx.onmessage({data});
  const limit=limits.find(x=>x.index===index);
  if(limit){
   assert.deepEqual([sha256,native,strict,codes],[limit.digest,'INPUT_REJECTED','REVIEW',[]]);
   assert.deepEqual(Array.from(ctx.result.findings,f=>f.code),[limit.failure,...limit.reviews,'ROLLBACK_REQUIRED']);
  }
  const corrected=transport.get(index);
  if(corrected){
   const [proposal,code]=corrected;
   assert.deepEqual([sha256,native,strict,codes],[proposal,'MCPD_REJECTED','REVIEW',['01070734']]);
   assert.deepEqual(Array.from(archived.result.findings,f=>f.code),[code,'ROLLBACK_REQUIRED']);
   assert.deepEqual(Array.from(ctx.result.findings,f=>[f.code,f.level,f.source]),[
    [code,'FAIL','candidate'],['ROLLBACK_REQUIRED','FAIL','rollback']
   ]);
   assert.equal(ctx.result.findings[0].f5_reference.message_id,codes[0]);
   assert.deepEqual([ctx.result.forward_status,ctx.result.change_report.decision,ctx.result.rollback_gate.verified],
    ['FAIL','BLOCK',false]);
   transportChecks++;
  }
  const dependency=dependencies.get(index);
  if(dependency){
   const [code,id]=dependency;
   assert.deepEqual([native,strict,codes],['MCPD_REJECTED','REVIEW',[id]]);
   assert.deepEqual(Array.from(ctx.result.findings,f=>f.code),Array.from(archived.result.findings,f=>f.code));
   assert.deepEqual(Array.from(ctx.result.findings).filter(f=>f.level==='FAIL').map(f=>[f.code,f.source]),
    [[code,'candidate'],['ROLLBACK_REQUIRED','rollback']]);
   const issue=ctx.result.findings.find(f=>f.code===code);
   assert.match(issue.scope,/^Modeled empty lab inventory only\./);
   const evidence=issue.f5_reference;
   if(index===1085){
    assert.deepEqual(Array.from(evidence.observed_ids),['01020036','01020056']);
    assert.equal(evidence.message_id,undefined);
   }else assert.equal(evidence.message_id,id);
   assert.deepEqual([ctx.result.forward_status,ctx.result.change_report.decision,ctx.result.rollback_gate.verified],
    ['FAIL','BLOCK',false]);
   dependencyChecks.get(modules).push([index,sha256,code,id]);
  }
  // The current inventory can resolve more dependencies than the original
  // engine. Require the same input, two actual refusals and a pinned reason.
  const scoped=Array.from(ctx.result.findings).filter(f=>f.level==='FAIL'&&
   f.scope?.startsWith('Modeled empty lab inventory only.'));
  const resolved=!dependency&&strict==='REVIEW'&&scoped.length>0;
  if(resolved){
   const part=Math.floor(index/194),ordinal=index%194;
   const frozen=start.results.find(row=>row.part===part);
   assert.equal(frozen.inputs,paired[part].inputs);
   assert.ok(frozen.rows.every(row=>row.strict[ordinal]==='R'&&row.forecast[ordinal]==='R'));
   const refusal=refusalCodes[part]?.[ordinal];
   if(refusal){
    const [proposal,,findings]=refusal;
    assert.equal(sha256,proposal);
    assert.deepEqual([...new Set(scoped.map(f=>f.code))],findings);
    assert.equal(template,index===1058);
    if(template){
     // Only pool selection is checked. The ephemeral LDAP credential never
     // forms part of the evidence or establishes a working login.
     assert.deepEqual(findings,['LDAP_POOL_SELECTION']);
     assert.equal(ref.exact,false);
     assert.ok(change.includes('@EPHEMERAL@'));
    }
    for(const rows of paired[part].reports)assert.deepEqual(rows[ordinal],[1,native,...codes]);
   }else if([1103,1107].includes(index)){
    assert.deepEqual([native,codes,scoped.map(f=>f.code)],['SYNTAX_REJECTED',[],['AFM_LIST_FORMAT']]);
   }else assert.equal(native,'MCPD_REJECTED');
   assert.equal(digest(change),sha256);
   for(const rows of paired[part].reports){
    assert.deepEqual(rows[ordinal].slice(0,2),[1,native]);
   }
   assert.ok(scoped.every(f=>f.source==='candidate'));
   assert.deepEqual([ctx.result.forward_status,ctx.result.change_report.decision,ctx.result.rollback_gate.verified],
    ['FAIL','BLOCK',false]);
   (refusal?further:closures).get(modules).push([index,sha256,scoped.map(f=>f.code),native,codes]);
  }
  const profile=start.profiles.indexOf(modules),group=Math.floor(index/194),slot=index%194;
  const verified=inverseProof(group,slot)?.[2]&(1<<profile);
  if(verified){
   assert.deepEqual([native,strict,template],['ACCEPTED','REVIEW',false]);
   checkAccepted(group,slot,profile,ctx.result);
  }
  const expected=limit||corrected||dependency||resolved||[524,566].includes(index)?'FAIL':verified?'PASS':strict;
  assert.equal(ctx.result.status,expected);
  const result=await recordedMerge(base,change,modules,stored.version,ctx.result);
  if(index===284&&modules==='apm,ltm'){
   assert.match(result.message,/01020056.*repeat returned 01020036.*case 282/);
   assert.equal(result.blocked,true);
  }
  assert.equal(result.eligible,false);
  assert.equal(result.match,ref.exact);
  assert.equal(result.comparison.strict,expected);
  assert.equal(result.comparison.deploymentEnabled,false);
  if(template||native!=='ACCEPTED'||expected!=='PASS')assert.equal(result.blocked,true);
  if(native.endsWith('_REJECTED')){
   assert.equal(ctx.result.status,'FAIL',String(index));
   assert.equal(ctx.result.rollback_gate.verified,false);
   blockedRejections++;
  }
  if(earlierCodes.length)assert.match(result.message,/01020056.*01020036/);
  checks++;
 }
 assert.equal(checks,2706);
 assert.equal(blockedRejections,626);
 assert.equal(transportChecks,8);
 for(const rows of closures.values()){
  assert.equal(rows.length,135);
  assert.equal(digest(JSON.stringify(rows)),'45bd0dea78b63c7ca6f20e0f324851e363e3239d70a819fecf50642295997145');
 }
 for(const rows of further.values()){
  assert.equal(rows.length,24);
  assert.equal(digest(JSON.stringify(rows)),'09e06257b73abbc0284bce0268e3bd6b7da110f5215fcf6d5536f5a3e601fce1');
 }
 for(const rows of dependencyChecks.values()){
  assert.equal(rows.length,11);
  assert.equal(digest(JSON.stringify(rows)),'ff2aba4c098784a72ca4de2cbd53209de4d809f23f4a8d9ed84aafb5ec65f9e4');
 }
});
