// Reconcile every accepted REVIEW on the original profiles with the UI.
// Keep the independent access prediction sample outside the editor lookup.
import assert from 'node:assert/strict';
import test from 'node:test';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {start,readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {selectCases,prepareFull} from './ve-corpus.mjs';
import {acceptedReview} from '../public/rc88-accepted-review.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
test('all frozen accepted editor reviews explain the hold without granting deployment',{timeout:300000},async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 const inspect=async data=>{
  ctx.result=null;
  await ctx.onmessage({data});
  return structuredClone(ctx.result);
 };
 await prepareFull();
 const inventoryCounts={},inventoryInputs=new Set();
 const denyInputs=new Set();
 const seen=new Set(),held=new Set(),alternatives=new Set(),counts={};
 const version='17.5.1.6',build='0.0.25';
 let independent=0;
 for(const {part} of start.results){
  const receipt=readReceipt(part);
  for(const [i,{sha256,text:change}] of selectCases('rc88-full-asm-'+part).entries()){
   if(seen.has(sha256))continue;
   seen.add(sha256);
   if(receipt.reports[0][i][1]!=='ACCEPTED')continue;
   for(const peer of receipt.reports)assert.deepEqual(peer[i],[0,'ACCEPTED']);
   for(const modules of start.profiles){
    const base=modeledBaseline(modules);
    const ref=matrixLookup({version,build,modules,baselineSha256:hash(base),proposalSha256:sha256});
    if(part==='accessprobe'){
     assert.equal(ref,null);
     independent++;
     continue;
    }
    assert.equal(ref?.native,'ACCEPTED');
    if(ref.strict==='PASS')continue;
    assert.equal(ref.strict,'REVIEW');
    const proof=await acceptedReview({base,change,modules,version,build,keepSettingProfile:true},inspect);
    assert.ok(proof?.message,part+' #'+i+' '+modules);
    for(const result of [proof,proof.alternative].filter(Boolean)){
     assert.ok(result.blocked&&!result.eligible&&!result.deploymentEnabled&&!result.nativeVerified&&!result.rollbackVerified);
    }
    held.add(sha256);
    counts[proof.kind]=(counts[proof.kind]??0)+1;
    if(proof.inventory){
     const inv=proof.inventory;
     assert.equal(proof.kind,'STRUCTURAL_ONLY');
     assert.ok(!proof.alternative&&proof.structuralMatch&&Object.isFrozen(inv));
     assert.ok(inv.modeledRestoration&&inv.negativeControlRejected&&inv.blocked&&inv.serviceReason);
     for(const name of ['eligible','deploymentEnabled','nativeVerified','rollbackVerified'])assert.equal(inv[name],false);
     assert.ok(!('undo' in inv)&&!('script' in inv)&&!('change' in inv));
     assert.equal(inv.proposalSha256,sha256);
     assert.equal(inv.base,modeledBaseline(inv.modules));
     assert.notEqual(inv.base,base);
     assert.equal(inv.baselineSha256,hash(inv.base));
     assert.ok(modules.split(',').every(m=>inv.modules.split(',').includes(m)));
     assert.match(proof.message,/Deployment remains blocked/);
     if(inv.serviceCode==='APM_PAIR'){
      assert.equal(inv.modules,'apm,asm,ltm');
      assert.match(inv.serviceReason,/Deny/);
      assert.match(inv.serviceReason,/WAF/);
      denyInputs.add(part+'#'+i);
     }
     if(['ACCESS_DEPENDENCIES','DNS_FIREWALL_SITE'].includes(inv.secondaryCode)){
      const access=inv.secondaryCode==='ACCESS_DEPENDENCIES';
      assert.equal(inv.serviceCode,access?'ACCESS_PROFILE_REVIEW':'AFM_ATTACHMENT_REVIEW');
      assert.ok(inv.secondaryReason&&proof.message.includes(inv.secondaryReason));
      assert.equal(inv.setting,undefined);
      assert.equal(inv.modules.includes('afm'),/^security firewall policy /m.test(change));
      assert.equal(inv.modules.includes('gtm'),/^gtm wideip a /m.test(change));
      assert.equal(inv.modules.includes('apm'),access||modules==='apm,ltm');
      assert.equal(inv.modules.includes('asm'),change.includes('/Common/websecurity')||modules==='asm,ltm');
     }else if(inv.secondaryCode){
      assert.equal(inv.modules,'apm,asm,ltm');
      assert.equal(inv.serviceCode,'ACCESS_PROFILE_REVIEW');
      assert.ok(inv.secondaryReason&&proof.message.includes(inv.secondaryReason));
      assert.ok(inv.setting?.blocked&&!inv.setting.eligible&&!inv.setting.deploymentEnabled);
     }
     const key=[inv.serviceCode,inv.secondaryCode].filter(Boolean).join('+');
     const counts=inventoryCounts[key]??=[0,0];
     counts[0]++;
     counts[1]+=inv.omissions;
     inventoryInputs.add(sha256);
    }
    const alt=proof.alternative;
    if(!alt)continue;
    assert.ok(alt.strict&&alt.negativeControlRejected&&alt.undo);
    assert.ok(alt.base!==base||alt.change!==change);
    assert.equal(alt.baselineSha256,hash(alt.base));
    assert.equal(alt.proposalSha256,hash(alt.change));
    alternatives.add(sha256);
   }
  }
 }
 assert.deepEqual([...denyInputs].sort(),['accessfix#19','accessfix#20','accessfix#21','accessfix#22','accessfix#23',
  'tlsfix#16','tlsfix#25','tlsfix#26','tlsfix#27']);
 assert.equal(inventoryInputs.size,489);
 assert.deepEqual(inventoryCounts,{NO_BACKEND:[172,674],AFM_DETACHED:[6,4],
  DNS_SITE_ORDER:[30,308],DNS_SITE_METHOD:[12,134],DNS_QUERY_TRANSPORT:[18,216],
  DNS_WAF_SITE:[26,452],
  'ACCESS_PROFILE_REVIEW+ACCESS_DEPENDENCIES':[122,1286],
  'AFM_ATTACHMENT_REVIEW+DNS_FIREWALL_SITE':[136,2176],
  'ACCESS_PROFILE_REVIEW+SNAT':[4,36],
  'ACCESS_PROFILE_REVIEW+SNAT_MODE_REVIEW':[8,72],
  'ACCESS_PROFILE_REVIEW+SNAT_FAMILY':[10,90],
  'ACCESS_PROFILE_REVIEW+SNAT_DUPLICATE_REVIEW':[4,36],
  'ACCESS_PROFILE_REVIEW+PERSIST_DEFAULT':[2,16],
  'ACCESS_PROFILE_REVIEW+PERSIST_DUPLICATE_COOKIE':[2,16],
  ACCESS_PROFILE_REVIEW:[160,1300],APM_PAIR:[18,240],AFM_ATTACHMENT_REVIEW:[146,732]});
 assert.deepEqual([seen.size,independent,held.size,alternatives.size],[8880,54,1946,1021]);
 assert.deepEqual(counts,{OTHER_PROFILE:1837,CREDENTIAL_REQUIRED:2,SERVICE_CORRECTION:28,
  CURRENT_SETTING:12,FIRST_USE_BLOCKED:308,STRUCTURAL_ONLY:1374});
});
