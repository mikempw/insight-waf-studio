// Exercise the actual builder and pinned offline worker. Display guidance
// must leave the original report and reverse-check verdict unchanged.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {compile,defaults} from '../public/policy.mjs';
import {bind,documentOf,edit} from '../public/document.mjs';
import {policyReviewFindings} from '../public/verification.mjs';

const original=documentOf(JSON.stringify(compile({...defaults(),mode:'blocking',paths:['/orders']})));
const draft=bind(edit(original,p=>{
 p['json-profiles']=[{name:'order-data',handleJsonValuesAsParameters:true,defenseAttributes:{maximumArrayLength:20}}];
}),{target:'urls',name:'/orders',protocol:'https',profile:'order-data'});
const worker={atob,TextEncoder,TextDecoder,postMessage:r=>worker.result=structuredClone(r)};
runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),worker);
async function review(before,after){
 worker.result=null;
 await worker.onmessage({data:{mode:5,strict:true,target:'17.5.1.6',base:before.raw,change:after.raw,network:''}});
 return worker.result;
}

test('builder methods, JSON profiles and URL bindings retain REVIEW with specific guidance in both directions',async()=>{
 const forward=await review(original,draft),reverse=await review(draft,original);
 const frozen=structuredClone([forward,reverse]);
 const rows=policyReviewFindings(forward,reverse,original.policy,draft.policy);
 assert.deepEqual([forward,reverse],frozen);
 for(const r of [forward,reverse]){
  assert.equal(r.status,'REVIEW');
  assert.equal(r.native_verified,false);
  assert.equal(r.compiled,false);
  assert.ok(r.compared);
 }
 assert.equal(rows.length,3);
 const at=label=>rows.find(f=>f.scopeLabel===label)?.message;
 assert.match(at('Draft · /policy'),/methods.*json-profiles.*sandbox BIG-IP/);
 assert.match(at('Draft · /policy/urls/0'),/urlContentProfiles.*header rule order/);
 assert.doesNotMatch(at('Original · /policy'),/json-profiles/);
 const recoveryOnly=policyReviewFindings(null,reverse,original.policy,draft.policy);
 assert.deepEqual(recoveryOnly.map(f=>f.scopeLabel).sort(),rows.map(f=>f.scopeLabel).sort());
});

test('editor diagnostics stay local to the affected document and section without echoing policy data',async()=>{
 const invalid=edit(draft,p=>{
  p['json-profiles'][0].defenseAttributes.maximumArrayLength=-1;
  p['json-profiles'].push(structuredClone(p['json-profiles'][0]));
  const rule=p.urls[0].urlContentProfiles[0];
  rule.headerOrder=4;
  rule.contentProfile.name='private-profile-marker';
  p.enforcementMode='transparent';
 });
 const forward=await review(original,invalid);
 const rows=policyReviewFindings(forward,null,original.policy,invalid.policy);
 const profile=rows.find(f=>f.scopeLabel==='Draft · /policy').message;
 const endpoint=rows.find(f=>f.scopeLabel==='Draft · /policy/urls/0').message;
 assert.match(profile,/Duplicate JSON profile name/);
 assert.match(profile,/valid nonnegative limit/);
 assert.match(endpoint,/JSON profile is missing/);
 assert.match(endpoint,/Confirm header order/);
 assert.doesNotMatch(JSON.stringify(rows),/private-profile-marker/);
 assert.doesNotMatch(rows.find(f=>f.scopeLabel==='Original · /policy').message,/Duplicate|missing|nonnegative/);
 assert.deepEqual(rows.find(f=>f.code==='WAF_TRANSPARENT'),forward.findings.find(f=>f.code==='WAF_TRANSPARENT'));
});

test('unknown fields and unrelated findings keep the original explanations',async()=>{
 const base=documentOf(JSON.stringify({policy:{name:'shop',enforcementMode:'blocking'}}));
 const other=edit(base,p=>{p.vendorExtension=true;p.template={name:'template',extra:true}});
 const result=await review(base,other);
 assert.equal(result.status,'REVIEW');
 assert.deepEqual(policyReviewFindings(result,null,base.policy,other.policy),result.findings);
 assert.deepEqual(policyReviewFindings(await review(base,base),null,base.policy,base.policy),[]);
});
