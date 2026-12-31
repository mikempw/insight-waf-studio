// Historical appliance receipts only. A successful command does not
// establish WAF traffic behavior, the policy's content or a live grant.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {hash} from '../lib/live-verify.mjs';
import {splitWaf107} from './waf107-split.mjs';
import {wafBindFixture} from './waf107-bind.mjs';
import {wafPolicyFixture} from './waf107-policy.mjs';

const {version,build,modules,detached,service}=splitWaf107();
const base={result:'OBSERVED',status:'RESTORED',version,build,modules,
 reconciled:false,cleanup:true,disposableCopy:true,trafficVerified:false,
 productionApproved:false,deploymentEnabled:false};

const recorded=[
 ['split',1,'e66a3279',wafBindFixture()],
 ['direct',1,'bbb37423',wafPolicyFixture()],
 ['split',2,'3c4a595d5d992acaf607283f3632cdab238eec48',wafBindFixture()],
 ['direct',2,'3c4a595d5d992acaf607283f3632cdab238eec48',wafPolicyFixture()],
];
const unique=new Set();
for(const [op,slot,revision,scope] of recorded){
 test('recorded WAF '+op+' trial on VE '+slot+' restored both inventories without reconciliation',()=>{
  const path='../evidence/waf-107-'+op+'-'+slot+'.json';
  const r=JSON.parse(readFileSync(new URL(path,import.meta.url)));
  const {source,grant,trial,started,guards,finished,result}=r;
  assert.deepEqual(r,{version:'1.07',slot,source,grant,trial,started,guards,finished,result,
   grantClosed:true,managementRestored:true,baselineMatched:true});
  assert.match(source,/^[a-f0-9]{40}$/);
  assert.ok(source.startsWith(revision));
  for(const value of [trial,grant,scope])assert.match(value,/^[a-f0-9]{64}$/);
  assert.ok(grant!==trial&&!unique.has(grant));
  unique.add(grant);
  assert.equal(guards.length,op==='split'?6:5);
  const stamps=[started,...guards,finished];
  assert.ok(stamps.every((stamp,i)=>Number.isSafeInteger(stamp)&&stamp>0&&(!i||stamp>stamps[i-1])));
  assert.ok(finished-started<2700000);
  if(op==='split'){
   assert.deepEqual(result,{...base,scope,policy:hash(detached.change),proposal:hash(service.change),
    inverse:hash(service.rollback),remove:hash(detached.rollback),policyUnchanged:true,
    enforcementModes:['transparent','transparent','transparent'],postStateInverses:['CLEAN','CLEAN'],
    strictService:'REVIEW',offlineRollbackVerified:false});
  }else{
   assert.equal(op,'direct');
   assert.deepEqual(result,{...base,scope,proposal:hash(detached.change),inverse:hash(detached.rollback),
    family:'waf-policy',method:'tmsh-create',requested:'disabled',observed:'disabled',enforcementMode:'transparent',
    matched:true,exportModeCompared:true,identityVerified:true,policyContentVerified:false,
    postStateInverse:'CLEAN',inverseOnly:true,offlineRollbackVerified:true,serviceAttached:false});
  }
 });
}
