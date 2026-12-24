import test from 'node:test';
import assert from 'node:assert/strict';
import {evaluateReadiness,readinessScope} from '../lib/rc47-readiness.mjs';

const now=1700000000000;
const plan={
  requestId:'request-1',author:'operator',target:'ve-a',operation:'ltm.pool.modify',probeCount:2,postProfile:'9'.repeat(64),expected:'7'.repeat(64),
  version:'17.5.1.6',build:'0.0.25',ha:'Standalone',profile:'a'.repeat(64),
  baseline:'b'.repeat(64),proposal:'c'.repeat(64),inverse:'d'.repeat(64),
  servicePlan:'e'.repeat(64),adapter:'f'.repeat(64)
};
const scope=readinessScope(plan);
const {target,version,build,ha,baseline,proposal,inverse,profile,servicePlan,adapter}=plan;
const applied=plan.expected;
const records={
  offline:{scope,at:now-4000,status:'PASS',strict:true,rollback:true,unresolved:0},
  native:{scope,validationOnly:true,deploymentApproved:false,reviewRequired:false,risk:'READY_FOR_REVIEW',expires:now+60000,at:now-4000,state:'verified',native:'NATIVE_PASS',agreement:'BOTH_PASS',
    unchanged:true,rehearsed:true,profile,proposal,inverse,fullBaseline:baseline},
  recovery:{scope,at:now-4000,method:'live',postProfile:plan.postProfile,before:baseline,applied,readback:applied,restored:baseline,
    partialFailureRestored:true,timeoutReconciled:true,baselineFailures:0,changeFailures:0,restorationFailures:0,serviceAfterApply:'PASS',serviceAfterRestore:'PASS'},
  qualification:{scope,at:now-4000,transport:'MCP',independentReview:'PASS',reviewer:'assessor',adapter,auditReady:true,recoveryReady:true},
  approval:{scope,at:now-3000,reviewer:'reviewer',authorized:true,decision:'APPROVED',purpose:'deployment',
    consumed:false,expires:now+50000},
  reservation:{scope,at:now-2500,target,adapter,epoch:profile,exclusive:true,ownersFenced:true,expires:now+10000},
  service:{scope,at:now-2000,target,servicePlan,status:'PASS',failedAttempts:0,required:2,passed:2},
  inspection:{scope,at:now-1000,target,ha,active:true,ready:true,settled:true,version,build,profile,baseline}
};
function blocked(p,e,t=now){
  const r=evaluateReadiness(p,e,t);
  assert.equal(r.deploymentEnabled,false);
  assert.ok(r.blockers.includes('PRODUCTION_DISABLED'));
  assert.ok(r.blockers.length>1);
}
test('complete synthetic evidence still cannot enable deployment',()=>{
  assert.deepEqual(evaluateReadiness(plan,records,now),{deploymentEnabled:false,blockers:['PRODUCTION_DISABLED']});
  assert.equal(scope,readinessScope(Object.fromEntries(Object.entries(plan).reverse())));
});
test('each plan field binds the receipts, unsupported contexts are excluded',()=>{
  for(const key of Object.keys(plan)){
    const changed={...plan,[key]:plan[key].length===64?'0'.repeat(64):'other'};
    assert.notEqual(readinessScope(changed),scope);
    blocked(changed,records);
  }
  for(const invalid of [null,{},[],{...plan,extra:true},{...plan,inverse:proposal},{...plan,ha:'Active'}])
    assert.equal(readinessScope(invalid),null);
  blocked(plan,null);
  blocked(plan,records,NaN);
});
test('each required receipt field fails closed when absent',()=>{
  for(const [name,row] of Object.entries(records)){
    for(const key of Object.keys(row)){
      const changed=structuredClone(records);
      delete changed[name][key];
      blocked(plan,changed);
    }
    for(const patch of [null,{...row,scope:'0'.repeat(64)},{...row,at:now+1},{...row,at:now-600000}])
      blocked(plan,{...records,[name]:patch});
  }
});
test('no credit for discarded changes, partial rollback, drift, stale approval or unhealthy service',()=>{
  for(const [name,patches] of Object.entries({
    native:[{rehearsed:false},{agreement:'UNKNOWN'},{inverse:proposal}],
    offline:[{unresolved:1},{rollback:'true'}],
    qualification:[{transport:'REST'},{adapter:baseline}],
    recovery:[{baselineFailures:1},{changeFailures:1},{restorationFailures:1},{method:'transaction'},{readback:baseline},{restored:applied},{timeoutReconciled:false},
      {partialFailureRestored:false},{serviceAfterRestore:'FAIL'}],
    approval:[{reviewer:'OPERATOR'},{purpose:'simulation'},{consumed:true},{expires:now},{at:now-5000}],
    service:[{failedAttempts:1},{passed:1},{required:0,passed:0},{servicePlan:adapter},{at:now-4000}],
    inspection:[{baseline:applied},{target:'ve-b'},{profile:baseline},{active:false},{at:now-3000}]
  }))for(const patch of patches)blocked(plan,{...records,[name]:{...records[name],...patch}});
  blocked(plan,records,now+29000);
})

test('rejects ambiguous receipts, unsettled reads and stale or mismatched management locks',()=>{
 for(const [name,patches] of Object.entries({
  inspection:[{settled:false},{running:applied}],
  reservation:[{epoch:''},{target:'ve-b'},{adapter:profile},{at:now-3500},{at:now-1000},
   {ownersFenced:false},{exclusive:false},{expires:now},{expires:now+300000}],
  qualification:[{reviewer:'OPERATOR'},{reviewer:''}]
 }))for(const patch of patches)blocked(plan,{...records,[name]:{...records[name],...patch}});
 for(const name in records){
  const entry={...records[name]};
  Object.defineProperty(entry,'at',{get(){assert.fail('getter executed')}});
  blocked(plan,{...records,[name]:entry});
  blocked(plan,{...records,[name]:{...records[name],conflict:true}});
 }
 blocked(plan,{...records,error:true});
});
