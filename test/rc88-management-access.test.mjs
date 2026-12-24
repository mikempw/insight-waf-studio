// Synthetic snapshots and coordinator only. No installed broker or VE access.
import test from 'node:test';
import assert from 'node:assert/strict';
import {fixture} from './rc75-approval-fixture.mjs';
import {assessManagementAccess} from '../lib/rc88-management-access.mjs';

function setup(t){
 const {receipt:{policy},run,lease}=fixture(t);
 const {inventory,journalDigest,pair}=policy;
 const snapshot={path:'/private/journal.sqlite',ids:[1n,2n,3n].map(n=>[0n,n,4n,5n,6n]),
  summary:{watermark:500,dispositions:0,quarantined:2,controllerHolds:0},
  binding:structuredClone({inventory,journalDigest,pair})};
 const calls=[];
 function assess({read=()=>snapshot,installed=true,exchange=()=>'BOUND',clock=()=>750}={}){
  const result=assessManagementAccess(read,()=>({installed,policy,exchange(action,data){
   calls.push({action,data});
   return exchange();
  }}),clock);
  assert.deepEqual(result,{status:'HOLD',reason:result.reason,
   preflightBound:result.reason==='BOUND_ONLY_EXTERNAL_EXCLUSION_REQUIRED',exclusiveWriterProven:false,
   historicalRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false});
  assert.doesNotMatch(JSON.stringify(result),/sqlite|private|[a-f0-9]{64}/);
  assert.ok(calls.every(c=>c.action==='preflight'));
  return result.reason;
 }
 return {assess,policy,snapshot,calls,run,lease};
}

test('signed preflight confirms binding only, before or after historical disposition',async t=>{
 const {run,lease,snapshot,assess,calls}=setup(t);
 const body=await run('preflight',snapshot.binding,(action,data,nonce)=>lease(action,data,nonce,'BOUND',750));
 for(const dispositions of [0,1]){
  snapshot.summary.dispositions=dispositions;
  assert.equal(assess({exchange:()=>body}),'BOUND_ONLY_EXTERNAL_EXCLUSION_REQUIRED');
 }
 assert.deepEqual(calls,[0,1].map(()=>({action:'preflight',data:snapshot.binding})));
});

test('unavailable originals, identity drift and mismatched or uninstalled policy fail before exchange',t=>{
 const {assess,snapshot,calls,policy}=setup(t);
 for(const patch of [{watermark:751},{watermark:null},{quarantined:1},{dispositions:2}]){
  assert.equal(assess({read:()=>({...snapshot,summary:{...snapshot.summary,...patch}})}),'ORIGINAL_PAIR_UNCONFIRMED');
 }
 assert.equal(assess({read:()=>({...snapshot,ids:[]})}),'ORIGINAL_PAIR_UNCONFIRMED');
 assert.equal(assess({read:()=>({...snapshot,summary:{...snapshot.summary,controllerHolds:1}})}),'CONTROLLER_HELD');
 assert.equal(assess({installed:false}),'INSTALLED_AUTHORITY_UNCONFIRMED');
 for(const patch of [{inventory:'a'.repeat(64)},{journalDigest:'b'.repeat(64)},{pair:[...policy.pair].reverse()}]){
  assert.equal(assess({read:()=>({...snapshot,binding:{...snapshot.binding,...patch}})}),'INSTALLED_AUTHORITY_UNCONFIRMED');
 }
 policy.coordinator=policy.broker;
 assert.equal(assess(),'INSTALLED_AUTHORITY_UNCONFIRMED');
 assert.equal(calls.length,0);
});

test('lost lock, unsolicited grants or substituted coordinator replies cannot satisfy preflight',async t=>{
 const {assess,policy,run,lease,snapshot}=setup(t);
 for(const value of ['LOST',true,{exclusive:false},{exclusive:true,ownersFenced:true,independentCustody:true},
  {body:'BOUND',lockHeld:true},null]){
  assert.equal(assess({exchange:()=>value}),'PREFLIGHT_UNCONFIRMED');
 }
 await assert.rejects(run('preflight',snapshot.binding,(action,data,nonce)=>lease(action,data,nonce+'x','BOUND',750)));
 assert.equal(assess({exchange(){throw Error('private lock lost')}}),'PREFLIGHT_UNCONFIRMED');
 assert.equal(assess({exchange(){policy.inventory='c'.repeat(64);return 'BOUND'}}),'PREFLIGHT_UNCONFIRMED');
});

test('slow or regressing clocks and in-place changes invalidate a bound reply',t=>{
 const {assess,snapshot}=setup(t);
 for(const times of [[750,749],[750,751,750],[750,751,10750],[750,751,752,10750],[750,751,752,751]]){
  assert.match(assess({clock:()=>times.shift()}),/^(PREFLIGHT_UNCONFIRMED|CONTROLLER_CHANGED_OR_STALE)$/);
 }
 for(const mutate of [()=>snapshot.ids[1][2]++,()=>snapshot.summary.dispositions++,
  ()=>snapshot.binding.pair[0][0]='0'.repeat(64)]){
  assert.equal(assess({exchange(){mutate();return 'BOUND'}}),'CONTROLLER_CHANGED_OR_STALE');
 }
});
