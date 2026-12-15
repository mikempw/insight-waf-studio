import {test} from 'node:test';
import assert from 'node:assert/strict';
import {bridge,controller} from '../sandbox.mjs';

function fixture(writes=true){
  const sent=[],session={id:'abc12345',state:'ready',records:1,capture_gaps:0,cleanup_verified:true,seconds_left:120};
  const status={session,mode:'live',busy:false,production_applied:false,recovery_required:false,operation:{state:'complete'}};
  const snapshot={'/mgmt/tm/asm/policies/apolicy':'a'.repeat(64)};
  const b=bridge(async(path,body)=>{
    if(path==='/api/status')return status;
    if(path==='/api/snapshots')return snapshot;
    assert.equal(path,'/api/test');sent.push(body);return {queued:true};
  },writes);
  return {b,sent,status,session,snapshot,action:(op,body={},user='one')=>b.action(op,body,user,()=>true)};
}
test('sandbox origin and action restrictions',async()=>{
  assert.equal(controller({}),null);
  assert.throws(()=>controller({REPLAY_CONTROLLER:'http://bad'}));
  const {action,sent}=fixture(false);
  assert.equal((await action('status')).writes,false);
  for(const op of ['review','start','capture','test','cancel','setup','ingest','recover'])await assert.rejects(action(op,{mode:'blocking'}));
  assert.equal(sent.length,0);
});
test('single-use review is session-bound, rechecked and limited to a mode patch',async()=>{
  const {action,sent,session}=fixture();
  const {ticket}=await action('review',{mode:'blocking'});
  const req={confirm:session.id,ticket,proposal:{untrusted:true},mode:'transparent'};
  await assert.rejects(action('test',req,'other'));
  await action('test',req);
  await assert.rejects(action('test',req));
  assert.equal(sent.length,1);
  assert.deepEqual(sent[0].proposal.operations,[{op:'patch',path:'/mgmt/tm/asm/policies/apolicy',expected_hash:'a'.repeat(64),body:{enforcementMode:'blocking'}}]);
});
test('reject stale, busy, expired, unverified, incomplete and recovery-required sandbox sessions',async()=>{
  for(const change of [x=>x.session.id='other-session',x=>x.status.busy=true,x=>x.session.seconds_left=1,x=>x.session.cleanup_verified=false,x=>x.session.capture_gaps=1,x=>x.status.recovery_required=true,x=>x.snapshot['/mgmt/tm/asm/policies/apolicy']='b'.repeat(64),x=>x.b.logout('one')]){
    const x=fixture();const {ticket,session}=await x.action('review',{mode:'transparent'});
    change(x);await assert.rejects(x.action('test',{ticket,confirm:session}));assert.equal(x.sent.length,0);
  }
});
test('sandbox status drops untrusted private fields and requires evidence before showing PASS',async()=>{
  const {session,action}=fixture();
  const good={valid:true,status:200,backend:'secret'};
  session.report={verdict:'PASS',production_applied:false,cases:[{lanes:{baseline:good,candidate:good}}]};
  assert.equal((await action('status')).verdict,'INCONCLUSIVE');
  session.report.sandbox_restored=true;
  const result=await action('status');
  assert.equal(result.verdict,'PASS');assert(!JSON.stringify(result).includes('secret'));
  session.report.cases=[];assert.equal((await action('status')).verdict,'INCONCLUSIVE');
});
