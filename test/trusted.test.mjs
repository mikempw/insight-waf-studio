import {transactionEvidence} from './rc72-evidence.mjs';
import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync,existsSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {trustedLab} from '../trusted.mjs';
import {allowed} from '../access.mjs';
const env={STUDIO_VERIFY_VE:'yes',VE_HOST:'192.0.2.52',BIND:'127.0.0.1',VE_USER:'operator',VE_PINS:'/private/pins',VE_KEY:'/private/id'};
const base='ltm node /Common/test { address 192.0.2.12 connection-limit 10 }\n';
const profile={schema:'bigip-offline/lab-v1',ltm_level:'nominal',transport:'interactive',
  account_sha256:'a'.repeat(64),network_sha256:'b'.repeat(64),running_sha256:'c'.repeat(64),
  ha:'Standalone',permission_probe:'read-and-discard',target:'17.5.1.6',build:'0.0.25',ltm_sha256:createHash('sha256').update(base).digest('hex')};
const change='modify ltm node /Common/test connection-limit 11',confirm='192.0.2.52';
const inverse='modify ltm node /Common/test connection-limit 10\n';
const scope=createHash('sha256').update(JSON.stringify(profile,Object.keys(profile).sort())).digest('hex');
const good={status:'NATIVE_PASS',native_verified:true,unchanged:true,profile_sha256:scope};
function mock({beforeSend,afterSend,afterCompare,override={},nativeScope=scope,rehearsal=good,script=inverse,decision='REVIEW',rollback=true,drift=false,match=true,hash=profile.ltm_sha256}={}){
  let valid=true;
  const calls=[];
  const lab=trustedLab(env,()=>valid,async a=>{
    calls.push(a);
    if(a[0]==='lab-probe')return {profile:{...profile,ltm_sha256:hash,...override},status:'REVIEW',base,sent:0};
    assert.equal(readFileSync(a[1],'utf8'),base);
    assert.equal(readFileSync(a[2],'utf8'),change);
    if(a[0]==='transaction'){
      const tx=transactionEvidence(base,change,inverse,decision);
      tx.rollback_gate.verified=rollback;
      beforeSend?.(tx);
      return tx;
    }
    assert.equal(a[0],'compare-on-trusted-device');
    assert.equal(a[3],'operator@192.0.2.52');
    assert.equal(a.at(-1),'--transaction');
    afterCompare?.();
    const offline=transactionEvidence(base,change,script,decision);
    afterSend?.(offline);
    return {mode:'trusted-comparison',status:decision==='REVIEW'?'REVIEW':'PASS',forward_comparison_status:'PASS',same_baseline_verified:!drift,native_verified:match,agreement:match?'BOTH_PASS':'INCONCLUSIVE',rehearsal,device:{native_verified:match,profile_sha256:nativeScope,status:match?'NATIVE_PASS':'NATIVE_INCONCLUSIVE',unchanged:!drift},offline};
  });
  return {lab,calls,expire(){valid=false}};
}
test('local administrator only, no arbitrary destination or unconfigured lab',async()=>{
  for(const op of ['verify/inspect','verify/compare']){
    for(const role of ['operator','analyst','auditor'])assert.equal(allowed(role,op,{}),false);
    assert.equal(allowed('admin',op,{}),true);
  }
  for(const host of [undefined,'','example.invalid','192.0.2.52,192.0.2.53','192.0.2.300'])
    assert.throws(()=>trustedLab({...env,VE_HOST:host},()=>true));
  assert.throws(()=>trustedLab({...env,BIND:'0.0.0.0'},()=>true));
  await assert.rejects(trustedLab({},()=>true).action('inspect',{},'a'));
  const {lab,calls}=mock();
  await assert.rejects(lab.action('inspect',{host:'other'},'a'));
  assert.equal(calls.length,0);
  await assert.rejects(mock({hash:'wrong'}).lab.action('inspect',{},'a'));
});
test('one use, session-bound confirmation and private temporary files',async()=>{
  const {lab,calls}=mock();const {id}=await lab.action('inspect',{},'a');
  const send=(arg={},who='a')=>lab.action('compare',{id,change,confirm,...arg},who);
  await assert.rejects(send({},'b'));await assert.rejects(send({confirm:'other'}));await assert.rejects(send({base:'changed'}));
  assert.equal(calls.length,1);
  assert.equal((await send()).state,'verified');
  await assert.rejects(send());assert.equal(calls.length,3);
  for(const path of [calls[2][1],calls[2][2],calls[2].at(-2)])assert(!existsSync(path));
});
test('forward acceptance alone cannot clear inverse or identity failures',async()=>{
  for(const opts of [{rehearsal:null},{rehearsal:{...good,unchanged:false}},{rehearsal:{...good,native_verified:false}},
      {rehearsal:{...good,status:'NATIVE_NONZERO'}},{rehearsal:{...good,profile_sha256:'other'}},{script:'different'}]){
    const {lab}=mock(opts);
    const {id}=await lab.action('inspect',{},'a');
    assert.equal((await lab.action('compare',{id,change,confirm},'a')).state,'blocked');
  }
});
test('risk and failed reverse verification prevent native comparison',async()=>{
  for(const opts of [{decision:'BLOCK'},{decision:'NO_CHANGE'},{rollback:false}]){
    const {lab,calls}=mock(opts);const {id}=await lab.action('inspect',{},'a');
    await assert.rejects(lab.action('compare',{id,change,confirm},'a'));
    assert.equal(calls.length,2);assert(!existsSync(calls[1][1]));
  }
});
test('drift, inconclusive results and expired sessions cannot pass',async()=>{
  for(const opts of [{drift:true},{match:false},{expired:true}]){
    const {lab,expire}=mock(opts);const {id}=await lab.action('inspect',{},'a');
    if(opts.expired)expire();
    const r=lab.action('compare',{id,change,confirm},'a');
    if(opts.match===false)assert.equal((await r).state,'blocked');else await assert.rejects(r);
  }
});
import {restoreDraft} from '../public/verification.mjs';
test('policy rollback restores exact text including large integers, insertions and deletions',()=>{
  const base='{"policy":{"name":"legacy","type":"security","opaque":123456789123456789}}\n';
  for(const candidate of [base,base.replace('legacy','another name'),base.trim(),'{"name":"new","type":"security"}']){
    assert.equal(restoreDraft(base,candidate).raw,base);
  }
});

test('both native profile digests must match the original complete profile',async()=>{
  for(const override of [{running_sha256:null},{network_sha256:'unknown'},{schema:'other'},{transport:'other'}])
    await assert.rejects(mock({override}).lab.action('inspect',{},'a'),/Invalid lab profile/);
  const nativeScope='f'.repeat(64);
  const {lab}=mock({nativeScope,rehearsal:{...good,profile_sha256:nativeScope}});
  const {id}=await lab.action('inspect',{},'a');
  const r=await lab.action('compare',{id,change,confirm},'a');
  assert.equal(r.state,'blocked');
  assert.equal(r.rehearsed,false);
});
test('snapshot expiry during native verification invalidates result',async t=>{
  const now=Date.now();
  const clock=t.mock.method(Date,'now',()=>now);
  const {lab}=mock({afterCompare:()=>clock.mock.mockImplementation(()=>now+600000)});
  const {id}=await lab.action('inspect',{},'a');
  await assert.rejects(lab.action('compare',{id,change,confirm},'a'),/post-check/);
});
test('native acceptance binds both baseline hashes but never approves deployment',async()=>{
  for(const decision of ['REVIEW','READY_FOR_REVIEW']){
    const {lab}=mock({decision});
    const {id,expires}=await lab.action('inspect',{},'a');
    const r=await lab.action('compare',{id,change,confirm},'a');
    assert.equal(r.state,'verified');
    assert.equal(r.profile,scope);
    assert.equal(r.baseline,profile.ltm_sha256);
    assert.equal(r.fullBaseline,profile.running_sha256);
    assert.equal(r.expires,expires);
    assert.equal(r.validationOnly,true);
    assert.equal(r.deploymentApproved,false);
    assert.equal(r.reviewRequired,decision==='REVIEW');
  }
});

test('contradictory rollback evidence blocks both local dispatch and the comparison result',async()=>{
 for(const mutate of [
   t=>t.cancelled=true,t=>t.forward_status='FAIL',t=>t.rollback_gate.status='BLOCKED',
   t=>t.rollback_gate.source='supplied',t=>t.rollback_gate.required=false,
   t=>t.generated_rollback.command_count=0,t=>t.generated_rollback.status='FAIL',
   t=>t.rollback.residual_objects.push('unexpected'),t=>t.rollback.matches_baseline=false,
   t=>t.change_report.sha256.rollback='a'.repeat(64),t=>t.change_report.sha256.proposal='b'.repeat(64),
   t=>t.change_report.sha256.baseline='c'.repeat(64),t=>delete t.rollback
 ]){
   for(const phase of ['beforeSend','afterSend']){
     const {lab,calls}=mock({[phase]:mutate});
     const {id}=await lab.action('inspect',{},'a');
     const result=lab.action('compare',{id,change,confirm},'a');
     if(phase==='beforeSend'){
       await assert.rejects(result,/Verification blocked/);
       assert.equal(calls.length,2);
     }else assert.equal((await result).state,'blocked');
   }
 }
});

test('the trusted route withholds a known combined HTTPS monitor rejection before transport',async()=>{
 const {lab,calls}=mock();
 const {id}=await lab.action('inspect',{},'a');
 const commands='create ltm monitor https /Common/qa_health defaults-from /Common/https interval 5 timeout 16\ndelete ltm monitor https /Common/qa_health';
 await assert.rejects(lab.action('compare',{id,change:commands,confirm},'a'),/01020036/);
 assert.equal(calls.length,1);
 await assert.rejects(lab.action('compare',{id,change,confirm},'a'),/Inspect the lab again/);
});
