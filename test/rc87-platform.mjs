// The original files lacked explicit prior settings. A different baseline
// can exercise a bounded restoration without changing the historical verdict.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {platform} from './rc40-platform.mjs';
import {singletons} from './rc46-platform.mjs';
import {selectCases} from './ve-corpus.mjs';
import {replayBase} from './rc30-coverage.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const ldap=selectCases('apm-controls')[10].sha256;
const guest=selectCases().find(row=>row.module==='vcmp').sha256;
const settings=new Map(platform.map(row=>[row.sha256,row.module]));

export async function platformRemedies(cases,inputs,worker){
 const updates=[];
 const counts={matched:0,residue:0,unchanged:0,credentials:0,hardware:0};
 for(const [id,row] of cases){
  if(!['platform','credentials','hardware'].includes(row.reviewAction))continue;
  const change=inputs.get(id);
  const digest=hash(change);
  assert.equal(id,['17.5.1.6','0.0.25',row.modules,digest].join('/'));
  assert.deepEqual([row.version,row.build,row.status,row.verdict,row.rollback],
   ['17.5.1.6','0.0.25','ACCEPTED','REVIEW',0]);
  let guidance,control,example;
  if(row.reviewAction==='credentials'){
   assert.equal(digest,ldap);
   assert.ok(['apm,ltm','apm,asm,ltm'].includes(row.modules));
   assert.deepEqual(row.nativeRecovery,{method:'live',objects:1});
   counts.credentials++;
   guidance='The lab restored the LDAP declaration with a temporary value. For an isolated bind test, inject a disposable secret through protected custody. Check valid and denied binds, remove the test object, revoke the temporary secret and compare the original configuration. Keep the template blocked.';
  }else if(row.reviewAction==='hardware'){
   assert.equal(digest,guest);
   assert.equal(row.modules,'asm,ltm');
   assert.ok(!row.nativeRecovery&&row.sources.every(s=>s[0]==='VCMP'));
   counts.hardware++;
   guidance='Omit vCMP guest creation from Virtual Edition plans. On supported hardware, verify available slots and guest resources, snapshot the guest inventory, rehearse creation and removal, and confirm the inventory and host health return to baseline.';
  }else{
   const kind=settings.get(digest);
   const {outcome}=row.platformExercise;
   assert.ok(['matched','residue','unchanged'].includes(outcome));
   counts[outcome]++;
   const base=replayBase(id);
   const verify=async (original,undo)=>{
    worker.result=null;
    await worker.onmessage({data:{mode:undo===undefined?1:9,strict:true,base:original,network:'',change,
     target:undo===undefined?row.version:row.version+'\n'+undo}});
    const r=worker.result;
    assert.equal(r.native_verified,false);
    return r;
   };
   const historical=await verify(base);
   assert.equal(historical.status,'REVIEW',id);
   assert.equal(historical.rollback_gate.verified,false);
   assert.equal(historical.change_report.sha256.proposal,digest);
   assert.equal(historical.change_report.sha256.baseline,hash(base));
   example={base,change,modules:row.modules,sha256:digest,baseline:hash(base)};
   if(outcome==='matched'){
    assert.ok(kind==='ntp'||kind==='schedule');
    assert.ok(row.modules==='asm,ltm'||(kind==='schedule'&&row.modules==='asm,ltm,urldb'));
    assert.equal(row.nativeRecovery.method,row.modules.endsWith(',urldb')?'verify-only':'transaction');
    const [,before,,undo]=singletons.get(change.trim());
    const original=change.split(' {')[0]+' { '+before+' }';
    const explicit=base+original+'\n';
    const forward=await verify(explicit);
    assert.equal(forward.status,'PASS',id);
    assert.equal(forward.generated_rollback.script,undo+'\n');
    assert.equal(forward.generated_rollback.matches_baseline,true);
    assert.equal(forward.rollback_gate.verified,true);
    const supplied=await verify(explicit,undo);
    assert.equal(supplied.status,'PASS',id);
    assert.equal(supplied.manual_rollback.matches_baseline,true);
    assert.equal(supplied.rollback_gate.verified,true);
    assert.equal((await verify(base,undo)).rollback_gate.verified,false);
    control={original,undo};
    guidance='A separate offline replay restored the explicit prior setting '+original+' using '+undo+
     '. Confirm that exact original setting on the target before using the inverse. '+
     (kind==='ntp'?'Check time synchronization separately.':'Confirm the URL database license and download behavior separately.');
   }else if(outcome==='residue'){
    assert.ok(kind==='analytics'||kind==='sslo');
    assert.equal(row.modules,'asm,ltm');
    assert.ok(historical.findings.some(f=>f.code==='FIRST_USE_RESIDUE'));
    guidance=kind==='analytics'?
     'Keep first use blocked. Locate the original analytics global-settings stanza and record effective settings. A repeat with an existing empty stanza cannot establish recovery from an absent one.':
     'Keep first provisioning blocked. Plan a maintenance window and rehearse full restoration including the absence of the provisioning stanza. Verify configuration, traffic and readiness after restart.';
   }else{
    assert.equal(kind,'sslo');
    assert.ok(row.modules.split(',').includes('sslo'));
    assert.equal(row.nativeRecovery.method,'unchanged');
    example.nominal=hash(base+change);
    guidance='If the current SSLO level is nominal, remove this redundant step from the plan and verify the remaining changes. Never use level none as an inverse for a module that was already enabled.';
   }
  }
  updates.push({row,guidance,control,example});
 }
 assert.deepEqual(counts,{matched:3,residue:2,unchanged:2,credentials:2,hardware:1});
 for(const {row,guidance,control,example} of updates){
  row.guidance.unshift(guidance);
  if(control)row.baselineControl=control;
  if(example)row.platformExample=example;
 }
 return counts;
}
