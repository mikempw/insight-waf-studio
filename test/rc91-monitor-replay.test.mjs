// The two trial sets are different operations: a creation and a creation
// followed by deletion inside the same transaction. Neither is a committed
// removal. A supplied inverse below is always a separate offline replay.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {monitorInputs,monitorVectors} from './rc91-monitor-vectors.mjs';
import {checkMonitorReceipt} from './rc91-protocol-trial.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {tmshForecast} from '../public/rc91-tmsh.mjs';
import {boundMergeRecovery,boundRecovery} from '../public/rollback-evidence.mjs';

const native=process.env.RC91_NATIVE_REPLAY==='1';
const digest=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
const profiles=['asm,ltm','apm,ltm'];
const inputs=await monitorInputs(),vectors=await monitorVectors();
const groups=['monitorwarn','monitorfix'];
const pins=[
 '0b4ff4a70bbcd485513941e0a64399a454727331c384d6b48e83d09c308cbd70',
 '157eb4b276efa77a8491b44196f824bf777d62299ef590d5e92f3e4e7cd2a774'
];

function held(tx){
 assert.equal(tx.change_report.decision,'BLOCK');
 assert.equal(tx.rollback_gate.verified,false);
 assert.equal(tx.generated_rollback.script,undefined);
 assert.equal(tx.native_verified,false);
}

for(const modules of profiles)test(modules+' · a warning allows a modeled removal diagnostic only for the original merge',
 {timeout:native?360000:60000},async()=>{
 const base=modeledBaseline(modules);
 const merge=editInspector(native,'merge').inspect,batch=editInspector(native).inspect;
 let omissions=0,wrong=0;
 for(const [i,{change,corrected}] of inputs.entries()){
  const warning=await merge(base,change);
  held(warning);
  assert.deepEqual([warning.status,warning.forward_status],['REVIEW','REVIEW']);
  assert.deepEqual(warning.findings.map(f=>f.code),['MONITOR_TIMING','ROLLBACK_REQUIRED']);
  const monitor=warning.findings[0].object;
  assert.match(monitor,/^ltm monitor (https?|tcp) \/Common\//);
  assert.deepEqual(warning.coverage.gaps.map(g=>[g.object,g.codes,g.removed]),[[monitor,['MONITOR_TIMING'],false]]);
  const order=warning.monitor_removal.ordered_objects;
  assert.deepEqual(warning.monitor_removal,{status:'MODELED_REMOVAL_ONLY',ordered_objects:order,
   matches_baseline:true,native_verified:false,deployment_enabled:false});
  assert.deepEqual(order.toSorted(),warning.changes.map(c=>c.object).sort());
  assert.ok(warning.changes.every(c=>c.action==='create'));
  assert.equal(await boundMergeRecovery(warning,base,change),false);
  const lines=order.map(object=>'delete '+object);
  const undo=lines.join('\n')+'\n';
  // Independently confirm the full removal set against the fixed TMSH
  // trial. Sibling nodes can be removed in a different order.
  const [original,combined,fixed]=vectors.slice(i*4,i*4+3);
  assert.deepEqual(combined.commands.slice(original.commands.length).toSorted(),lines.toSorted());
  for(const [inspect,bound,before,after] of [
   [merge,boundMergeRecovery,change,corrected],
   [batch,boundRecovery,original.commands.join('\n'),fixed.commands.join('\n')]
  ]){
   const tx=inspect===merge?warning:await inspect(base,before);
   held(tx);
   assert.equal(tx.status,'REVIEW');
   if(inspect===batch)assert.equal(tx.monitor_removal,undefined);
   const correctedTx=await inspect(base,after);
   assert.deepEqual([correctedTx.status,correctedTx.forward_status,correctedTx.rollback_gate.verified,
    correctedTx.change_report.decision,correctedTx.monitor_removal],['PASS','PASS',true,'REVIEW',undefined]);
   assert.equal(correctedTx.generated_rollback.script,undo);
   assert.ok(await bound(correctedTx,base,after));
   assert.equal(await bound(correctedTx,base,before),false);
   for(const proposal of [before,after]){
    const supplied=await inspect(base,proposal,undo);
    assert.equal(supplied.monitor_removal,undefined);
    assert.equal(supplied.rollback_gate.source,'supplied');
    assert.equal(supplied.manual_rollback.matches_baseline,true);
    assert.deepEqual(supplied.manual_rollback.residual_objects,[]);
    if(proposal===before){
     held(supplied);
     assert.equal(supplied.status,'REVIEW');
     assert.equal(supplied.manual_rollback.status,'REVIEW');
     assert.deepEqual(supplied.manual_rollback.coverage.gaps.map(g=>[g.object,g.codes,g.removed]),
      [[monitor,['MONITOR_TIMING'],true]]);
    }else{
     assert.deepEqual([supplied.status,supplied.manual_rollback.status,supplied.rollback_gate.verified,
      supplied.change_report.decision],['PASS','PASS',true,'REVIEW']);
    }
    for(const [j,line] of lines.entries()){
     for(const script of [lines.toSpliced(j,1),lines.with(j,line+'_missing')]){
      const result=await inspect(base,proposal,script.join('\n'));
      assert.deepEqual([result.status,result.monitor_removal,result.rollback_gate.verified,
       result.manual_rollback.matches_baseline,result.change_report.decision],['FAIL',undefined,false,false,'BLOCK']);
      assert.ok(result.manual_rollback.residual_objects.includes(line.slice(7)));
      if(script.length===lines.length)wrong++;
      else omissions++;
     }
    }
   }
  }
 }
 assert.deepEqual([omissions,wrong],[476,476]);
});

test('unmodeled companions, a preexisting monitor or a broken service invalidate the removal diagnostic',async()=>{
 const {inspect}=editInspector(native,'merge');
 for(const modules of profiles){
  const base=modeledBaseline(modules),{change}=inputs[6];
  const parent=inputs[0].change;
  const extra='ltm pool /Common/other { }\n';
  for(const [baseline,text] of [
   [base+change.split('\n')[0]+'\n',change],[base+extra,change],[base,change+extra],
   [base,change.replace('monitor /Common/health91_probe','monitor /Common/absent')],
   [base,change.replace('priority-group 5','priority-group 4')],
   [base,parent.replace('timeout 5','timeout invalid')],
   [base,parent.replace('timeout 5','timeout 5 timeout 16')],
   [base,parent.replace('defaults-from /Common/https','defaults-from /Common/absent')]
  ]){
   const tx=await inspect(baseline,text);
   assert.notEqual(tx.status,'PASS');
   held(tx);
   assert.equal(tx.monitor_removal,undefined);
  }
 }
});

for(const [group,key] of groups.entries())test(key+' · both paired transaction records retain their own outcome and forecast',
 {timeout:native?120000:30000},async()=>{
 const receipt=JSON.parse(readFileSync(new URL('rc91-ve-'+key+'.json',import.meta.url),'utf8'));
 assert.equal(digest(receipt),pins[group]);
 assert.deepEqual(await checkMonitorReceipt(key,receipt),receipt);
 const selected=vectors.filter(v=>v.id.includes('-corrected')===Boolean(group));
 assert.equal(receipt.vectorDigest,digest(selected));
 assert.deepEqual(receipt.profiles,profiles);
 assert.deepEqual([receipt.validationOnly,receipt.unchanged,receipt.rollbackVerified,
  receipt.serviceRecoveryVerified,receipt.deploymentEnabled],[true,true,false,false,false]);
 const {inspect}=editInspector(native);
 for(const [n,modules] of profiles.entries()){
  const base=modeledBaseline(modules);
  for(const [i,{id,commands}] of selected.entries()){
   const text=commands.join('\n'),tx=await inspect(base,text);
   const remove=id.endsWith('-remove'),row=receipt.reports[n][i];
   assert.equal(tx.monitor_removal,undefined);
   const forecast=await tmshForecast(tx,base,text,inspect);
   if(remove){
    assert.deepEqual(row,[id,'MCPD_REJECTED','01020036:3']);
    assert.equal(forecast,'REJECTION_RISK',id);
    assert.deepEqual([tx.status,tx.forward_status],['FAIL','FAIL']);
    held(tx);
    const code=text.includes('create ltm monitor https ')?'HTTPS_MONITOR_BATCH_RECOVERY':'MONITOR_BATCH_RECOVERY';
    const failures=tx.findings.filter(f=>f.level==='FAIL');
    assert.ok(failures.length>0,id);
    for(const f of failures){
     assert.equal(f.code,code,id);
     assert.equal(f.f5_reference.message_id,'01020036');
     assert.equal(commands[f.line-1],'delete '+f.object,id);
    }
   }else if(group===0){
    assert.deepEqual(row,[id,'UNCLASSIFIED','0:WARNING']);
    assert.equal(forecast,'WARNING_RISK',id);
    assert.equal(tx.status,'REVIEW');
    assert.ok(tx.findings.some(f=>f.code==='MONITOR_TIMING'));
    held(tx);
   }else{
    assert.deepEqual(row,[id,'ACCEPTED',null]);
    assert.equal(forecast,'ACCEPTANCE_POSSIBLE',id);
    assert.ok(await boundRecovery(tx,base,text));
   }
   assert.equal(await tmshForecast(tx,base,text+' ',inspect),'UNKNOWN');
   const altered=structuredClone(tx);
   altered.change_report.sha256.baseline='0'.repeat(64);
   assert.equal(await tmshForecast(altered,base,text,inspect),'UNKNOWN');
   assert.equal(await tmshForecast({...tx,strict:false},base,text,inspect),'UNKNOWN');
  }
 }
 for(const corrupt of [
  r=>r.vectorDigest='0'.repeat(64),r=>r.unchanged=false,r=>r.deploymentEnabled=true,
  r=>r.reports[1].pop(),r=>r.reports[0].reverse(),r=>r.profiles.reverse()
 ]){
  const bad=structuredClone(receipt);
  corrupt(bad);
  await assert.rejects(checkMonitorReceipt(key,bad));
 }
 await assert.rejects(checkMonitorReceipt(groups[1-group],receipt));
});
