import test from 'node:test';
import assert from 'node:assert/strict';
import {labBase} from '../public/rc91-tmsh.mjs';
import {profileFix} from '../public/rc91-profile-fix.mjs';
import {faststackEvidence} from '../public/rc91-faststack-builder.mjs';
import {orderVectors} from '../public/rc91-profile-orders.mjs';
import {inspect} from './rc91-transaction-replay.mjs';

const edit=row=>row.commands.join('\r\n').replaceAll('qa_ctl_','shop_').replaceAll('186:443','221:8443')
 .replace('node:443','node:9443').replace('2.186','2.215')+'\r\n';

test('custom profile suggestions preserve all non-profile bytes and carry no receipt',async t=>{
 let offered=0;
 for(const row of orderVectors){
  const proposal=edit(row);
  const report=await inspect(labBase,proposal);
  assert.equal(await faststackEvidence(labBase,proposal),null);
  const result=await profileFix(report,labBase,proposal,inspect);
  if(report.status!=='FAIL'){
   assert.equal(result,null,row.id);
   continue;
  }
  assert.ok(result,row.id);
  const fixed=orderVectors.find(r=>r.order===row.order&&r.form==='all');
  assert.equal(result.text,edit(fixed));
  assert.equal(result.recorded,false);
  assert.equal(result.deploymentEnabled,false);
  assert.equal(await faststackEvidence(labBase,result.text),null);
  offered++;
 }
 assert.equal(offered,82);
 t.diagnostic(offered+' custom proposals received modeled corrections');
});

test('wrong baseline, stale finding, missing object and failed inverse withhold a correction',async()=>{
 const text=edit(orderVectors.find(r=>r.id==='order-thcs-http'));
 const tx=await inspect(labBase,text);
 assert.ok(await profileFix(tx,labBase,text,inspect));
 for(const [base,proposal] of [[labBase+'\n',text],[labBase,text+' '],[labBase,text.replace('shop_node','other')]])
  assert.equal(await profileFix(tx,base,proposal,inspect),null);
 for(const change of [
  r=>{r.rollback_gate.verified=false},r=>{r.generated_rollback.script=''},
  r=>{r.generated_rollback.matches_baseline=false},r=>{r.change_report.sha256.proposal='0'.repeat(64)}
 ]){
  const tamper=async(b,t)=>{
   const r=await inspect(b,t);
   if(r.generated_rollback?.script&&r.steps.length===3)change(r);
   return r;
  };
  assert.equal(await profileFix(tx,labBase,text,tamper),null);
 }
 const missing=text.replace('pool /Common/shop_pool profiles','pool /Common/not_found profiles');
 assert.equal(await profileFix(await inspect(labBase,missing),labBase,missing,inspect),null);
});
