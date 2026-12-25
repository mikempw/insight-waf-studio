// Keep batch acceptance, edit simulation and restoration independent.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {dnatIndex} from './rc91-protocol-index.mjs';
import {predictDnat} from './rc91-edit-replay.mjs';
import {pairedEdit} from '../public/rc91-tmsh.mjs';
import {dnatVectors} from '../public/rc91-dnat-vectors.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
const read=file=>readFileSync(file,'utf8').replaceAll('\r\n','\n');

export async function dnatAudit(native=false){
 const raw=read('test/rc91-dnat-plan.json');
 assert.equal(hash(raw),'a1b693b94e13a66debbca772eb4f537a566c4e734f6679b5fb6a9aed69d2298d');
 const original=JSON.parse(raw),current=await predictDnat(native);
 const receipt=read('test/rc91-ve-dnat.json');
 const {module}=dnatIndex(receipt);
 assert.equal(module,read('public/rc91-dnat-data.mjs'));
 assert.deepEqual({...original,worker:current.worker,rows:current.rows},current);
 const vectors=dnatVectors();
 assert.equal(current.rows.length,vectors.length);
 const counts={accepted:0,mcpd:0,staging:0,initialUnknown:0,initialMismatch:0,initialFalsePass:0,
  matched:0,reviews:0,verified:0,wrong:0,omitted:0};
 for(const [i,{id,commands}] of vectors.entries()){
  const proposal=commands.join('\n');
  const ref=await pairedEdit(proposal);
  assert.ok(ref?.edit&&ref.validationOnly&&ref.unchanged,id);
  for(const k of ['deploymentEnabled','rollbackVerified','nativeVerified','eligible','reentryAuthorized'])
   assert.equal(ref[k],false,id);
  assert.equal(ref.id,id);
  assert.equal(ref.count,commands.length);
  assert.equal(await pairedEdit(commands.slice(4).join('\n')),null);
  const prior=original.rows[i],now=current.rows[i];
  for(const row of [prior,now]){
   assert.equal(row.id,id);
   assert.equal(row.proposal,hash(proposal));
  }
  const accepted=ref.bucket==='A';
  const forecast=accepted?'ACCEPTANCE_POSSIBLE':'REJECTION_RISK';
  if(prior.batch.forecast==='UNKNOWN')counts.initialUnknown++;
  else if(prior.batch.forecast!==forecast)counts.initialMismatch++;
  if(!accepted&&prior.batch.status==='PASS')counts.initialFalsePass++;
  if(accepted){
   counts.accepted++;
   assert.notEqual(now.batch.status,'FAIL',id);
  }else{
   if(ref.bucket==='R')counts.mcpd++;
   else{
    assert.ok(ref.commandRefused&&ref.position===5,id);
    counts.staging++;
   }
   const alt=await pairedEdit(ref.alternative);
   assert.equal(alt?.bucket,'A',id);
   assert.equal(alt.id.split('-')[0],id.split('-')[0]);
   assert.notEqual(now.batch.status,'PASS',id);
   assert.notEqual(now.edit.status,'PASS',id);
  }
  assert.equal(now.batch.forecast,forecast,id);
  counts.matched++;
  if(now.batch.status==='REVIEW')counts.reviews++;
  if(/-(?:implicit|partial)-/.test(id)){
   assert.equal(now.edit.status,'FAIL',id);
   assert.ok(now.edit.codes.includes('ROLLBACK_REQUIRED'),id);
   counts.omitted++;
  }
  if(now.inverse){
   assert.ok(accepted,id);
   const wrong=id.endsWith('-wrong'),implicit=id.endsWith('-implicit-reverse');
   assert.equal(now.inverse.verified,!wrong&&!implicit,id);
   if(wrong||implicit){
    assert.ok(now.inverse.codes.includes('ROLLBACK_INCOMPLETE'),id);
    if(wrong)counts.wrong++;
   }else counts.verified++;
  }
 }
 return {perProfile:counts,pairedObservations:2*vectors.length,trafficVerified:false,committedRecovery:false,deploymentEnabled:false};
}
if(import.meta.main)console.log(await dnatAudit(process.argv.includes('--native')));
