// Keep batch acceptance, edit simulation and restoration independent.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {dnatwordsVectors} from '../test/rc91-dnatwords-vectors.mjs';
import {dnatIndex,dnatwordsIndex} from './rc91-protocol-index.mjs';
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

export async function wordAudit(native=false){
 const raw=read('test/rc91-dnatwords-plan.json');
 assert.equal(hash(raw),'c730f89de33984210121dc2f49b90d374de637a877e87f5081bbf6e32cc200a8');
 const original=JSON.parse(raw),current=await predictDnat(native,true);
 assert.deepEqual({...original,worker:current.worker,rows:current.rows},current);
 const {module,index}=dnatwordsIndex(read('test/rc91-ve-dnatwords.json'));
 assert.equal(module,read('public/rc91-dnatwords-data.mjs'));
 const counts={accepted:0,staging:0,originalUnknown:0,strictFalseRejections:0,held:0};
 const vectors=dnatwordsVectors();
 assert.equal(vectors.length,30);
 for(const [i,{id,commands}] of vectors.entries()){
  const text=commands.join('\n'),ref=await pairedEdit(text);
  assert.ok(ref?.edit&&ref.validationOnly&&ref.unchanged&&!ref.nativeVerified&&
   !ref.eligible&&!ref.deploymentEnabled&&!ref.rollbackVerified,id);
  assert.equal(ref.id,id);
  assert.equal(ref.count,5);
  assert.equal(await pairedEdit(commands.at(-1)),null);
  const prior=original.rows[i],now=current.rows[i];
  for(const row of [prior,now]){
   assert.equal(row.id,id);
   assert.equal(row.proposal,hash(text));
  }
  const accepted=ref.bucket==='A';
  const target=accepted?'ACCEPTANCE_POSSIBLE':'REJECTION_RISK';
  if(prior.batch.forecast==='UNKNOWN')counts.originalUnknown++;
  else assert.equal(prior.batch.forecast,target,id);
  if(accepted&&prior.batch.status==='FAIL')counts.strictFalseRejections++;
  assert.equal(prior.batch.status,accepted?'PASS':'FAIL',id);
  assert.equal(now.batch.forecast,target,id);
  if(accepted){
   counts.accepted++;
   assert.notEqual(now.batch.status,'FAIL',id);
   if(now.batch.status==='REVIEW')counts.held++;
  }else{
   assert.ok(ref.commandRefused&&ref.syntaxRefused&&ref.position===5,id);
   assert.equal(index.rows[hash(text)][6],'5:SYNTAX');
   counts.staging++;
   assert.equal(now.batch.status,'FAIL',id);
   assert.equal(now.edit.status,'FAIL',id);
   const alternative=await pairedEdit(ref.alternative);
   assert.equal(alternative?.bucket,'A');
   assert.equal(alternative.id.split('-')[1],id.split('-')[1]);
   assert.ok(/ (enabled|disabled)$/.test(ref.alternative));
  }
 }
 return {perProfile:counts,pairedObservations:2*vectors.length,committedRecovery:false,trafficVerified:false};
}

if(import.meta.main){
 const native=process.argv.includes('--native');
 console.log(await dnatAudit(native));
 console.log(await wordAudit(native));
}
