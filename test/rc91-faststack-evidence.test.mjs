import assert from 'node:assert/strict';
import test from 'node:test';
import {read,inspect,hash} from './rc91-transaction-replay.mjs';
import {faststackScopes} from './rc91-faststack-scopes.mjs';
import {checkFaststackReceipt} from './rc91-protocol-trial.mjs';
import {faststackIndex} from '../scripts/rc91-faststack-index.mjs';
import {labBase} from '../public/rc91-tmsh.mjs';
import {faststackVectors} from '../public/rc91-faststack-vectors.mjs';
import {pairedFaststack} from '../public/rc91-faststack-evidence.mjs';
import data from '../public/rc91-faststack-data.mjs';
import {faststackDraft} from '../public/rc91-faststack-builder.mjs';

const all=faststackVectors();

test('publish only paired validation evidence for the four exact transaction sets',async()=>{
 assert.deepEqual(await faststackIndex(),data);
 for(const key of faststackScopes){
  const original=JSON.parse(read('test/rc91-ve-'+key+'.json'));
  for(const edit of [
   r=>r.deploymentEnabled=true,r=>r.validationOnly=false,r=>r.unchanged=false,
   r=>r.profiles.reverse(),r=>r.profiles[0]=r.profiles[1],r=>r.reports[1].shift(),
   r=>r.reports[0].reverse(),r=>r.reports[1][0][0]='renamed',r=>r.reports[0][0][1]='OK',
   r=>r.rollbackVerified=true,r=>r.quarantines=0,r=>r.build='0.0.26'
  ]){
   const copy=structuredClone(original);
   edit(copy);
   assert.throws(()=>checkFaststackReceipt(key,copy));
  }
  assert.throws(()=>checkFaststackReceipt(faststackScopes.find(k=>k!==key),original));
 }
 const proposal=all[0].commands.join('\n');
 for(const patch of [null,{},proposal+' ',proposal+'\n',proposal.replaceAll('\n','\r\n'),
  proposal.replace('qa_fp_','other_'),proposal.split('\n').reverse().join('\n')])
  assert.equal(await pairedFaststack(patch),null);
 const digest=hash(proposal),before=structuredClone(data.rows[digest]);
 try{
  data.rows[digest][1]='FORGED';
  assert.equal(await pairedFaststack(proposal),null);
 }finally{data.rows[digest]=before}
});

test('transaction comparisons only suggest accepted alternatives, preserving TLS direction and review',async()=>{
 const counts={};
 for(const {id,group,commands} of all){
  const text=commands.join('\n'),proof=await pairedFaststack(text);
  assert.equal(proof.id,id);
  assert.equal(proof.proposalSha256,hash(text));
  assert.equal(proof.baselineSha256,hash(labBase));
  assert.deepEqual(proof.profiles,['asm,ltm','apm,ltm']);
  for(const item of [proof,proof.alternative].filter(Boolean)){
   assert.ok(Object.isFrozen(item));
   for(const key of ['deploymentEnabled','eligible','nativeVerified','rollbackVerified'])
    assert.equal(item[key],false);
  }
  counts[proof.strict]=(counts[proof.strict]??0)+1;
  assert.equal(!!proof.alternative,proof.strict!=='PASS');
  if(!proof.alternative)continue;
  const alternative=await pairedFaststack(proof.alternative.text);
  assert.equal(alternative.status,'ACCEPTED');
  assert.equal(alternative.strict,'PASS');
  assert.equal(alternative.alternative,null);
  assert.equal(all.find(row=>row.id===alternative.id).group,group);
  assert.equal(proof.alternative.trafficReview,proof.status==='ACCEPTED');
  if(text.includes('ip-protocol udp')&&proof.alternative.text.includes('ip-protocol tcp'))
   assert.match(proof.alternative.advice,/UDP to TCP/);
 }
 assert.deepEqual(counts,{PASS:38,REVIEW:21,FAIL:105});
});

test('supplied cleanup and each single omission keep the original transaction decision',async()=>{
 let restored=0,omissions=0;
 for(const {id} of all){
  const {text,undo}=faststackDraft(id);
  const evidence=await pairedFaststack(text);
  const tx=await inspect(labBase,text,undo);
  assert.equal(tx.status,evidence.strict,id);
  assert.equal(tx.rollback_gate.verified,evidence.strict==='PASS',id);
  if(evidence.status!=='ACCEPTED')continue;
  assert.equal(tx.manual_rollback.matches_baseline,true,id);
  restored++;
  const commands=undo.trimEnd().split('\n');
  for(const [i,line] of commands.entries()){
   const partial=await inspect(labBase,text,commands.toSpliced(i,1).join('\n')+'\n');
   assert.equal(partial.status,'FAIL',id+' '+line);
   assert.equal(partial.manual_rollback.matches_baseline,false,id);
   assert.equal(partial.rollback_gate.verified,false,id);
   omissions++;
  }
 }
 assert.deepEqual([restored,omissions],[59,205]);
});
