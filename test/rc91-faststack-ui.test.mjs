// Offline UI contracts. Whole transaction receipts are independent of
// declarative merge observations, synthetic request traces and manual rollback.
import assert from 'node:assert/strict';
import test from 'node:test';
import {faststackDraft,faststackForText,faststackEvidence,boundFaststackUndo} from '../public/rc91-faststack-builder.mjs';
import {faststackVectors} from '../public/rc91-faststack-vectors.mjs';
import {fastpathExamples} from '../public/rc91-fastpath-examples.mjs';
import {fpcontrolExamples} from '../public/rc91-fpcontrol-examples.mjs';
import {labBase} from '../public/rc91-tmsh.mjs';
import {inspect,hash,read} from './rc91-transaction-replay.mjs';
import {faststackScopes} from './rc91-faststack-scopes.mjs';
import {checkFaststackReceipt} from './rc91-protocol-trial.mjs';

const rows=faststackVectors();
const catalogs={fastpath:fastpathExamples(),fpcontrol:fpcontrolExamples()};

test('164 independent TMSH examples have unambiguous labels, listener and complete ordered inverse',async()=>{
 assert.equal(rows.length,164);
 const seen=new Set();
 for(const {source,key,id,group,commands} of rows){
  const row=faststackDraft(id);
  assert.ok(Object.isFrozen(row)&&Object.isFrozen(row.commands));
  assert.equal(row.group,group);
  assert.ok(row.label&&!seen.has(group+':'+row.label),id);
  seen.add(group+':'+row.label);
  assert.equal(row.text,commands.join('\n'));
  assert.equal(faststackForText(row.text),row);
  assert.equal(row.undo,commands.slice().reverse().map(line=>'delete '+line.slice(7,line.indexOf(' ',line.indexOf('/Common/')))+'\n').join(''));
  const declaration=catalogs[source].find(example=>example.id===key).text;
  assert.equal(await faststackEvidence(labBase,declaration),null);
  for(const text of [row.text+'\n',row.text.replaceAll('qa_','custom_'),row.text.replace('\n','\r\n'),
    row.text.replace('198.51.100.186','198.51.100.187'),row.text+'\n'+row.undo]){
   assert.equal(faststackForText(text),null);
   assert.equal(await faststackEvidence(labBase,text),null);
  }
  assert.equal(await faststackEvidence(labBase+'# imported\n',row.text),null);
 }
 assert.throws(()=>faststackDraft('__proto__'));
});

test('an inverse omission cannot retain a modeled recovery or carry a prior gate',async t=>{
 let restored=0,blocked=0,omissions=0;
 for(const {id} of rows){
  const {text,undo}=faststackDraft(id);
  const tx=await inspect(labBase,text,undo);
  const verified=await boundFaststackUndo(tx,labBase,text,undo);
  assert.equal(verified,tx.status==='PASS',id);
  if(!verified){blocked++;continue}
  restored++;
  const deletes=undo.trimEnd().split('\n');
  for(let i=0;i<deletes.length;i++){
   const shorter=deletes.filter((_,index)=>i!==index).join('\n')+'\n';
   assert.equal(await boundFaststackUndo(tx,labBase,text,shorter),false,id);
   const partial=await inspect(labBase,text,shorter);
   assert.equal(partial.rollback_gate.verified,false,id);
   assert.equal(await boundFaststackUndo(partial,labBase,text,shorter),false,id);
   omissions++;
  }
 }
 assert.equal(restored+blocked,164);
 assert.ok(restored>0&&blocked>0&&omissions>=3*restored);
 t.diagnostic(JSON.stringify({restored,blocked,omissions}));
});

test('altered inputs or contradictory supplied rollback evidence fail closed',async()=>{
 const {text,undo}=faststackDraft('terminating-fp-tcp-http'),tx=await inspect(labBase,text,undo);
 assert.equal(await boundFaststackUndo(tx,labBase,text,undo),true);
 for(const args of [[labBase+' ',text,undo],[labBase,text+' ',undo],[labBase,text,undo+' '],[labBase,text,'']])
  assert.equal(await boundFaststackUndo(tx,...args),false);
 for(const mutate of [
  x=>x.applied=true,x=>x.native_verified=true,x=>x.strict=false,x=>x.target_version='21.1',
  x=>x.rollback_gate.required=false,x=>x.rollback_gate.source='generated',x=>x.change_report.sha256.rollback=hash(text),
  x=>x.change_report.rollback.gate.verified=false,x=>x.change_report.rollback.residual_count=1,
  x=>x.change_report.decision='BLOCK',x=>x.change_report.coverage_gaps=1,x=>x.steps.at(-1).status='SKIPPED',
  x=>x.manual_rollback.coverage.gap_count=1,x=>x.manual_rollback.residual_objects.push('virtual'),
  x=>x.manual_rollback.coverage.truncated=true,x=>x.manual_rollback.steps[0].object='ltm node /Common/wrong',
  x=>x.change_report.rollback.journal='FAIL',x=>x.change_report.sha256.network=hash('network'),
  x=>x.manual_rollback.matches_baseline=false,x=>x.manual_rollback.steps.pop(),x=>x.manual_rollback.steps[0].status='FAILED'
 ]){
  const altered=structuredClone(tx);
  mutate(altered);
  assert.equal(await boundFaststackUndo(altered,labBase,text,undo),false);
 }
});

test('editing the built-in TLS listener never inherits the recorded command result',async()=>{
 const {text,undo}=faststackDraft('bridge-stock');
 const receipt=checkFaststackReceipt('fpcontext',JSON.parse(read('test/rc91-ve-fpcontext.json')));
 const plan=JSON.parse(read('test/rc91-fpcontext-plan.json'));
 for(const [key,entry] of [['empty','/Common/http { }'],['bare','/Common/http']]){
  const id='bridge-empty-'+key,changed=text.replace('/Common/http { context all }',entry);
  assert.equal(hash(changed),plan.rows.find(r=>r.id===id).proposal);
  assert.equal(await faststackEvidence(labBase,changed),null);
  const tx=await inspect(labBase,changed,undo);
  const accepted=key==='empty';
  for(const report of receipt.reports)assert.deepEqual(report.find(r=>r[0]===id),
   accepted?[id,'ACCEPTED',null]:[id,'MCPD_REJECTED','01070734:3']);
  assert.equal(await boundFaststackUndo(tx,labBase,changed,undo),accepted);
  assert.equal(tx.findings.some(f=>f.code==='TLS_TRANSPORT_CONTEXT'),!accepted);
 }
});

test('forward transaction records and alternatives match both VEs, with traffic reviews held separately',async t=>{
 const counts={accepted:0,review:0,rejected:0,unclassified:0};
 for(const scope of faststackScopes){
  const receipt=checkFaststackReceipt(scope,JSON.parse(read('test/rc91-ve-'+scope+'.json')));
  assert.ok(receipt.validationOnly&&receipt.unchanged&&!receipt.deploymentEnabled);
  const vectors=rows.filter(r=>'fp'+r.group===scope);
  for(const [i,{id,group,source}] of vectors.entries()){
   const {text,undo}=faststackDraft(id);
   const record=await faststackEvidence(labBase,text);
   assert.equal(record?.id,id);
   assert.ok(record.validationOnly&&!record.nativeVerified&&!record.eligible&&!record.deploymentEnabled&&!record.rollbackVerified);
   for(const report of receipt.reports)assert.deepEqual([id,record.status,record.code],report[i].slice(0,3));
   const tx=await inspect(labBase,text,undo);
   const verified=await boundFaststackUndo(tx,labBase,text,undo);
   if(record.status==='ACCEPTED'){
    assert.equal(record.bucket,'A');
    assert.equal(record.trafficReview,tx.status==='REVIEW',id);
    counts[record.trafficReview?'review':'accepted']++;
   }else{
    assert.equal(record.trafficReview,false);
    counts[record.bucket==='R'?'rejected':'unclassified']++;
   }
   if(verified){
    assert.equal(record.status,'ACCEPTED');
    assert.equal(record.comparison,null);
    continue;
   }
   const other=record.comparison;
   assert.ok(other?.advice,id);
   assert.equal(other.trafficReview,record.trafficReview);
   const target=faststackForText(other.text);
   assert.notEqual(target.id,id);
   assert.equal(target.group,group);
   assert.equal(target.source,source);
   const result=await faststackEvidence(labBase,target.text);
   assert.equal(result.status,'ACCEPTED');
   assert.equal(result.comparison,null);
   const alternative=await inspect(labBase,target.text,target.undo);
   assert.ok(await boundFaststackUndo(alternative,labBase,target.text,target.undo));
  }
 }
 assert.equal(Object.values(counts).reduce((a,b)=>a+b),164);
 assert.ok(counts.accepted&&counts.rejected&&counts.review);
 t.diagnostic(JSON.stringify(counts));
});
