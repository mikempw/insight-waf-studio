import test from 'node:test';
import assert from 'node:assert/strict';
import {tlsorderVectors} from './rc91-tlsorder-vectors.mjs';
import {checkTlsorderReceipt} from './rc91-protocol-trial.mjs';
import {labBase,tmshForecast} from '../public/rc91-tmsh.mjs';
import {hash,read,inspect} from './rc91-transaction-replay.mjs';

test('validate-only TMSH outcomes are bound to the whole TLS batch, including cleanup',async()=>{
 const source=read('test/rc91-ve-tlsorder.json');
 assert.equal(hash(source),'043934b1640172be3f8850a2d961239d71a1c83512139f96a7f3a4fd9020a719');
 const receipt=JSON.parse(source);
 checkTlsorderReceipt(receipt);
 const [first,second]=receipt.reports;
 assert.deepEqual(first,second);
 const plan=read('test/rc91-tlsorder-plan.json');
 assert.equal(hash(plan),'c820a61565dd7c80a8a73819d542ab5b84103356c77cd0bbc307637047f9cb96');
 const {base,rows}=JSON.parse(plan);
 assert.equal(base,hash(labBase));
 const vectors=tlsorderVectors();
 let accepted=0,rejected=0;
 for(const [i,{commands,id}] of vectors.entries()){
  const text=commands.join('\n');
  const [name,digest]=rows[i];
  assert.deepEqual([name,digest],[id,hash(text)]);
  const [label,status]=first[i];
  assert.equal(label,id);
  const tx=await inspect(labBase,text);
  const forecast=await tmshForecast(tx,labBase,text,inspect);
  assert.equal(await tmshForecast(tx,labBase,text+' ',inspect),'UNKNOWN');
  if(status==='MCPD_REJECTED'){
   assert.equal(tx.status,'FAIL',id);
   assert.equal(tx.rollback_gate.verified,false,id);
   assert.equal(forecast,'REJECTION_RISK',id);
   rejected++;
   continue;
  }
  assert.equal(status,'ACCEPTED',id);
  assert.equal(forecast,id.endsWith('-parent-first')?'RESTORED_ONLY':'ACCEPTANCE_POSSIBLE',id);
  accepted++;
  if(commands.length===12){
   assert.equal(tx.change_report.decision,'NO_CHANGE');
   assert.equal(tx.rollback_gate.verified,false);
  }
 }
 assert.deepEqual([accepted,rejected],[15,13]);
});

test('separate rollback must restore every profile, dependent and pool',async()=>{
 for(const side of ['client','server']){
  const commands=id=>tlsorderVectors().find(v=>v.id===side+'-'+id).commands;
  const change=commands('standard').join('\n');
  const result=await inspect(labBase,change);
  const script=result.generated_rollback.script;
  assert.equal(result.rollback_gate.verified,true);
  assert.deepEqual(commands('generated'),[...commands('standard'),...script.trimEnd().split('\n')]);
  for(const key of ['generated','complete','parent-first','orphan','residual']){
   const undo=commands(key).slice(6).join('\n')+'\n';
   const tx=await inspect(labBase,change,undo);
   const valid=['complete','generated'].includes(key);
   assert.equal(tx.manual_rollback.matches_baseline,valid,key);
   assert.equal(tx.rollback_gate.verified,valid,key);
  }
  for(let i=0;i<6;i++){
   const undo=script.trimEnd().split('\n').toSpliced(i,1).join('\n')+'\n';
   const partial=await inspect(labBase,change,undo);
   assert.equal(partial.rollback_gate.verified,false);
   assert.equal(partial.manual_rollback.matches_baseline,false);
  }
  const rest=commands('orphan').join('\n');
  const left=await inspect(labBase,rest);
  assert.equal(left.rollback_gate.verified,false);
  const name='ltm profile '+side+'-ssl /Common/qa_tls_base';
  assert.deepEqual(left.changes.map(c=>c.object),[name]);
  const repaired=await inspect(labBase,rest,'delete '+name+'\n');
  assert.equal(repaired.manual_rollback.matches_baseline,true);
  assert.equal(repaired.rollback_gate.verified,true);
 }
});


// Equivalence here is limited to these literal create-only commands.
// The two receipts must be checked independently, even with identical fields.
test('the declaration controls reproduce the staged objects and contexts',async()=>{
 const {tlssequenceCases}=await import('./rc91-tlssequence-cases.mjs');
 const {readObservation}=await import('../scripts/rc91-matrix.mjs');
 const merge=await readObservation('tlssequence');
 const staged=JSON.parse(read('test/rc91-ve-tlsorder.json'));
 for(const side of ['client','server']){
  const i=tlsorderVectors().findIndex(r=>r.id===side+'-require');
  const {index,text}=tlssequenceCases().find(r=>r.module==='tlssequence/'+side+'-staged');
  const lines=text.trimEnd().split('\n').map(line=>{
   const [,kind,body]=/^(ltm (?:node|pool|profile (?:client|server)-ssl|virtual) \/Common\/qa_\w+) \{ (.*) \}$/.exec(line);
   return 'create '+kind+' '+body.replace('profiles {','profiles add {')
    .replace('members { /Common/qa_backend_a:8443 { } }','members add { /Common/qa_backend_a:8443 }');
  });
  assert.deepEqual(lines,tlsorderVectors()[i].commands);
  for(const p of [0,1]){
   assert.equal(staged.reports[p][i][1],'ACCEPTED');
   assert.equal(merge.reports[p][index][1],'ACCEPTED');
  }
 }
});
