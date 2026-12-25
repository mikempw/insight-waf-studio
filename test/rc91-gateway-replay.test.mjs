import test from 'node:test';
import assert from 'node:assert/strict';
import {gatewayVectors} from './rc91-gateway-vectors.mjs';
import {h2Examples} from '../public/rc91-h2-examples.mjs';
import {checkGatewayReceipt} from './rc91-protocol-trial.mjs';
import {labBase,tmshForecast} from '../public/rc91-tmsh.mjs';
import {hash,read,inspect} from './rc91-transaction-replay.mjs';

test('bind HTTP gateway forecasts to the same batches and both parser results',async()=>{
 const source=read('test/rc91-ve-gateway.json');
 assert.equal(hash(source),'a88b5dc40d7e4b13dcbf282350484910176bc6f27ffc82a2d4d97445c8b637d5');
 const receipt=checkGatewayReceipt(JSON.parse(source));
 const [first,second]=receipt.reports;
 assert.deepEqual(first,second);
 const plan=read('test/rc91-gateway-plan.json');
 assert.equal(hash(plan),'5a180a72c82f80820c5b833fcc3748ac665b32df3b5fe2013df6403d00a45691');
 const {baseline,rows}=JSON.parse(plan);
 assert.equal(baseline,hash(labBase));
 const vectors=gatewayVectors(),examples=h2Examples();
 const merge=JSON.parse(read('test/rc91-ve-matrix-h2.json'));
 const counts={},prior={unresolved:0,conflicts:0};
 for(const [i,{commands,id}] of vectors.entries()){
  const text=commands.join('\n');
  assert.deepEqual([rows[i].id,rows[i].proposal],[id,hash(text)]);
  const [label,status,code]=first[i];
  assert.equal(label,id);
  counts[status]=(counts[status]??0)+1;
  const tx=await inspect(labBase,text);
  const forecast=await tmshForecast(tx,labBase,text,inspect);
  assert.equal(await tmshForecast(tx,labBase,text+' ',inspect),'UNKNOWN');
  if(rows[i].prediction==='UNKNOWN')prior.unresolved++;
  else if((rows[i].prediction==='ACCEPTANCE_POSSIBLE')!==(status==='ACCEPTED'))prior.conflicts++;
  if(!id.startsWith('undo-')){
   const row=examples.findIndex(r=>r.id===id);
   assert.ok(row>=0);
   for(const p of [0,1]){
    const [,outcome]=merge.reports[p][row];
    if(status==='UNCLASSIFIED'){
     // The scope preserves a staged syntax stop as a detail. There is
     // no MCPD return code for a batch which never reached submission.
     assert.equal(code,commands.length+':SYNTAX',id);
     assert.equal(outcome,'SYNTAX_REJECTED',id);
     assert.match(commands.at(-1),/ http-mrf-routing (enabled|disabled) /);
     assert.equal(tx.steps.at(-1).status,'FAILED',id);
     assert.equal(tx.staged_count,commands.length-1,id);
     assert.ok(tx.findings.some(f=>f.code==='HTTP_MRF_ROUTING'&&f.line===commands.length));
    }else assert.equal(outcome,status,id);
   }
  }
  if(status!=='ACCEPTED'){
   assert.notEqual(tx.status,'PASS',id);
   assert.equal(tx.rollback_gate.verified,false,id);
   assert.equal(forecast,'REJECTION_RISK',id+' '+code);
  }else{
   assert.equal(forecast,id==='undo-wrong-order'?'RESTORED_ONLY':'ACCEPTANCE_POSSIBLE',id);
   if(id==='undo-complete'||id==='undo-wrong-order'){
    assert.equal(tx.change_report.decision,'NO_CHANGE');
    assert.equal(tx.rollback_gate.verified,false);
   }
  }
 }
 assert.deepEqual(counts,{MCPD_REJECTED:23,ACCEPTED:10,UNCLASSIFIED:8});
 assert.deepEqual(prior,{unresolved:20,conflicts:16});
});

test('rollback of the staged HTTP/2 service preserves both TLS and dependency order',async()=>{
 const controls=gatewayVectors();
 const get=id=>controls.find(r=>r.id===id).commands;
 const source=get('bridge-standard'),text=source.join('\n');
 const tx=await inspect(labBase,text);
 assert.ok(tx.rollback_gate.verified);
 const auto=tx.generated_rollback.script;
 const candidate=auto.trimEnd().split('\n');
 assert.equal(candidate.length,source.length);
 assert.equal(candidate[0],'delete ltm virtual /Common/qa_vip');
 const inverse=await inspect(labBase,text,auto);
 assert.equal(inverse.manual_rollback.matches_baseline,true);
 for(const key of ['complete','attached','wrong-order','no-profile']){
  const batch=get('undo-'+key);
  assert.deepEqual(batch.slice(0,source.length),source);
  const undo=batch.slice(source.length).join('\n')+'\n';
  const r=await inspect(labBase,text,undo);
  assert.equal(r.rollback_gate.verified,key==='complete',key);
  assert.equal(r.manual_rollback.matches_baseline,key==='complete',key);
 }
 for(let i=0;i<candidate.length;i++){
  const partial=await inspect(labBase,text,candidate.toSpliced(i,1).join('\n')+'\n');
  assert.equal(partial.rollback_gate.verified,false);
  assert.equal(partial.manual_rollback.matches_baseline,false);
 }
 const leftover=await inspect(labBase,get('undo-no-profile').join('\n'));
 assert.deepEqual(leftover.changes.map(c=>c.object),['ltm profile client-ssl /Common/qa_client']);
 assert.equal(leftover.generated_rollback.script.trim(),'delete ltm profile client-ssl /Common/qa_client');
});
