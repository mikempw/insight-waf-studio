import test from 'node:test';
import assert from 'node:assert/strict';
import {inspect,read,hash} from './rc91-transaction-replay.mjs';
import {labBase,pairedEdit,tmshForecast} from '../public/rc91-tmsh.mjs';
import {priorityBaseline,priorityVectors} from '../public/rc91-priority-vectors.mjs';

const vectors=priorityVectors();
const batch=id=>vectors.find(row=>row.id===id).commands;

test('the priority reference binds both profiles to the complete setup and exact edits',async()=>{
 const raw=read('test/rc91-ve-priorityedit.json'),receipt=JSON.parse(raw);
 const index=(await import('../public/rc91-priorityedit-data.mjs')).default;
 assert.equal(index.receiptDigest,hash(raw));
 assert.equal(index.purpose,'paired-priorityedit-reference');
 assert.equal(index.vectorDigest,receipt.vectorDigest);
 assert.deepEqual(index.profiles,['asm,ltm','apm,ltm']);
 assert.equal(vectors.length,56);
 for(const [i,{id,commands}] of vectors.entries()){
  const text=commands.join('\n'),proof=await pairedEdit(text);
  assert.equal(proof?.id,id,id);
  assert.ok(Object.isFrozen(proof)&&Object.isFrozen(proof.observations));
  assert.ok(proof.edit&&proof.validationOnly&&proof.unchanged);
  assert.equal(proof.count,commands.length);
  assert.equal(proof.status,'HOLD');
  assert.equal(proof.started,receipt.started);
  assert.equal(proof.finished,receipt.finished);
  assert.equal(proof.version,'17.5.1.6');
  assert.equal(proof.build,'0.0.25');
  for(const flag of ['nativeVerified','eligible','deploymentEnabled','rollbackVerified','reentryAuthorized'])
   assert.equal(proof[flag],false,id);
  assert.equal(proof.observations.length,2);
  const refused=/-(negative|negative-min)$/.test(id);
  const rejection=id.endsWith('-wrong-port')?'01020036:3':id.endsWith('-missing-monitor')?'01070022:3':null;
  assert.equal(proof.bucket,refused?'?':rejection?'R':'A');
  assert.equal(proof.code,rejection);
  assert.equal(proof.outcome,refused?'INCONCLUSIVE':rejection?'MCPD_REJECTED':'ACCEPTED');
  for(const [j,obs] of proof.observations.entries()){
   const [name,outcome,code]=receipt.reports[j][i];
   assert.ok(Object.isFrozen(obs));
   assert.equal(name,id);
   assert.equal(obs.profile,receipt.profiles[j]);
   if(refused){
    assert.equal(outcome,'UNCLASSIFIED');
    assert.equal(code,'9:ERROR');
    assert.equal(obs.bucket,'?');
    assert.equal(obs.outcome,'INCONCLUSIVE');
    assert.equal(obs.code,null);
    assert.equal(proof.commandRefused,true);
    assert.equal(proof.position,9);
    assert.equal(proof.syntaxRefused,undefined);
   }else{
    assert.equal(obs.outcome,outcome);
    assert.equal(obs.code,code);
    assert.equal(proof.commandRefused,undefined);
   }
  }
  assert.deepEqual(await pairedEdit(text.replaceAll('\n','\r\n')+'\r\n'),proof);
  for(const altered of [commands.slice(8).join('\n'),text+' ',text.replaceAll('qa_','other_')])
   assert.equal(await pairedEdit(altered),null,id);
  if(proof.bucket==='A'){
   assert.equal(proof.alternative,null);
  }else{
   const fix=await pairedEdit(proof.alternative);
   assert.equal(fix?.bucket,'A',id);
   assert.ok(fix.observations.every(o=>o.outcome==='ACCEPTED'));
   assert.deepEqual(proof.alternative.split('\n').slice(0,8),commands.slice(0,8),id);
   assert.equal(fix.rollbackVerified,false);
  }
  const tx=await inspect(labBase,text);
  const result=await tmshForecast(tx,labBase,text,inspect);
  assert.equal(result,proof.bucket!=='A'?'REJECTION_RISK':
   id.endsWith('-fixed-monitor')?'RESTORED_ONLY':'ACCEPTANCE_POSSIBLE',id);
 }
 const prior=index.finished;
 try{
  index.finished++;
  assert.equal(await pairedEdit(batch('four-http-edit').join('\n')),null);
 }finally{index.finished=prior;}
});

test('synthetic renamed priority services and isolated edits are forecasts without paired evidence',async()=>{
 const vary=s=>s.replaceAll('qa_','west_').replaceAll(':8443 ',':8080 ').replaceAll(':8444 ',':8081 ');
 for(const {id,commands} of vectors){
  const examples=[[labBase,vary(commands.join('\n'))]];
  if(commands.length>8)examples.push([vary(priorityBaseline(commands)),vary(commands.slice(8).join('\n'))]);
  for(const [base,text] of examples){
   const tx=await inspect(base,text);
   assert.equal(await pairedEdit(text),null);
   const rejected=/-(negative|negative-min|wrong-port|missing-monitor)$/.test(id);
   const repaired=id.endsWith('-fixed-monitor');
   assert.equal(await tmshForecast(tx,base,text,inspect),
    rejected?'REJECTION_RISK':repaired?'RESTORED_ONLY':'ACCEPTANCE_POSSIBLE',id);
   if(rejected||repaired)assert.equal(tx.rollback_gate.verified,false,id);
   assert.equal(await tmshForecast(tx,base,text+' ',inspect),'UNKNOWN');
   assert.equal(await tmshForecast(tx,base+'\n',text,inspect),'UNKNOWN');
   if(rejected){
    for(const mutate of [
     t=>t.steps.at(-1).object='ltm pool /Common/stale',
     t=>t.coverage.gaps[0].object='ltm pool /Common/stale',
     t=>t.findings[0].line++,
     t=>t.rollback_gate.verified=true,
    ]){
     const other=structuredClone(tx);
     mutate(other);
     assert.equal(await tmshForecast(other,base,text,inspect),'UNKNOWN',id);
    }
   }
  }
 }
});

test('a supplied inverse must restore the original priority even if a second edit was valid',async()=>{
 for(const {id,commands} of vectors.filter(r=>/-(inverse|wrong)$/.test(r.id))){
  const base=priorityBaseline(commands),changes=commands.slice(8).join('\n');
  const net=await inspect(base,changes);
  const restored=id.endsWith('-inverse');
  assert.equal(net.change_report.net_changes,restored?0:1);
  assert.equal(await tmshForecast(net,base,changes,inspect),'ACCEPTANCE_POSSIBLE');
  assert.equal(await tmshForecast(net,base,changes),'UNKNOWN');
  assert.equal(await tmshForecast(net,base,changes,async()=>net),'UNKNOWN');
  for(const mutate of [
   t=>t.change_report.net_changes=restored?1:0,
   t=>t.rollback_gate.verified=!t.rollback_gate.verified,
   t=>t.change_report.rollback.gate.verified=!t.change_report.rollback.gate.verified,
   t=>t.steps[1].object='ltm pool /Common/stale',
  ]){
   const other=structuredClone(net);
   mutate(other);
   assert.equal(await tmshForecast(other,base,changes,inspect),'UNKNOWN');
  }
  const check=await inspect(base,commands[8],commands[9]+'\n');
  assert.equal(check.rollback_gate.source,'supplied');
  assert.equal(check.rollback_gate.verified,restored);
  assert.equal(check.status,restored?'PASS':'FAIL');
  if(!restored){
   assert.equal(check.change_report.decision,'BLOCK');
   assert.ok(check.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'));
  }
 }
});

test('monitor correction requires the exact unresolved prefix and remains on review',async()=>{
 for(const count of [0,8]){
  const commands=batch('six-tls-fixed-monitor');
  const base=count?priorityBaseline(commands):labBase;
  const change=commands.slice(count).join('\n');
  const tx=await inspect(base,change);
  assert.equal(tx.status,'REVIEW');
  assert.equal(tx.change_report.net_changes,count?0:8);
  assert.equal(tx.rollback_gate.verified,false);
  const seen=[];
  assert.equal(await tmshForecast(tx,base,change,(b,p)=>{
   seen.push(p);
   return inspect(b,p);
  }),'RESTORED_ONLY');
  assert.deepEqual(seen,(count?[9]:[8,9]).map(end=>commands.slice(count,end).join('\n')));
  assert.equal(await tmshForecast(tx,base,change),'UNKNOWN');
  assert.equal(await tmshForecast(tx,base,change,async()=>tx),'UNKNOWN');
  assert.equal(await tmshForecast(tx,base,change,(b,p)=>inspect(b,p+' ')),'UNKNOWN');
  for(const mutate of [
   t=>t.steps.at(-1).line--,
   t=>t.findings[0].message='Stale monitor',
   t=>t.coverage.gaps[0].codes=['UNRESOLVED'],
   t=>t.change_report.rollback.gate.verified=true,
   t=>t.change_report.net_changes++,
  ]){
   const other=structuredClone(tx);
   mutate(other);
   assert.equal(await tmshForecast(other,base,change,inspect),'UNKNOWN');
  }
  const altered=change.replace(/monitor \/Common\/http$/,'monitor /Common/tcp');
  assert.equal(await tmshForecast(await inspect(base,altered),base,altered,inspect),'UNKNOWN');
 }
});
