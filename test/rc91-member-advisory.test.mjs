import test from 'node:test';
import assert from 'node:assert/strict';
import {inspect,read,hash} from './rc91-transaction-replay.mjs';
import {labBase,pairedEdit,tmshForecast,tmshDraft} from '../public/rc91-tmsh.mjs';
import {priorityBaseline,priorityVectors} from '../public/rc91-priority-vectors.mjs';
import {availabilityEdit,availabilityVectors} from '../public/rc91-availability-vectors.mjs';

const vectors=availabilityVectors();
const batch=id=>vectors.find(row=>row.id===id).commands;
const vary=s=>s.replaceAll('qa_','west_').replaceAll(':8443 ',':8080 ').replaceAll(':8444 ',':8081 ');

test('each paired observation binds the explicit node and member settings and exact command order',async()=>{
 const raw=read('test/rc91-ve-availability.json'),receipt=JSON.parse(raw);
 const index=(await import('../public/rc91-availability-data.mjs')).default;
 assert.equal(index.receiptDigest,hash(raw));
 assert.equal(index.purpose,'paired-availability-reference');
 assert.equal(index.vectorDigest,receipt.vectorDigest);
 assert.deepEqual(index.profiles,['asm,ltm','apm,ltm']);
 assert.equal(vectors.length,52);
 for(const [i,{id,commands}] of vectors.entries()){
  const text=commands.join('\n'),record=await pairedEdit(text);
  assert.equal(record?.id,id,id);
  assert.ok(Object.isFrozen(record)&&Object.isFrozen(record.observations));
  assert.ok(record.edit&&record.validationOnly&&record.unchanged);
  assert.equal(record.count,commands.length);
  assert.equal(record.status,'HOLD');
  assert.equal(record.started,receipt.started);
  assert.equal(record.finished,receipt.finished);
  assert.equal(record.version,'17.5.1.6');
  assert.equal(record.build,'0.0.25');
  for(const flag of ['nativeVerified','eligible','deploymentEnabled','rollbackVerified','reentryAuthorized'])
   assert.equal(record[flag],false,id);
  assert.equal(record.observations.length,2);
  const syntax=/-(monitor|runtime|invalid-session|invalid-state)$/.test(id);
  const missing=/-(missing-node|wrong-port)$/.test(id);
  assert.equal(record.bucket,syntax?'?':missing?'R':'A');
  assert.equal(record.code,missing?'01020036:3':null);
  assert.equal(record.outcome,syntax?'INCONCLUSIVE':missing?'MCPD_REJECTED':'ACCEPTED');
  for(const [j,obs] of record.observations.entries()){
   const [name,outcome,code]=receipt.reports[j][i];
   assert.ok(Object.isFrozen(obs));
   assert.equal(name,id);
   assert.equal(obs.profile,receipt.profiles[j]);
   if(syntax){
    assert.equal(outcome,'UNCLASSIFIED');
    assert.equal(code,'9:SYNTAX');
    assert.equal(obs.outcome,'INCONCLUSIVE');
    assert.equal(record.bucket,'?');
    assert.equal(record.position,9);
    assert.equal(obs.code,null);
    assert.equal(record.commandRefused,true);
    assert.equal(record.syntaxRefused,true);
   }else{
    assert.equal(record.commandRefused,undefined);
    assert.equal(obs.outcome,outcome);
    assert.equal(obs.code,code);
   }
  }
  assert.deepEqual(await pairedEdit(text.replaceAll('\n','\r\n')+'\r\n'),record);
  for(const altered of [text+' ',text.replace('session user-enabled ',''),
   commands.slice(8).join('\n'),vary(text)])assert.equal(await pairedEdit(altered),null,id);
  if(record.bucket==='A')assert.equal(record.alternative,null);
  else{
   const fix=await pairedEdit(record.alternative);
   assert.equal(fix?.bucket,'A',id);
   const target=id.replace(/-(member|node)-(monitor|runtime)$/,'-setup')
    .replace(/-invalid-session$/,'-disable').replace(/-invalid-state$/,'-down')
    .replace(/-wrong-port$/,'-member-disable').replace(/-missing-node$/,'-node-disable');
   assert.equal(fix.id,target);
   assert.equal(record.alternative,batch(target).join('\n'));
   assert.ok(fix.observations.every(o=>o.outcome==='ACCEPTED'));
   assert.deepEqual(record.alternative.split('\n').slice(0,8),commands.slice(0,8),id);
   assert.equal(fix.rollbackVerified,false);
  }
  assert.equal(tmshDraft(text),!id.endsWith('-missing-node'));
 }
 const prior=index.finished;
 try{
  index.finished++;
  assert.equal(await pairedEdit(batch('four-member-disable').join('\n')),null);
  const old=priorityVectors()[0];
  assert.equal((await pairedEdit(old.commands.join('\n'))).id,old.id);
 }finally{index.finished=prior;}
});

test('renamed nodes and alternate member ports receive only model forecasts',async()=>{
 for(const {id,commands} of vectors){
  const examples=[[labBase,vary(commands.join('\n'))]];
  if(commands.length>8)examples.push([vary(priorityBaseline(commands)),vary(commands.slice(8).join('\n'))]);
  for(const [base,text] of examples){
   const tx=await inspect(base,text);
   assert.equal(await pairedEdit(text),null,id);
   const rejected=/-(wrong-port|missing-node|invalid-state|invalid-session|monitor|runtime)$/.test(id);
   assert.equal(await tmshForecast(tx,base,text,inspect),rejected?'REJECTION_RISK':'ACCEPTANCE_POSSIBLE',id);
   assert.equal(await tmshForecast(tx,base,text+' ',inspect),'UNKNOWN');
   assert.equal(await tmshForecast(tx,base+'\n',text,inspect),'UNKNOWN');
   if(/-(both-disabled|both-down|mixed)$/.test(id)){
    const r=tx.change_report;
    assert.equal(r.decision,'BLOCK');
    assert.ok(r.factors.some(f=>f.code==='NO_BACKEND'));
    assert.deepEqual(r.pools[0].after,{addresses:0,disabled:2,unresolved:0});
   }
   if(/-(parent|child)$/.test(id))
    assert.deepEqual(tx.change_report.pools[0].after,{addresses:1,disabled:1,unresolved:0});
   if(!rejected)continue;
   assert.equal(tx.rollback_gate.verified,false,id);
   for(const mutate of [
    t=>t.steps.at(-1).object='ltm node /Common/stale',
    t=>t.findings[0].line++,
    t=>t.staged_count++,
    t=>t.rollback_gate.verified=true,
    t=>t.change_report.rollback.gate.verified=true,
   ]){
    const other=structuredClone(tx);
    mutate(other);
    assert.equal(await tmshForecast(other,base,text,inspect),'UNKNOWN',id);
   }
  }
 }
});

test('an unmeasured spelling and a skipped correction never inherit a paired verdict',async()=>{
 for(const kind of ['member','node']){
  const commands=batch('four-'+kind+'-invalid-state');
  const correction=batch('four-'+kind+'-down').at(-1);
  for(const offset of [0,8]){
   const base=offset?priorityBaseline(commands):labBase;
   const bad=commands.slice(offset).join('\n').replace('state disabled','state paused');
   for(const text of [bad,bad+'\n'+correction]){
    const tx=await inspect(base,text);
    assert.equal(tx.status,'FAIL');
    assert.equal(tx.rollback_gate.verified,false);
    assert.equal(tx.steps.at(-1).status,text===bad?'FAILED':'SKIPPED');
    assert.equal(await pairedEdit(text),null);
    assert.equal(await tmshForecast(tx,base,text,inspect),'UNKNOWN');
   }
  }
 }
});

test('a valid second command can leave a member or node administratively down',async()=>{
 for(const {id,commands} of vectors.filter(r=>/-(inverse|wrong)$/.test(r.id))){
  const {base,change,rollback}=availabilityEdit(id);
  const text=commands.slice(8).join('\n');
  const net=await inspect(base,text);
  const restored=id.endsWith('-inverse');
  assert.equal(net.change_report.net_changes,restored?0:1);
  assert.equal(await tmshForecast(net,base,text,inspect),'ACCEPTANCE_POSSIBLE');
  assert.equal(await tmshForecast(net,base,text,async()=>net),'UNKNOWN');
  const check=await inspect(base,change,rollback);
  assert.equal(check.rollback_gate.source,'supplied');
  assert.equal(check.rollback_gate.verified,restored,id);
  assert.equal(check.status,restored?'PASS':'FAIL',id);
  assert.equal(await pairedEdit(change),null);
  assert.equal(await pairedEdit(rollback),null);
  if(!restored){
   assert.equal(check.change_report.decision,'BLOCK');
   assert.ok(check.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'));
  }
 }
});

test('prior member references require a complete inventory, two matching reports and an exact net change',async()=>{
 for(const id of ['four-member-inverse','six-member-wrong','four-both-disabled']){
  const commands=batch(id),base=priorityBaseline(commands),text=commands.slice(8).join('\n');
  const tx=await inspect(base,text);
  const seen=[];
  assert.equal(await tmshForecast(tx,base,text,(b,p)=>{
   seen.push([b,p]);
   return inspect(b,p);
  }),'ACCEPTANCE_POSSIBLE',id);
  assert.deepEqual(seen,[[base,commands[8]+'\n']]);
  assert.equal(await tmshForecast(tx,base,text),'UNKNOWN');
  assert.equal(await tmshForecast(tx,base,text,(b,p)=>inspect(b,p+' ')),'UNKNOWN');
  for(const mutate of [
   t=>t.change_report.net_changes++,
   t=>t.rollback_gate.verified=!t.rollback_gate.verified,
   t=>t.change_report.rollback.gate.verified=!t.change_report.rollback.gate.verified,
   t=>t.steps[1].object='ltm pool /Common/stale',
  ]){
   const other=structuredClone(tx);
   mutate(other);
   assert.equal(await tmshForecast(other,base,text,inspect),'UNKNOWN');
  }
  if(id.endsWith('-both-disabled')){
   const altered=structuredClone(tx);
   altered.change_report.decision='REVIEW';
   assert.equal(await tmshForecast(altered,base,text,inspect),'UNKNOWN');
  }
  for(const changed of [
   base.replace('priority-group 10 session user-enabled state user-up','priority-group 10'),
   base.replace('session user-enabled','session monitor-enabled'),
   base.replace('state user-up','state up'),
  ])assert.equal(await tmshForecast(await inspect(changed,text),changed,text,inspect),'UNKNOWN');
 }
});
