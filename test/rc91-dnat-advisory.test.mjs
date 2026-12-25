import test from 'node:test';
import assert from 'node:assert/strict';
import {dnatVectors} from '../public/rc91-dnat-vectors.mjs';
import {dnatwordsVectors} from './rc91-dnatwords-vectors.mjs';
import {serviceBaseline} from '../public/rc91-edit-baseline.mjs';
import {labBase,pairedEdit,tmshForecast} from '../public/rc91-tmsh.mjs';
import {inspect,read,hash} from './rc91-transaction-replay.mjs';

const rows=dnatVectors();
const textFor=id=>rows.find(v=>v.id===id).commands.join('\n');

test('destination translation evidence is bound to each complete paired transcript',async()=>{
 const raw=read('test/rc91-ve-dnat.json'),receipt=JSON.parse(raw);
 const index=(await import('../public/rc91-dnat-data.mjs')).default;
 assert.equal(index.receiptDigest,hash(raw));
 assert.equal(index.purpose,'paired-dnat-reference');
 assert.equal(index.vectorDigest,receipt.vectorDigest);
 assert.deepEqual(index.profiles,['asm,ltm','apm,ltm']);
 assert.equal(rows.length,48);
 for(const [i,{id,commands}] of rows.entries()){
  const text=commands.join('\n');
  const proof=await pairedEdit(text);
  assert.equal(proof?.id,id,id);
  assert.ok(Object.isFrozen(proof)&&Object.isFrozen(proof.observations));
  assert.ok(proof.edit&&proof.validationOnly&&proof.unchanged);
  assert.equal(proof.status,'HOLD');
  assert.equal(proof.count,commands.length);
  assert.equal(proof.version,'17.5.1.6');
  assert.equal(proof.build,'0.0.25');
  assert.equal(proof.started,receipt.started);
  assert.equal(proof.finished,receipt.finished);
  for(const flag of ['nativeVerified','eligible','deploymentEnabled','rollbackVerified','reentryAuthorized'])
   assert.equal(proof[flag],false,id);
  for(const [j,obs] of proof.observations.entries()){
   assert.ok(Object.isFrozen(obs));
   const [name,outcome,code]=receipt.reports[j][i];
   assert.equal(name,id);
   assert.equal(obs.profile,receipt.profiles[j]);
   if(outcome==='UNCLASSIFIED'){
    assert.equal(obs.bucket,'?');
    assert.equal(obs.outcome,'INCONCLUSIVE');
    assert.equal(obs.code,null);
    assert.equal(proof.commandRefused,true);
    assert.equal(proof.position,5);
    assert.equal(!!proof.syntaxRefused,code==='5:SYNTAX');
   }else{
    assert.equal(obs.outcome,outcome);
    assert.equal(obs.code,code);
    assert.equal(proof.commandRefused,undefined);
   }
  }
  assert.deepEqual(await pairedEdit(text.replaceAll('\n','\r\n')+'\r\n'),proof);
  for(const altered of [commands.slice(4).join('\n'),text+' ',text.replaceAll('qa_','other_')])
   assert.equal(await pairedEdit(altered),null,id);
  if(proof.bucket==='A'){
   assert.equal(proof.alternative,null);
  }else{
   const fix=await pairedEdit(proof.alternative);
   assert.equal(fix?.bucket,'A',id);
   assert.ok(fix.observations.every(o=>o.outcome==='ACCEPTED'));
   assert.deepEqual(proof.alternative.split('\n').slice(0,4),commands.slice(0,4),id);
   assert.equal(fix.rollbackVerified,false);
  }
 }
 // Swapping a result inside the imported module must invalidate the reference.
 const prior=index.finished;
 try{
  index.finished++;
  assert.equal(await pairedEdit(textFor('http-address-forward')),null);
 }finally{index.finished=prior;}
});

test('renamed listener and member edits never borrow exact evidence or a missing inverse',async()=>{
 for(const {id,commands} of rows){
  const base=serviceBaseline(commands).replaceAll('qa_','unseen_').replaceAll('192.0.2.8','192.0.2.9');
  const change=commands.slice(4).join('\n').replaceAll('qa_','unseen_');
  const full=commands.join('\n').replaceAll('qa_','unseen_').replaceAll('192.0.2.8','192.0.2.9');
  const bad=/-(invalid|repair|repeated)-(address|port)$|-missing-pool$/.test(id);
  const missing=/-implicit-|-partial-/.test(id);
  for(const [baseline,proposal] of [[labBase,full],[base,change]]){
   const tx=await inspect(baseline,proposal);
   assert.equal(await pairedEdit(proposal),null,id);
   const predicted=await tmshForecast(tx,baseline,proposal,inspect);
   assert.equal(predicted,missing&&baseline===base?'UNKNOWN':bad?'REJECTION_RISK':'ACCEPTANCE_POSSIBLE',id);
   if(bad||missing&&baseline===base||id.endsWith('-restored-pool'))assert.equal(tx.rollback_gate.verified,false,id);
   if(id.endsWith('-wrong')&&baseline===base)assert.equal(tx.change_report.net_changes,1,id);
   assert.equal(await tmshForecast(tx,baseline,proposal+' ',inspect),'UNKNOWN');
   assert.equal(await tmshForecast(tx,baseline+'\n',proposal,inspect),'UNKNOWN');
  }
 }
});

test('a restored pool leaves both translation changes and requires the exact failing prefix',async()=>{
 for(const family of ['http','https']){
  const row=rows.find(v=>v.id===family+'-restored-pool');
  for(const count of [0,4]){
   const base=count?serviceBaseline(row.commands):labBase;
   const proposal=row.commands.slice(count).join('\n');
   const tx=await inspect(base,proposal);
   assert.equal(tx.status,'REVIEW');
   assert.equal(tx.rollback_gate.verified,false);
   const changed=tx.changes.find(c=>c.object==='ltm virtual /Common/qa_vip');
   for(const k of ['translate-address','translate-port'])assert.equal(changed.routing[k].after,'disabled');
   const seen=[];
   assert.equal(await tmshForecast(tx,base,proposal,async(b,p)=>{
    seen.push(p);
    return inspect(b,p);
   }),'ACCEPTANCE_POSSIBLE');
   assert.deepEqual(seen,(count?[1]:[4,5]).map(n=>proposal.split('\n').slice(0,n).join('\n')));
   assert.equal(await tmshForecast(tx,base,proposal),'UNKNOWN');
   assert.equal(await tmshForecast(tx,base,proposal,async()=>tx),'UNKNOWN');
   assert.equal(await tmshForecast(tx,base,proposal,(b,p)=>inspect(b,p+' ')),'UNKNOWN');
   for(const mutate of [
    t=>t.steps.at(-1).object='ltm virtual /Common/other',
    t=>t.findings[0].line++,
    t=>t.coverage.gaps[0].codes=['UNRESOLVED'],
    t=>t.rollback_gate.verified=true,
    t=>t.change_report.rollback.gate.verified=true,
    t=>t.changes.find(c=>c.object.endsWith('qa_vip')).routing['translate-port'].after='enabled',
   ]){
    const other=structuredClone(tx);
    mutate(other);
    assert.equal(await tmshForecast(other,base,proposal,inspect),'UNKNOWN');
   }
  }
 }
});

test('a command refused at staging cannot be repaired by a skipped step',async()=>{
 for(const {commands,id} of rows.filter(r=>r.id.includes('-repair-'))){
  const text=commands.join('\n');
  const tx=await inspect(labBase,text);
  assert.equal(tx.status,'FAIL');
  assert.deepEqual(tx.steps.slice(4).map(s=>s.status),['FAILED','SKIPPED']);
  assert.equal(await tmshForecast(tx,labBase,text,inspect),'REJECTION_RISK',id);
  for(const mutate of [
   t=>t.steps[5].status='STAGED',
   t=>t.steps[4].line--,
   t=>t.steps[4].object='ltm virtual /Common/other',
   t=>t.staged_count++,
   t=>t.findings[0].object='ltm virtual /Common/other',
   t=>t.findings[0].code='UNRESOLVED',
  ]){
   const other=structuredClone(tx);
   mutate(other);
   assert.equal(await tmshForecast(other,labBase,text,inspect),'UNKNOWN',id);
  }
 }
});

test('separate spelling trials bind both profiles and only apply to the exact staged edits',async()=>{
 const raw=read('test/rc91-ve-dnatwords.json'),receipt=JSON.parse(raw);
 const index=(await import('../public/rc91-dnatwords-data.mjs')).default;
 assert.equal(index.receiptDigest,hash(raw));
 assert.equal(index.vectorDigest,receipt.vectorDigest);
 assert.equal(index.purpose,'paired-dnatwords-reference');
 const vectors=dnatwordsVectors();
 assert.equal(vectors.length,30);
 for(const [i,{id,commands}] of vectors.entries()){
  const text=commands.join('\n');
  const proof=await pairedEdit(text);
  assert.equal(proof?.id,id,id);
  assert.ok(proof.edit&&proof.validationOnly&&proof.unchanged);
  assert.deepEqual(proof.observations.map(o=>o.profile),['asm,ltm','apm,ltm']);
  for(const flag of ['nativeVerified','eligible','deploymentEnabled','rollbackVerified','reentryAuthorized'])
   assert.equal(proof[flag],false);
  const [label,status,diagnostic]=receipt.reports[0][i];
  assert.equal(id,label);
  assert.deepEqual(receipt.reports[1][i],receipt.reports[0][i]);
  const accepted=status==='ACCEPTED';
  if(accepted){
   assert.ok(proof.observations.every(o=>o.bucket==='A'&&o.outcome==='ACCEPTED'&&o.code===null));
   assert.equal(proof.alternative,null);
  }else{
   assert.equal(status,'UNCLASSIFIED');
   assert.equal(diagnostic,'5:SYNTAX');
   assert.ok(proof.observations.every(o=>o.bucket==='?'&&o.outcome==='INCONCLUSIVE'&&o.code===null));
   assert.ok(proof.commandRefused&&proof.syntaxRefused&&proof.position===5);
   const fix=await pairedEdit(proof.alternative);
   assert.equal(fix.bucket,'A');
   assert.equal(proof.alternative.slice(0,proof.alternative.lastIndexOf(' ')),text.slice(0,text.lastIndexOf(' ')));
  }
  const edited=text.replaceAll('qa_','unseen_').replace('203.0.113.54:9443','203.0.113.222:4443');
  const isolated=commands.at(-1);
  assert.equal(await pairedEdit(edited),null);
  assert.equal(await pairedEdit(isolated),null);
  for(const [baseline,proposal] of [[labBase,text],[labBase,edited],[serviceBaseline(commands),isolated]]){
   const tx=await inspect(baseline,proposal);
   assert.equal(await tmshForecast(tx,baseline,proposal,inspect),accepted?'ACCEPTANCE_POSSIBLE':'REJECTION_RISK',id);
   if(!accepted){
    assert.equal(tx.status,'FAIL');
    assert.equal(tx.rollback_gate.verified,false);
   }
   assert.equal(await tmshForecast(tx,baseline,proposal+' ',inspect),'UNKNOWN');
  }
 }
});
