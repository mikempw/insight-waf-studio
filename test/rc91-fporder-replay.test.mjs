// Compare complete submitted create-only transcripts. An observed MCPD
// result is distinct from an offline inference on a renamed service.
import test from 'node:test';
import assert from 'node:assert/strict';
import {labBase,tmshDraft,tmshForecast} from '../public/rc91-tmsh.mjs';
import {checkFaststackReceipt} from './rc91-protocol-trial.mjs';
import {fporderVectors} from './rc91-fporder-vectors.mjs';
import {fptcpVectors} from './rc91-fptcp-vectors.mjs';
import {fpsideVectors} from './rc91-fpside-vectors.mjs';
import {fponeVectors} from './rc91-fpone-vectors.mjs';
import {read,hash,inspect} from './rc91-transaction-replay.mjs';

const stats={
 "fporder": {
  "ACCEPTANCE_POSSIBLE ACCEPTED": 24,
  "REJECTION_RISK ACCEPTED": 12,
  "REJECTION_RISK MCPD_REJECTED": 12
 },
 "fptcp": {
  "ACCEPTANCE_POSSIBLE ACCEPTED": 12,
  "REJECTION_RISK MCPD_REJECTED": 20,
  "ACCEPTANCE_POSSIBLE MCPD_REJECTED": 12,
  "REJECTION_RISK ACCEPTED": 4
 },
 "fpone": {
  "ACCEPTANCE_POSSIBLE ACCEPTED": 40,
  "ACCEPTANCE_POSSIBLE MCPD_REJECTED": 16
 },
 "fpside": {
  "ACCEPTANCE_POSSIBLE ACCEPTED": 38,
  "REJECTION_RISK MCPD_REJECTED": 20,
  "ACCEPTANCE_POSSIBLE MCPD_REJECTED": 2
 }
};
const pins={
 fpside:[fpsideVectors,'96b9b7d456a09d02b0d5e12d8da828a8fe7341ba1687e96703d81bbeb0f56457','f6d2c5dcf4488027866f03956a2d0718d33885dbbeeff13dbb6c28cf89e4e6db'],
 fporder:[fporderVectors,'9343b7d46e41647c2074ca1fae4929f1b6f37e8b85678d34c496f58ead669103','382840f51bd3cabcf6d063b14393d4ca1276a64e342c59a61c558820a330f3aa'],
 fptcp:[fptcpVectors,'5dd67ec61057ae121a8da6cf3057b608b9fb4181db85d9b4b84bdc2fb9c36a4b','43f6fb4e9ab475dcc66890668ecdef1feeffa57941c9cb2467271aa262a760e6'],
 fpone:[fponeVectors,'596b264e2dbddeb6d780640d09144e00361f33d7116a2703b88f14d4f3abe703','5925e0e724e78c3b45f393663173095416a9b73c7578e56333bbf44b19880873']
};
const textOf=row=>row.commands.join('\n');
const rows=new Map(),rowsById=new Map();
for(const [name,[vectors,planPin,receiptPin]] of Object.entries(pins)){
 const plan=read('test/rc91-'+name+'-plan.json'),raw=read('test/rc91-ve-'+name+'.json');
 assert.equal(hash(plan),planPin);
 assert.equal(hash(raw),receiptPin);
 const frozen=JSON.parse(plan),receipt=checkFaststackReceipt(name,JSON.parse(raw));
 assert.equal(frozen.worker,'d5d94a4da02ae0f21c6e49e3c880bb07bd973022b609c8dcb1e4bf688cd18fec');
 assert.equal(frozen.baseline,hash(labBase));
 assert.deepEqual(receipt.profiles,['asm,ltm','apm,ltm']);
 assert.deepEqual(receipt.reports[0],receipt.reports[1]);
 assert.ok(receipt.validationOnly&&receipt.unchanged&&!receipt.deploymentEnabled&&!receipt.rollbackVerified);
 const cases=vectors();
 assert.deepEqual(frozen.rows.map(r=>[r.id,r.proposal]),cases.map(r=>[r.id,hash(textOf(r))]));
 const measured=cases.map((row,i)=>{
  const text=textOf(row),[id,status,code]=receipt.reports[0][i];
  assert.equal(row.id,id);
  assert.ok(['ACCEPTED','MCPD_REJECTED'].includes(status));
  assert.equal(tmshDraft(text),true,id);
  if(rows.has(text))assert.deepEqual([status,code],[rows.get(text).status,rows.get(text).code],id);
  const result={name,id,text,status,code,previous:frozen.rows[i]};
  assert.equal(rowsById.has(id),false,id);
  rows.set(text,result);
  rowsById.set(id,result);
  return result;
 });
 test(name+' forecasts reproduce the two discarded observations, including originally incorrect predictions',async()=>{
  const counts={};
  for(const {id,text,status,code,previous} of measured){
   const accepted=status==='ACCEPTED';
   const forecast=accepted?'ACCEPTANCE_POSSIBLE':'REJECTION_RISK';
   const key=previous.prediction+' '+status;
   counts[key]=(counts[key]??0)+1;
   const tx=await inspect(labBase,text);
   assert.equal(tx.status,accepted?'PASS':'FAIL',id);
   assert.equal(tx.native_verified,false,id);
   assert.equal(await tmshForecast(tx,labBase,text,inspect),forecast,id);
   assert.equal(await tmshForecast(tx,labBase,text+' ',inspect),'UNKNOWN',id);
   if(accepted){
    assert.equal(code,null,id);
    assert.equal(tx.findings.length,0,id);
   }else{
    assert.equal(tx.change_report.decision,'BLOCK',id);
    assert.ok(tx.findings.some(f=>f.level==='FAIL'&&f.source==='candidate'&&
     f.object===tx.steps.at(-1).object&&f.line===tx.steps.length&&
     f.code===(name==='fpside'?'SSL_CONTEXT':'TLS_TRANSPORT_CONTEXT')&&
     f.f5_reference?.mode==='transaction'&&f.f5_reference.build==='0.0.25'&&
     f.f5_reference.target==='17.5.1.6'&&f.f5_reference.message_id+':3'===code),id+' '+code);
   }
  }
  assert.deepEqual(counts,stats[name]);
 });
}

test('only a bare TCP or HTTP token next to a following directional SSL block predicts the paired ordering fault',()=>{
 let affected=0;
 for(const {id,text,status,name,code} of rowsById.values()){
  if(name==='fpside')continue;
  const follows=/\/Common\/(?:tcp|http) \/Common\/(?:clientssl \{ context clientside|serverssl \{ context serverside) \}/.test(text);
  if(follows)affected++;
  assert.deepEqual([status,code],follows?['MCPD_REJECTED','01070734:3']:['ACCEPTED',null],id);
 }
 assert.equal(affected,60);
});

test('bare TLS adjacent to the opposite directional context differs from an empty settings block',()=>{
 for(const [bare,empty] of [['sc-bare-front','sc-empty-front'],['cs-bare-back','cs-empty-back']]){
  const refused=rowsById.get(bare),allowed=rowsById.get(empty);
  assert.equal(refused.previous.prediction,'ACCEPTANCE_POSSIBLE',bare);
  assert.deepEqual([refused.status,refused.code],['MCPD_REJECTED','01070734:3'],bare);
  assert.deepEqual([allowed.status,allowed.code],['ACCEPTED',null],empty);
  assert.equal(allowed.text.replace(' { }',''),refused.text);
 }
});

test('all TCP, HTTP and directional TLS permutations retain their four distinct argument forms',()=>{
 const orders=new Map(),counts={};
 for(const {id,name} of rowsById.values()){
  if(name==='fpside')continue;
  const [order,form]=id.split('-');
  if(!orders.has(order)){
   orders.set(order,new Set());
   const shape=[...order].sort().join('');
   counts[shape]=(counts[shape]??0)+1;
  }
  orders.get(order).add(form);
 }
 assert.deepEqual(counts,{chst:24,cht:6,hst:6,ht:2});
 for(const formats of orders.values())assert.deepEqual([...formats].sort(),['all','both','http','tcp']);
 assert.equal(rowsById.size,212);
 assert.equal(rows.size,208);
 for(const [id,other] of [['client-front','thc-all'],['server-back','ths-all'],['cs-front-back','thcs-all'],['sc-back-front','thsc-all']]){
  assert.equal(rowsById.get(id).text,rowsById.get(other).text);
 }
});

test('changed names are independent model-only inputs, and another order cannot supply their evidence',async()=>{
 for(const {id,text,status,name} of rows.values()){
  const variant=text.replaceAll('qa_ctl_','unseen_profile_').replaceAll('192.0.2.186','203.0.113.70');
  assert.notEqual(text,variant);
  assert.equal(rows.has(variant),false,id);
  const tx=await inspect(labBase,variant);
  assert.equal(await tmshForecast(tx,labBase,variant,inspect),status==='ACCEPTED'?'ACCEPTANCE_POSSIBLE':'REJECTION_RISK',id);
  assert.equal(tx.native_verified,false,id);
  assert.equal(await tmshForecast(tx,labBase,text,inspect),'UNKNOWN',id);
  const [key,form,side]=id.split('-');
  const reversed=name!=='fpside'?key.split('').reverse().join('')+'-'+form:
   side?(key==='cs'?'sc':'cs')+'-'+side+'-'+form:(key==='client'?'server':'client')+'-'+form;
  const other=rowsById.get(reversed);
  assert.ok(other&&other.id!==id,id);
  const stale=await inspect(labBase,other.text);
  assert.equal(await tmshForecast(stale,labBase,text,inspect),'UNKNOWN',id);
 }
});

// Change only the ambiguous setting(s), never reorder the profiles.
// Require an accepted exact transaction for the same service and order.
function corrections(text){
 const replacements={tcp:'all',http:'all',clientssl:'clientside',serverssl:'serverside'};
 const changes=[];
 for(const [name,side] of Object.entries(replacements)){
  const token='/Common/'+name;
  const old=new RegExp(token+'(?: \\{ (?:context (?:clientside|serverside|all) )?\\})?').exec(text)?.[0];
  const explicit=token+' { context '+side+' }';
  if(old&&old!==explicit)changes.push([old,explicit]);
 }
 assert.ok(changes.length<=2);
 const variants=changes.map(([a,b])=>text.replace(a,b));
 if(changes.length===2)variants.push(variants[0].replace(...changes[1]));
 return variants;
}

test('every refusal has a paired repair using explicit profile settings in the original order',async()=>{
 let count=0;
 for(const {id,text,status} of rows.values()){
  if(status!=='MCPD_REJECTED')continue;
  const alternatives=corrections(text);
  const fixed=alternatives.find(v=>rows.get(v)?.status==='ACCEPTED');
  assert.ok(fixed,id);
  const tx=await inspect(labBase,fixed);
  assert.equal(tx.status,'PASS',id);
  assert.equal(await tmshForecast(tx,labBase,text,inspect),'UNKNOWN',id);
  assert.equal(await tmshForecast(tx,labBase,fixed,inspect),'ACCEPTANCE_POSSIBLE',id);
  count++;
 }
 assert.equal(count,82);
});

test('inconsistent profile findings cannot establish a rejection forecast',async()=>{
 const row=rowsById.get('thcs-http');
 assert.equal(row.status,'MCPD_REJECTED');
 const tx=await inspect(labBase,row.text);
 for(const id of ['tcsh-http','thcs-all']){
  const text=rowsById.get(id).text;
  const relabeled=structuredClone(tx);
  relabeled.change_report.sha256.proposal=hash(text);
  assert.equal(await tmshForecast(relabeled,labBase,text,inspect),'UNKNOWN',id);
 }
 for(const mutate of [
  r=>{r.findings[0].line--},r=>{r.findings[0].f5_reference.message_id='01070022'},
  r=>{r.findings[0].f5_reference.mode='merge'},r=>{r.findings[0].f5_reference.build='unknown'},
  r=>{r.coverage.gaps[0].object=r.steps[0].object},r=>{r.coverage.gaps[0].line--},
  r=>{r.coverage.gaps[0].fields_on_line=[]},r=>{r.coverage.gaps[0].codes=[]},
  r=>{r.change_report.rollback.gate.verified=true},r=>{r.change_report.finding_codes.TLS_TRANSPORT_CONTEXT=0}
 ]){
  const edited=structuredClone(tx);
  mutate(edited);
  assert.equal(await tmshForecast(edited,labBase,row.text,inspect),'UNKNOWN',String(mutate));
 }
});

test('unknown dependency or unmeasured listener settings cannot borrow the tested bare HTTP verdict',async()=>{
 const {text}=rowsById.get('thcs-http');
 for(const edit of [
  text.replace('/Common/clientssl','/Common/other_ssl'),
  text.replace('/Common/serverssl','/Common/other_ssl'),
  text.replace('source-address-translation { type automap }','source-address-translation { type none }'),
  text+' description extra'
 ]){
  assert.notEqual(text,edit);
  assert.equal(rows.has(edit),false);
  const tx=await inspect(labBase,edit);
  assert.equal(await tmshForecast(tx,labBase,edit,inspect),'UNKNOWN');
 }
});

test('a conflicting side assignment cannot be moved to a braced or corrected attachment',async()=>{
 for(const [invalid,valid] of [['sc-bare-front','sc-empty-front'],['cs-bare-back','cs-empty-back'],['cs-back-front','cs-front-back']]){
  const {text}=rowsById.get(invalid),alternative=rowsById.get(valid).text;
  const tx=await inspect(labBase,text);
  assert.equal(await tmshForecast(tx,labBase,text,inspect),'REJECTION_RISK',invalid);
  const moved=structuredClone(tx);
  moved.change_report.sha256.proposal=hash(alternative);
  assert.equal(await tmshForecast(moved,labBase,alternative,inspect),'UNKNOWN',valid);
  tx.findings[0].f5_reference.message_id='01070022';
  assert.equal(await tmshForecast(tx,labBase,text,inspect),'UNKNOWN',invalid);
 }
});
