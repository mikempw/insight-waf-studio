// Replaying a staged command is a forecast. Only its unmodified, digest-bound
// input has a paired receipt. Neither path establishes a working data plane.
import test from 'node:test';
import assert from 'node:assert/strict';
import {labBase,tmshDraft,tmshForecast} from '../public/rc91-tmsh.mjs';
import {faststackVectors} from './rc91-faststack-vectors.mjs';
import {fprepairVectors} from './rc91-fprepair-vectors.mjs';
import {fpmodifyVectors} from './rc91-fpmodify-vectors.mjs';
import {faststackScopes} from './rc91-faststack-scopes.mjs';
import {checkFaststackReceipt} from './rc91-protocol-trial.mjs';
import {hash,inspect,read} from './rc91-transaction-replay.mjs';

const vectors=faststackVectors();
const textOf=row=>row.commands.join('\n');
const example=id=>textOf(vectors.find(v=>v.id===id));
const archived=read('test/rc91-faststack-plan.json');
const plan=JSON.parse(archived);
const byId=new Map(plan.rows.map(r=>[r.id,r]));

test('staged transport plan binds every complete command in the original order',()=>{
 assert.equal(hash(archived),'c7efeca0b3abf85359b1a20d0c9adbf2b52da20ac23d6e0d8c05c05410e1bbc1');
 assert.equal(plan.baseline,hash(labBase));
 assert.equal(plan.worker,'56a15ae33a9a89f64b4dd062e47178d9c1b09e7e381435e604d0e728186c78a0');
 assert.equal(byId.size,164);
 assert.deepEqual(plan.rows.map(({id,proposal})=>[id,proposal]),vectors.map(v=>[v.id,hash(textOf(v))]));
 const before={};
 for(const row of plan.rows)before[row.prediction]=(before[row.prediction]??0)+1;
 assert.deepEqual(before,{ACCEPTANCE_POSSIBLE:42,REJECTION_RISK:100,UNKNOWN:22});
});

const classes=new Map();
const codes=new Map();
function checkDiagnostic(tx,id,code){
 const references=tx.findings.filter(f=>f.f5_reference?.mode==='transaction');
 if(code===null){
  assert.equal(references.length,0,id);
  return;
 }
 assert.equal(tx.status,'FAIL',id);
 assert.ok(references.some(({level,source,f5_reference:r})=>source==='candidate'&&level==='FAIL'&&
  r.message_id+':3'===code&&r.target==='17.5.1.6'&&r.build==='0.0.25'),id+' '+code);
}
const pins={
 fpclear:['5f03d4d428dc8b9ef84a1787d3910e307f2711e18d379211536dbf66b9306c93',
  {ACCEPTED:13,'01070734:3':4,'01070096:3':6,'01070095:3':13,'01070288:3':1}],
 fpbridge:['a0e584c471cc2c6bb2e3497c8f216c2dcf755af774798d3dc913d06862fabe39',
  {ACCEPTED:17,'01070734:3':27,'01070288:3':1}],
 fporigin:['479af79e494d69d7c0a5c264da595a8cf5ac97b22e2464f2c3570823a2ac9cbe',
  {ACCEPTED:12,'01070734:3':24,'01070288:3':1}],
 fpterminating:['0935c2fe4c176cb3f5c99bb113d0565053b5530a17a97479d17ad6ea329231d5',
  {ACCEPTED:17,'01070734:3':27,'01070288:3':1}],
};
for(const scope of faststackScopes){
 const raw=read('test/rc91-ve-'+scope+'.json');
 const [digest,expected]=pins[scope];
 assert.equal(hash(raw),digest);
 const receipt=checkFaststackReceipt(scope,JSON.parse(raw));
 for(const [id,status,code] of receipt.reports[0]){
  classes.set(id,status==='ACCEPTED'?'ACCEPTANCE_POSSIBLE':'REJECTION_RISK');
  codes.set(id,code);
 }
 test(scope+' discarded TMSH observations bind to both profiles and stay separate from recovery',async()=>{
  const rows=vectors.filter(v=>'fp'+v.group===scope);
  assert.deepEqual(receipt.profiles,['asm,ltm','apm,ltm']);
  assert.deepEqual(receipt.reports[0],receipt.reports[1]);
  const counts={};
  for(const [i,row] of rows.entries()){
   const text=textOf(row),{id}=row;
   assert.equal(tmshDraft(text),true,id);
   assert.equal(hash(text),byId.get(id).proposal,id);
   const [key,outcome,code]=receipt.reports[0][i];
   assert.equal(key,id);
   assert.ok(['ACCEPTED','MCPD_REJECTED'].includes(outcome),id);
   const classification=code??outcome;
   counts[classification]=(counts[classification]??0)+1;
   const tx=await inspect(labBase,text),before=structuredClone(tx);
   checkDiagnostic(tx,id,code);
   assert.equal(tx.staged_count,row.commands.length,id);
   assert.ok(tx.steps.every(s=>s.status==='STAGED'),id);
   const forecast=await tmshForecast(tx,labBase,text,inspect);
   assert.equal(forecast,outcome==='ACCEPTED'?'ACCEPTANCE_POSSIBLE':'REJECTION_RISK',id+' '+code);
   assert.deepEqual(tx,before,id);
   if(outcome!=='ACCEPTED')assert.notEqual(tx.status,'PASS',id);
   if(tx.status!=='PASS'){
    assert.equal(tx.change_report.decision,'BLOCK',id);
    assert.equal(tx.rollback_gate.verified,false,id);
   }
  }
  assert.deepEqual(counts,expected);
 });
}

test('the paired receipts resolve the 22 open transport forecasts without reversing the other 142',()=>{
 assert.equal(classes.size,164);
 const resolved={};
 for(const {id,prediction} of plan.rows){
  const result=classes.get(id);
  if(prediction==='UNKNOWN')resolved[result]=(resolved[result]??0)+1;
  else assert.equal(result,prediction,id);
 }
 assert.deepEqual(resolved,{ACCEPTANCE_POSSIBLE:17,REJECTION_RISK:5});
});

test('renamed synthetic services retain the forecast without acquiring measured evidence',async()=>{
 const seen=new Set(plan.rows.map(r=>r.proposal));
 let count=0;
 for(const row of vectors){
  const original=textOf(row);
  const text=original.replaceAll('qa_fp_','east_service_').replaceAll('qa_ctl_','west_service_')
   .replaceAll('192.0.2.186','192.0.2.63').replaceAll('198.51.100.186','198.51.100.116');
  assert.equal(seen.has(hash(text)),false,row.id);
  seen.add(hash(text));
  const tx=await inspect(labBase,text);
  assert.equal(await tmshForecast(tx,labBase,original,inspect),'UNKNOWN',row.id);
  const expected=classes.get(row.id);
  assert.ok(expected,row.id);
  assert.equal(await tmshForecast(tx,labBase,text,inspect),expected,row.id);
  checkDiagnostic(tx,row.id,codes.get(row.id));
  assert.equal(tx.native_verified,false,row.id);
  if(expected==='REJECTION_RISK')assert.equal(tx.rollback_gate.verified,false,row.id);
  count++;
 }
 assert.equal(count,164);
});

test('transport warnings must belong to the typed listener and cover its entire finding set',async()=>{
 for(const id of ['clear-fp-fasttcp-http','clear-fp-udp-reuse','terminating-fp-udp-http',
  'bridge-fp-udp-router','origin-fp-udp-shared','bridge-fp-fasttcp-plain','bridge-stock-reuse']){
  const text=example(id),tx=await inspect(labBase,text);
  for(const mutate of [
   x=>{x.findings[0].object=x.steps[0].object},x=>{x.findings[0].line--},
   x=>{x.findings[0].code='UDP_CLIENTSSL_REVIEW'},x=>{x.findings[0].source='rollback'},
   x=>{x.coverage.gaps[0].object=x.steps[0].object},x=>{x.coverage.gaps[0].codes=[]},
   x=>{x.coverage.gaps[0].removed=true},x=>{x.coverage.clear++},
   x=>{x.change_report.net_changes--},x=>{x.changes[0].object=x.steps[1].object},
   x=>{x.change_report.finding_codes.ROLLBACK_REQUIRED=0},
   x=>{x.rollback_gate.status='VERIFIED'},x=>{x.change_report.rollback.gate.verified=true}
  ]){
   const invalid=structuredClone(tx);
   mutate(invalid);
   assert.equal(await tmshForecast(invalid,labBase,text,inspect),'UNKNOWN',id+' '+mutate);
  }
 }
});

const repairs=fprepairVectors();
const trial=id=>textOf(repairs.find(r=>r.id===id));
test('repair predictions concern the last state of a single transaction only',async()=>{
 const frozen=read('test/rc91-fprepair-plan.json'),raw=read('test/rc91-ve-fprepair.json');
 assert.equal(hash(frozen),'3acf581a6f9030ee29fc56b3deebc6c74b0fa240fce3d676391576d81eac537c');
 assert.equal(hash(raw),'ffe421533a4d2b2ee9c1c49ee75590a8820791359329018639d1d0b5a7d4541d');
 const {worker,baseline,rows}=JSON.parse(frozen);
 assert.deepEqual([worker,baseline],[plan.worker,plan.baseline]);
 assert.deepEqual(rows.map(r=>[r.id,r.proposal]),repairs.map(v=>[v.id,hash(textOf(v))]));
 assert.equal(rows.filter(r=>r.prediction==='UNKNOWN').length,21);
 const receipt=checkFaststackReceipt('fprepair',JSON.parse(raw));
 assert.deepEqual(receipt.reports[0],receipt.reports[1]);
 const counts={};
 for(const [i,{id,commands}] of repairs.entries()){
  const [label,outcome,code]=receipt.reports[0][i];
  assert.equal(label,id);
  counts[code??outcome]=(counts[code??outcome]??0)+1;
  const text=commands.join('\n'),tx=await inspect(labBase,text);
  checkDiagnostic(tx,id,code);
  const verdict=await tmshForecast(tx,labBase,text,inspect);
  if(outcome==='MCPD_REJECTED'){
   assert.equal(verdict,'REJECTION_RISK',id);
   assert.notEqual(tx.status,'PASS',id);
   assert.equal(tx.rollback_gate.verified,false,id);
   continue;
  }
  assert.equal(outcome,'ACCEPTED',id);
  if(id.endsWith('cleanup')){
   assert.equal(tx.change_report.decision,'NO_CHANGE',id);
   assert.deepEqual(tx.changes,[],id);
   assert.equal(tx.rollback_gate.verified,false,id);
   assert.equal(verdict,id==='cleanup'?'ACCEPTANCE_POSSIBLE':'CLEANUP_ONLY',id);
  }else{
   assert.equal(tx.changes.length,4,id);
   assert.equal(verdict,'ACCEPTANCE_POSSIBLE',id);
  }
 }
 assert.deepEqual(counts,{ACCEPTED:22,'01020036:3':1,'01070734:3':5});
});

test('a synthetic repair needs matching reports for each earlier listener state',async()=>{
 for(const row of repairs.filter(r=>r.commands.length>4)){
  const {id,commands}=row;
  const text=textOf(row).replaceAll('qa_fp_','unseen_').replaceAll('192.0.2.186','192.0.2.112');
  assert.notEqual(text,textOf(row));
  const current=await inspect(labBase,text);
  assert.equal(await tmshForecast(current,labBase,text),'UNKNOWN',id);
  const prefixes=text.split('\n').slice(0,commands.length===6?5:4);
  const seen=[];
  const forecast=await tmshForecast(current,labBase,text,async(base,source)=>{
   assert.equal(base,labBase);
   seen.push(source);
   return inspect(base,source);
  });
  assert.deepEqual(seen,prefixes.length===5?[prefixes.slice(0,4).join('\n'),prefixes.join('\n')]:[prefixes.join('\n')],id);
  assert.equal(forecast,await tmshForecast(await inspect(labBase,textOf(row)),labBase,textOf(row),inspect),id);
  for(const at of seen){
   const stale=await inspect(labBase,at+' ');
   const result=await tmshForecast(current,labBase,text,(base,source)=>source===at?stale:inspect(base,source));
   assert.equal(result,'UNKNOWN',id);
  }
 }
});

test('other profile replacements and cleanup orders cannot borrow the full-batch forecast',async()=>{
 const cleanup=trial('notls-cleanup').split('\n');
 [cleanup[4],cleanup[5]]=[cleanup[5],cleanup[4]];
 for(const text of [
  cleanup.join('\n'),
  trial('missing-repair').replace('qa_fp_missing','qa_fp_missing { context clientside } /Common/extra'),
  trial('side-repair').replace('context all','context clientside'),
  trial('side-repair').replace('profiles add','profiles replace-all-with'),
  trial('side-repair').replace('profiles add { ','profiles add { /Common/other { } '),
  trial('side-repair')+'\ncreate ltm node /Common/qa_fp_other address 192.0.2.148'
 ]){
  const final=await inspect(labBase,text);
  assert.equal(await tmshForecast(final,labBase,text,inspect),'UNKNOWN',text);
 }
});

test('HTTP context replacements use the final profile list, including when the pool was edited last',async()=>{
 const frozen=read('test/rc91-fpmodify-plan.json'),raw=read('test/rc91-ve-fpmodify.json');
 assert.equal(hash(frozen),'1ccb28b4a52d043e1b2acf6d3179d89d908d771a9de367e3d08fe71f21ed5ea4');
 assert.equal(hash(raw),'c523780c6746f960df6d516073347e94f987906524d9c93afc637cf43b043bbc');
 const {worker,baseline,rows}=JSON.parse(frozen),edits=fpmodifyVectors();
 assert.deepEqual([worker,baseline],[plan.worker,plan.baseline]);
 assert.deepEqual(rows.map(r=>[r.id,r.proposal]),edits.map(v=>[v.id,hash(textOf(v))]));
 assert.equal(rows.filter(r=>r.prediction==='UNKNOWN').length,23);
 assert.deepEqual(rows.filter(r=>r.prediction!=='UNKNOWN').map(r=>r.id),[
  'start','same','pool','empty-restore','all-bad','all-corrected-pool'
 ]);
 assert.equal(rows.find(r=>r.id==='all-bad').prediction,'ACCEPTANCE_POSSIBLE');
 const receipt=checkFaststackReceipt('fpmodify',JSON.parse(raw));
 assert.deepEqual(receipt.reports[0],receipt.reports[1]);
 const counts={};
 for(const [i,row] of edits.entries()){
  const {id}=row,[key,status,code]=receipt.reports[0][i];
  assert.equal(key,id);
  assert.ok(['ACCEPTED','MCPD_REJECTED'].includes(status));
  const source=textOf(row);
  const expected=status==='MCPD_REJECTED'?'REJECTION_RISK':id.endsWith('-teardown')?'CLEANUP_ONLY':'ACCEPTANCE_POSSIBLE';
  if(id==='all-bad')assert.equal(status,'MCPD_REJECTED');
  counts[expected]=(counts[expected]??0)+1;
  const variant=source.replaceAll('qa_ctl_','other_service_').replaceAll('192.0.2.186','203.0.113.61');
  assert.notEqual(hash(variant),rows[i].proposal);
  for(const text of [source,variant]){
   const tx=await inspect(labBase,text);
   checkDiagnostic(tx,id,code);
   assert.equal(await tmshForecast(tx,labBase,text,inspect),expected,id);
   assert.equal(tx.rollback_gate.verified,expected==='ACCEPTANCE_POSSIBLE',id);
   assert.equal(tx.native_verified,false,id);
   if(expected==='CLEANUP_ONLY')assert.equal(tx.change_report.decision,'NO_CHANGE',id);
   if(expected==='REJECTION_RISK'){
    assert.equal(code,'01070734:3',id);
    assert.equal(tx.change_report.decision,'BLOCK',id);
   }
  }
 }
 assert.deepEqual(counts,{ACCEPTANCE_POSSIBLE:19,REJECTION_RISK:7,CLEANUP_ONLY:3});
});

test('a stale or missing profile edit cannot explain a successful reset or teardown',async()=>{
 for(const row of fpmodifyVectors().filter(r=>/-(restore|reset|repair|teardown|corrected-pool)$/.test(r.id))){
  const text=textOf(row),tx=await inspect(labBase,text),prefix=row.commands.slice(0,row.commands.length===4?3:4).join('\n');
  const stale=await inspect(labBase,prefix+' ');
  assert.equal(await tmshForecast(tx,labBase,text),'UNKNOWN',row.id);
  assert.equal(await tmshForecast(tx,labBase,text,(b,t)=>t===prefix?stale:inspect(b,t)),'UNKNOWN',row.id);
  assert.equal(await tmshForecast(tx,labBase,text,(b,t)=>t===prefix?tx:inspect(b,t)),'UNKNOWN',row.id);
 }
});

test('a model-only cleanup requires a coherent blocked prefix and full ordered deletion',async()=>{
 const trial=id=>textOf(fpmodifyVectors().find(v=>v.id===id));
 const cleanup=trial('all-teardown').split('\n');
 [cleanup[4],cleanup[5]]=[cleanup[5],cleanup[4]];
 for(const edit of [
  cleanup.join('\n'),
  trial('empty-reset').replace('qa_ctl_node:443','qa_ctl_node:8443'),
  trial('all-repair').replace('profiles add','profiles replace-all-with'),
  trial('bare-teardown').replace(' source-address',' description extra source-address')
 ]){
  const tx=await inspect(labBase,edit);
  assert.equal(await tmshForecast(tx,labBase,edit,inspect),'UNKNOWN',edit);
 }
 const text=trial('all-teardown'),tx=await inspect(labBase,text);
 for(const mutate of [
  report=>{report.findings[0].line=3},report=>{report.findings[0].object=report.steps[0].object},
  report=>{report.change_report.rollback.gate.verified=true},report=>{report.rollback_gate.required=false}
 ]){
  const result=await tmshForecast(tx,labBase,text,async(b,t)=>{
   const report=await inspect(b,t);
   if(report.status==='FAIL')mutate(report);
   return report;
  });
  assert.equal(result,'UNKNOWN',String(mutate));
 }
});

test('a different proposal or baseline cannot reuse a transport forecast',async()=>{
 for(const id of ['clear-fp-fasttcp-http','clear-fp-udp-reuse','terminating-fp-udp-http',
  'bridge-fp-udp-router','origin-fp-udp-shared','bridge-fp-fasttcp-plain','bridge-stock']){
  const text=example(id),tx=await inspect(labBase,text);
  for(const stale of [text+' ',text+'\n',text.replaceAll('qa_','customer_'),
   text.replace('198.51.100.186','198.51.100.187'),text.split('\n').reverse().join('\n')]){
   assert.equal(await tmshForecast(tx,labBase,stale,inspect),'UNKNOWN',id);
  }
  assert.equal(await tmshForecast(tx,labBase+'# changed\n',text,inspect),'UNKNOWN',id);
  for(const mutate of [
   x=>{x.applied=true},x=>{x.native_verified=true},x=>{x.strict=false},x=>{x.target_version='21.1'},
   x=>{x.steps.at(-1).status='SKIPPED'},x=>{x.steps.at(-1).object=x.steps[0].object},
   x=>{x.staged_count--},x=>{x.change_report.sha256.baseline='1'.repeat(64)},
   x=>{x.change_report.sha256.proposal='0'.repeat(64)},x=>{x.coverage.truncated=true},
   x=>{x.change_report.decision='APPROVE'},x=>{x.rollback_gate.verified=!x.rollback_gate.verified}
  ]){
   const invalid=structuredClone(tx);
   mutate(invalid);
   assert.equal(await tmshForecast(invalid,labBase,text,inspect),'UNKNOWN',id+' '+mutate);
  }
 }
});

test('synthetic edits outside the measured service grammar stay unknown',async()=>{
 for(const id of ['bridge-fp-udp-shared','bridge-fp-udp-router','terminating-stock-reuse','clear-fast-cookie']){
  const source=example(id);
  for(const [base,text] of [
   [labBase+'ltm node /Common/other_node { address 192.0.2.55 }\n',source],
   [labBase,source+' description extra'],
   [labBase,source+'\ncreate ltm node /Common/extra_backend address 192.0.2.202'],
   [labBase,source.replace(':443 }',':8443 }')],
   [labBase,source.replaceAll(':443',':853')],
   [labBase,source.replace('address ','address  ')],
   [labBase,source.replace(' source-address-translation ',' serverssl-use-sni enabled source-address-translation ')],
   [labBase,source.replace('/Common/oneconnect','/Common/nonexistent')],
   [labBase,source.replace('renegotiation disabled','renegotiation enabled')]
  ]){
   if(base===labBase&&text===source)continue;
   const tx=await inspect(base,text);
   assert.equal(await tmshForecast(tx,base,text,inspect),'UNKNOWN',id+' '+text);
   assert.equal(tx.rollback_gate.verified,false);
  }
 }
});
