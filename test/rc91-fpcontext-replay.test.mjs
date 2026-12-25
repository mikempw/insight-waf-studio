import test from 'node:test';
import assert from 'node:assert/strict';
import {fpcontextVectors} from './rc91-fpcontext-vectors.mjs';
import {labBase,tmshForecast} from '../public/rc91-tmsh.mjs';
import {checkFaststackReceipt} from './rc91-protocol-trial.mjs';
import {inspect,read,hash} from './rc91-transaction-replay.mjs';
import {faststackVectors} from './rc91-faststack-vectors.mjs';
import {commands as historical} from './ltm-transaction.mjs';

const vectors=fpcontextVectors();
const textOf=row=>row.commands.join('\n');
const undoOf=row=>row.commands.slice().reverse().map(line=>{
 const [,object]=/^create (ltm (?:virtual|pool|node) \/Common\/qa_[a-z_]+) /.exec(line);
 return 'delete '+object;
});

test('distinguish explicit, empty and omitted TCP and HTTP contexts under dual stock TLS',async()=>{
 const raw=read('test/rc91-ve-fpcontext.json'),plan=read('test/rc91-fpcontext-plan.json');
 assert.equal(hash(raw),'38016ca6ebed958253fbcf3ca875f29b7c3c7f9d65217579a5aec1f5646f494c');
 assert.equal(hash(plan),'04d8fb410a00b9c9c1c2d645374ba08069e8ba8a9186e6d9a84294e54c1cd2b0');
 const r=checkFaststackReceipt('fpcontext',JSON.parse(raw));
 const [one,two]=r.reports;
 assert.deepEqual(one,two);
 const frozen=JSON.parse(plan);
 assert.equal(frozen.baseline,hash(labBase));
 assert.equal(frozen.worker,'56a15ae33a9a89f64b4dd062e47178d9c1b09e7e381435e604d0e728186c78a0');
 assert.equal(frozen.rows.length,27);
 assert.equal(frozen.rows.filter(r=>r.prediction==='UNKNOWN').length,18);
 const reference=faststackVectors().find(row=>row.id==='bridge-stock');
 const prior=checkFaststackReceipt('fpbridge',JSON.parse(read('test/rc91-ve-fpbridge.json')));
 const duplicate=vectors.findIndex(row=>textOf(row)===textOf(reference));
 assert.equal(vectors[duplicate].id,'bridge-empty-all');
 for(const [p,report] of prior.reports.entries())
  assert.deepEqual(r.reports[p][duplicate].slice(1),report.find(row=>row[0]===reference.id).slice(1));
 assert.equal(textOf(vectors.find(row=>row.id==='cookie-bare-bare')),
  historical.join('\n').replaceAll(' { context all }',''));
 const counts={};
 let restored=0,omissions=0;
 for(const [i,row] of vectors.entries()){
  const text=textOf(row),[id,status,code]=one[i];
  assert.equal(id,row.id);
  assert.deepEqual([frozen.rows[i].id,frozen.rows[i].proposal],[id,hash(text)]);
  const tx=await inspect(labBase,text);
  const forecast=await tmshForecast(tx,labBase,text,inspect);
  assert.equal(await tmshForecast(tx,labBase,text+' ',inspect),'UNKNOWN');
  counts[code??status]=(counts[code??status]??0)+1;
  const [,tcp,http]=id.split('-');
  assert.equal(frozen.rows[i].status,tcp==='all'?'PASS':'REVIEW');
  assert.equal(frozen.rows[i].prediction,tcp==='all'?'ACCEPTANCE_POSSIBLE':'UNKNOWN');
  assert.equal(status,http==='bare'?'MCPD_REJECTED':'ACCEPTED',id);
  if(status!=='ACCEPTED'){
   assert.equal(status,'MCPD_REJECTED');
   assert.equal(forecast,'REJECTION_RISK',id);
   assert.equal(tx.status,'FAIL',id);
   assert.equal(tx.rollback_gate.verified,false);
   assert.ok(tx.findings.some(f=>f.level==='FAIL'&&f.code==='TLS_TRANSPORT_CONTEXT'&&
    f.f5_reference?.message_id==='01070734'),id);
   const alternative=id.replace(/-bare$/,'-all');
   assert.equal(textOf(vectors.find(r=>r.id===alternative)),text.replace('/Common/http /Common/clientssl',
    '/Common/http { context all } /Common/clientssl'));
   for(const observed of r.reports)
    assert.deepEqual(observed.find(v=>v[0]===alternative),[alternative,'ACCEPTED',null]);
   continue;
  }
  assert.equal(forecast,'ACCEPTANCE_POSSIBLE',id);
  assert.equal(tx.status,'PASS',id);
  const undo=undoOf(row);
  const back=await inspect(labBase,text,undo.join('\n')+'\n');
  assert.equal(back.rollback_gate.verified,true,id);
  assert.equal(back.manual_rollback.matches_baseline,true,id);
  restored++;
  for(const [n,line] of undo.entries()){
   const bad=await inspect(labBase,text,undo.toSpliced(n,1).join('\n')+'\n');
   assert.equal(bad.status,'FAIL',id+' '+line);
   assert.equal(bad.rollback_gate.verified,false,id);
   assert.equal(bad.manual_rollback.matches_baseline,false,id);
   omissions++;
  }
 }
 assert.deepEqual(counts,{ACCEPTED:18,'01070734:3':9});
 assert.deepEqual([restored,omissions],[18,66]);
});
