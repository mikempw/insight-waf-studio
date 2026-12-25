// The paired receipts cover the forward transaction. Replay the independent
// undo locally, including every missing delete and unsafe ordering.
import test from 'node:test';
import assert from 'node:assert/strict';
import {labBase} from '../public/rc91-tmsh.mjs';
import {boundRecovery,generatedRecovery} from '../public/rollback-evidence.mjs';
import {boundFaststackUndo} from '../public/rc91-faststack-builder.mjs';
import {fporderVectors} from './rc91-fporder-vectors.mjs';
import {fponeVectors} from './rc91-fpone-vectors.mjs';
import {fptcpVectors} from './rc91-fptcp-vectors.mjs';
import {fpsideVectors} from './rc91-fpside-vectors.mjs';
import {checkFaststackReceipt} from './rc91-protocol-trial.mjs';
import {inspect,hash,read} from './rc91-transaction-replay.mjs';

const catalogs={fporder:fporderVectors(),fpone:fponeVectors(),fptcp:fptcpVectors(),fpside:fpsideVectors()};
const first=new Map();
for(const [scope,rows] of Object.entries(catalogs))for(const {commands,id} of rows){
 const text=commands.join('\n');
 if(!first.has(text))first.set(text,{scope,id});
}
const join=lines=>lines.join('\n')+'\n';
const unsafeOrders=['021','102','120','201','210'];
const accepted={fporder:36,fptcp:16,fpone:40,fpside:34};

function deletes(commands){
 assert.equal(commands.length,3);
 return commands.map((line,i)=>{
  const [,type,path]=/^create ltm (node|pool|virtual) (\/Common\/qa_[a-z_]+) /.exec(line);
  assert.equal(type,['node','pool','virtual'][i]);
  return 'delete ltm '+type+' '+path;
 }).reverse();
}

async function checkFailure(tx,text,script,id){
 assert.equal(tx.status,'FAIL',id);
 assert.equal(tx.change_report.decision,'BLOCK',id);
 assert.equal(tx.rollback_gate.verified,false,id);
 assert.equal(tx.change_report.rollback.gate.verified,false,id);
 assert.equal(await boundFaststackUndo(tx,labBase,text,script),false,id);
}

for(const [scope,rows] of Object.entries(catalogs)){
 test(scope+' checks modeled restoration separately from the recorded forward batch',async t=>{
  const receipt=checkFaststackReceipt(scope,JSON.parse(read('test/rc91-ve-'+scope+'.json')));
  const [a,b]=receipt.reports;
  assert.deepEqual(a,b);
  assert.equal(a.length,rows.length);
  assert.equal(receipt.validationOnly,true);
  assert.equal(receipt.unchanged,true);
  assert.equal(receipt.rollbackVerified,false);
  assert.equal(receipt.deploymentEnabled,false);
  const counts={restored:0,refused:0,repeated:0,omissions:0,unsafeOrders:0};
  for(const [i,{commands,id}] of rows.entries()){
   const [name,outcome]=a[i];
   assert.equal(id,name);
   const text=commands.join('\n'),inverse=deletes(commands),script=join(inverse);
   const prior=first.get(text);
   if(prior.scope!==scope){
    const earlier=checkFaststackReceipt(prior.scope,JSON.parse(read('test/rc91-ve-'+prior.scope+'.json')));
    for(const report of earlier.reports)assert.deepEqual(report.find(r=>r[0]===prior.id).slice(1),a[i].slice(1));
    counts.repeated++;
    continue;
   }
   const forward=await inspect(labBase,text);
   const replay=await inspect(labBase,text,script);
   if(outcome!=='ACCEPTED'){
    assert.equal(outcome,'MCPD_REJECTED',id);
    assert.equal(forward.status,'FAIL',id);
    assert.equal(forward.rollback_gate.verified,false,id);
    assert.equal(generatedRecovery(forward),false,id);
    await checkFailure(replay,text,script,id);
    counts.refused++;
    continue;
   }
   assert.equal(forward.status,'PASS',id);
   assert.equal(generatedRecovery(forward),true,id);
   assert.equal(await boundRecovery(forward,labBase,text),true,id);
   assert.equal(forward.generated_rollback.script,script,id);
   assert.equal(forward.generated_rollback.native_verified,false,id);
   assert.equal(forward.change_report.sha256.rollback,hash(script),id);
   assert.equal(replay.rollback_gate.source,'supplied',id);
   assert.equal(replay.manual_rollback.matches_baseline,true,id);
   assert.equal(await boundFaststackUndo(replay,labBase,text,script),true,id);
   assert.equal(await boundFaststackUndo(forward,labBase,text,script),false,id);
   assert.equal(await boundRecovery(forward,labBase,text+' '),false,id);
   counts.restored++;
   const partial=inverse.map((_,index)=>join(inverse.toSpliced(index,1)));
   const reordered=unsafeOrders.map(order=>join([...order].map(n=>inverse[n])));
   for(const bad of [...partial,...reordered]){
    assert.equal(await boundFaststackUndo(replay,labBase,text,bad),false,id);
    const failure=await inspect(labBase,text,bad);
    await checkFailure(failure,text,bad,id);
    assert.equal(failure.forward_status,'PASS',id);
    assert.equal(failure.manual_rollback.matches_baseline,false,id);
    if(partial.includes(bad))counts.omissions++;
    else counts.unsafeOrders++;
   }
  }
  assert.equal(counts.restored+counts.refused+counts.repeated,rows.length);
  assert.equal(counts.repeated,scope==='fpside'?4:0);
  assert.equal(first.size,208);
  assert.equal(counts.restored,accepted[scope]);
  assert.equal(counts.omissions,counts.restored*3);
  assert.equal(counts.unsafeOrders,counts.restored*5);
  t.diagnostic(JSON.stringify(counts));
 });
}
