import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {mergeExamples} from '../public/merge-examples.mjs';
import {selectCases} from './ve-corpus.mjs';
import {networkCases82} from './rc82-network.mjs';
import {additionCases82} from './rc82-additions.mjs';
import {ruleModel,ruleBatch,prepare,ruleResult} from '../public/change-wizard.mjs';
import {routeRows,recordedBatch} from '../public/recorded-batches.mjs';
import {boundMergeRecovery,generatedRecovery,combinedConstraint} from '../public/rollback-evidence.mjs';
const base='sys global-settings { hostname lab.example.invalid }\n';
const observed=JSON.parse(readFileSync('test/rc82-live.json'));
let tx;
const ctx={TextEncoder,TextDecoder,atob,postMessage:x=>tx=x};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
async function inspect(change,mode=7,baseline=base){
 tx=null;
 await ctx.onmessage({data:{mode,strict:true,base:baseline,network:'',change,target:'17.5.1.6'}});
 assert.equal(tx.native_verified,false);
 return tx;
}

test('recorded declarations remain exact and unqualified inputs do not inherit trust',async()=>{
 assert.equal(observed.merge.length,29);
 assert.equal(new Set(mergeExamples.flatMap(x=>x.tasks)).size,32);
 assert.equal(observed.runtimeRestorations,0);
 assert.equal(observed.deploymentEnabled,false);
 assert.deepEqual(observed.merge,mergeExamples.map(({sha256,modules,tasks})=>({sha256,modules,tasks})));
 assert.equal(selectCases('rc82-asm').length,27);
 assert.equal(selectCases('rc82-apm').length,2);
 let count=0;
 for(const {text} of mergeExamples){
  const r=await inspect(text,1);
  assert.ok(['PASS','REVIEW'].includes(r.status));
  if(r.status==='PASS'){
   assert.equal(r.rollback_gate.verified,true);
   assert.equal(r.generated_rollback.matches_baseline,true);
   count++;
  }
 }
 assert.equal(count,7);
});

test('network and TLS fixtures match the browser transaction model, including teardown',async()=>{
 const cases=[...networkCases82(),...additionCases82()];
 assert.equal(observed.batches,cases.length*2);
 assert.equal(routeRows.length,cases.length);
 for(const [i,{commands,id,undo}] of cases.entries()){
  const change=commands.join('\n');
  assert.deepEqual(routeRows[i],{id,commands,kind:undo?'change':'cleanup'});
  assert.equal(recordedBatch(change).kind,routeRows[i].kind);
  const r=await inspect(change);
  assert.equal(r.status,'PASS',id);
  if(!undo){assert.equal(r.change_report.decision,'NO_CHANGE');continue}
  assert.equal(r.generated_rollback.script,undo.join('\n')+'\n');
  const last=commands.at(-1),edits=ruleBatch(last);
  const standalone=await inspect(last,7,ruleModel(edits));
  if(id==='route'){
    assert.equal(standalone.status,'FAIL');
    const order=prepare(ruleBatch(change).reverse());
    assert.deepEqual(order.changes.map(x=>x.command),commands);
  }else assert.ok(generatedRecovery(standalone),id);
 }
});

test('parentless client certificate profile requires a correction before combined rollback',async()=>{
 const [,,cert]=additionCases82();
 const original=cert.commands[0].replace(' defaults-from /Common/clientssl','');
 assert.equal(combinedConstraint(await inspect(original)).nativeCode,'01070295');
 const both=await inspect(original+'\n'+cert.undo[0]);
 assert.notEqual(both.status,'PASS');
 assert.match(JSON.stringify(both.findings),/01070295/);
 assert.throws(()=>ruleBatch(original));
 assert.equal(combinedConstraint(await inspect(cert.commands[0])),null);
});

test('merge proof binds original, proposal and exact undo independently of transaction support',async()=>{
 const original=base+'ltm node /Common/n { address 192.0.2.22 connection-limit 1 }\n';
 const change='ltm node /Common/n { address 192.0.2.22 connection-limit 2 }';
 const r=await inspect(change,1,original);
 assert.ok(await boundMergeRecovery(r,original,change));
 assert.equal(generatedRecovery(r),false);
 for(const [before,after] of [[original+' ',change],[original,change+' ']])
  assert.equal(await boundMergeRecovery(r,before,after),false);
 r.generated_rollback.script+=' ';
 assert.equal(await boundMergeRecovery(r,original,change),false);
});

test('reversible commands with no modeled backend still report blocked risk',async()=>{
 const cmd='modify ltm virtual /Common/test pool /Common/test';
 const r=await inspect(cmd,7,ruleModel(ruleBatch(cmd)));
 assert.ok(generatedRecovery(r));
 assert.equal(ruleResult(r,1).blocked,true);
});

test('WAF dry run marks lost overrides and URL denials for review without device claims',async()=>{
 const policy=fields=>JSON.stringify({policy:{name:'shop',enforcementMode:'blocking',...fields}});
 const before=policy({signatures:[{signatureId:7,enabled:true}],urls:[{name:'/private',isAllowed:false}]});
 const r=await inspect(policy({}),5,before);
 assert.equal(r.status,'REVIEW');
 assert.equal(r.signature_changes.omitted,1);
 assert.equal(r.url_denials_removed,1);
 assert.ok(r.findings.some(f=>f.code==='WAF_SIGNATURE_OMITTED'));
 assert.ok(r.findings.some(f=>f.code==='WAF_URL_DENY_REMOVED'));
 assert.equal((await inspect(before,5,before)).status,'PASS');
});
