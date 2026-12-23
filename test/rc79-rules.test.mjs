import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {ruleBatch,ruleModel,ruleResult} from '../public/change-wizard.mjs';

async function simulate(change){
 const edits=ruleBatch(change),base=ruleModel(edits);
 let tx;
 const context={TextEncoder,TextDecoder,atob,postMessage:r=>{tx=r}};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),context);
 await context.onmessage({data:{mode:7,strict:true,base,change,target:'17.5.1.6',network:''}});
 return {base,result:ruleResult(tx,edits.length),tx};
}
test('same pool and virtual names have separate types, and no device undo leaks into the result',async()=>{
 const {result}=await simulate('modify ltm virtual /Common/test pool /Common/test');
 assert.equal(result.passed,true);
 assert.deepEqual(Object.keys(result),['passed','blocked','review','findings']);
 assert.ok(result.findings.some(line=>line.startsWith('The model has no backend')));
});
test('only missing dependencies are assumed, preserving creation order and strict rejection',async()=>{
 const node='create ltm node /Common/node address 192.0.2.1';
 const pool='create ltm pool /Common/green members add { /Common/node:8080 { } }';
 const route='modify ltm virtual /Common/test pool /Common/green';
 const {base,result}=await simulate([node,pool,route].join('\n'));
 assert.doesNotMatch(base,/ltm node |ltm pool \/Common\/green|192\.0\.2\.1:/);
 assert.equal(result.passed,true);
 for(const input of [[pool,node],[node,node],[route+' persist none'],['delete ltm virtual /Common/test']])
  assert.throws(()=>ruleBatch(input.join('\n')));
});

import {combinedConstraint} from '../public/rollback-evidence.mjs';
import {isolated,recovery} from './rc29-network.mjs';
import {createHash} from 'node:crypto';
test('paired native rejection is limited to combined fixed-tag cleanup',async()=>{
 const fixed=isolated[0],undo=recovery.at(-1);
 assert.equal(createHash('sha256').update([fixed,undo].join('\n')).digest('hex'),
  '012faa015e4432c59fc822d634d7c7198feb85d9c966835a2b33db65c48d2446');
 const {tx,result}=await simulate(fixed);
 assert.equal(tx.generated_rollback.script.trim(),undo);
 assert.equal(result.passed,true);
 assert.match(result.findings[0],/01070061/);
 assert.equal(combinedConstraint(tx).combinedAllowed,false);
 const auto='create net vlan /Common/qa_isolated';
 const wrapped=cmd=>'create /cli transaction\n'+cmd+'\nsubmit /cli transaction validate-only';
 for(const command of [auto,wrapped(auto),wrapped(fixed)]){
  const check=await simulate(command);
  assert.equal(check.result.passed,true);
  assert.equal(!!combinedConstraint(check.tx),command.includes('tag 3290'));
 }
 for(const tail of [' tag auto',' tag -1',' tag 0',' tag 4095',' unexpected',' tag 1 tag 2'])
  assert.throws(()=>ruleBatch(auto+tail));
 assert.throws(()=>ruleBatch(wrapped(fixed).replace(' validate-only','')));
 assert.throws(()=>ruleBatch(wrapped('')));
});

import {generateIndex} from '../scripts/recorded-batches.mjs';
import {data,recordedBatch} from '../public/recorded-batches.mjs';
test('replay 81 distinct MCPD acceptances and the fixed VLAN rejection through the shipped worker',async()=>{
 assert.deepEqual(data,generateIndex());
 const base='#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname lab.example.invalid }\n';
 let tx;
 const context={TextEncoder,TextDecoder,atob,postMessage:r=>{tx=r}};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),context);
 const run=change=>context.onmessage({data:{mode:7,strict:true,base,change,target:'',network:''}});
 for(const {indexes,cleanup} of data.groups){
  const raw=indexes.map(i=>data.lines[i]).join('\n');
  assert.deepEqual(recordedBatch(raw),{kind:cleanup?'cleanup':'change',count:indexes.length});
  assert.deepEqual(recordedBatch(raw.replaceAll('\n','\r\n')+'\r\n'),recordedBatch(raw));
  assert.equal(recordedBatch(raw+' unexpected'),null);
  await run(raw);
  assert.equal(tx.status,'PASS');
  assert.equal(tx.forward_status,'PASS');
  assert.equal(tx.staged_count,indexes.length);
  assert.equal(tx.cancelled,false);
  assert.equal(tx.rollback_gate.verified,!cleanup);
  assert.equal(ruleResult(tx,indexes.length).passed,!cleanup);
  assert.equal(tx.change_report.decision==='NO_CHANGE',cleanup);
  assert.equal(tx.changes.length===0,cleanup);
 }
 const negative=data.negative.join('\n');
 assert.equal(recordedBatch(negative).kind,'rejected');
 await run(negative);
 assert.equal(tx.status,'REVIEW');
 assert.ok(tx.findings.some(f=>f.code==='VLAN_BATCH_RECOVERY'&&f.message.includes('01070061')));
});
