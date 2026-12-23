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
 return {base,result:ruleResult(tx,edits.length)};
}
test('same pool and virtual names have separate types, and no device undo leaks into the result',async()=>{
 const {result}=await simulate('modify ltm virtual /Common/test pool /Common/test');
 assert.equal(result.passed,true);
 assert.deepEqual(Object.keys(result),['passed','findings']);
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
