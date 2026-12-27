import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {modelHelp,ruleBatch,ruleModel,ruleResult} from '../public/change-wizard.mjs';
import {serviceBatch,editBatch} from './wizard-ltm-qualification.mjs';
import {profileBatch} from './wizard-profile-qualification.mjs';
import {networkBatches} from './wizard-network-qualification.mjs';

const worker=readFileSync('public/offline-worker.js','utf8');
async function check(change){
 const changes=ruleBatch(change),base=ruleModel(changes);
 let tx;
 const context={atob,TextEncoder,TextDecoder,postMessage:r=>{tx=structuredClone(r)}};
 runInNewContext(worker,context);
 await context.onmessage({data:{mode:7,base,change,network:'',strict:true,target:'17.5.1.6'}});
 const original=structuredClone(tx);
 const help=modelHelp(tx,changes);
 assert.deepEqual(tx,original);
 assert.equal(changes.map(c=>c.command).join('\n'),change);
 return {help,...ruleResult(tx,changes.length)};
}

test('the four assumed-pool tasks explain the block without supplying synthetic members',async()=>{
 const [monitor,,pool]=editBatch.split('\n');
 for(const [cmd,name,newPool] of [
   [monitor,'/Common/studio_trial_pool',false],[pool,'/Common/qa_origin',false],
   [serviceBatch.split('\n').at(-1),'/Common/studio_trial_pool',true],
   [profileBatch.split('\n').at(-1),'/Common/qa_origin',true]
 ]){
   const result=await check(cmd);
   assert.equal(result.blocked,true);
   assert.ok(result.help.includes(name));
   assert.match(result.help,/enabled members/);
   assert.equal(result.help.includes('Create pool'),newPool);
 }
});

test('the missing gateway guidance identifies the exact next hop and keeps rollback blocked',async()=>{
 const route=networkBatches[0].split('\n').find(cmd=>cmd.startsWith('create net route '));
 const result=await check(route);
 assert.equal(result.passed,false);
 assert.equal(result.blocked,true);
 assert.match(result.help,/192\.0\.2\.130.*VLAN.*Self IP/);
});

test('complete service and network batches need no assumed-pool or gateway help',async()=>{
 for(const batch of [serviceBatch,...networkBatches]){
   const result=await check(batch);
   assert.equal(result.passed,true);
   assert.equal(result.blocked,false);
   assert.equal(result.help,'');
 }
});
