// Historical controller observations only. No traffic or deployment grant.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {matchesDetachedReceipts} from './detached107-receipt.mjs';

const raw=readFileSync(new URL('../evidence/detached-107-live.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
const record=JSON.parse(raw);
const expected=[
 [
  "1b044d71fb43a4d38971d3aef7b7aa7f894598ea",
  "430fc64303bcc5fe83446f4c94342d27a0a4b1f65dc0c1d86693b7b6da7e4381",
  1,
  "dos",
  "REJECTED 01020036:3"
 ],
 [
  "756c4aa73fa4dd4a2468d4553326a9c9d576a3c0",
  "821f7474e972d828e1c84f2485168aa4cc88b5f48a43c5ef5bd3f10dd01443a3",
  2,
  "dos",
  "REJECTED 01020036:3"
 ],
 [
  "8bcedb50483fd45a265090ded99fbdee508437aa",
  "05ffa70650424ba9d07de2bf146a6acd619890f5d4622193dfdd6fd6f1a004ae",
  1,
  "app",
  "REJECTED 01020036:3"
 ],
 [
  "f8820408d2c85c384e33a6a9305c463cec639551",
  "16ef9fe1390bc99fa70ac0347276303720d216c8fe634398b5a20fa6fb3d752b",
  2,
  "app",
  "REJECTED 01020036:3"
 ],
 [
  "f8820408d2c85c384e33a6a9305c463cec639551",
  "16ef9fe1390bc99fa70ac0347276303720d216c8fe634398b5a20fa6fb3d752b",
  2,
  "linked",
  "REJECTED 01020036:3"
 ],
 [
  "f8820408d2c85c384e33a6a9305c463cec639551",
  "16ef9fe1390bc99fa70ac0347276303720d216c8fe634398b5a20fa6fb3d752b",
  1,
  "linked",
  "REJECTED 01020036:3"
 ]
];
test('1.07 detached controller journals identify the exact supervisor, negative control and both slots',()=>{
 assert.equal(createHash('sha256').update(raw).digest('hex'),'f1e9433510ede6684bfffe01c4c66bd3b09df56676c5d1ced345d7128d4715a2');
 assert.deepEqual(record.trials.map(({source,trial,slot,result})=>
  [source,trial,slot,result.family,result.missingDelete]),expected);
 assert.ok(matchesDetachedReceipts(record));
 for(const {result} of record.trials){
  assert.equal(result.status,'RESTORED');
  assert.equal(result.postStateInverse,'CLEAN');
  assert.equal(result.trafficVerified,false);
  assert.equal(result.productionApproved,false);
 }
});
test('one-sided and incomplete detached trials cannot stand in for paired recovery',()=>{
 for(const [i,row] of record.trials.entries()){
  assert.equal(matchesDetachedReceipts({...record,trials:record.trials.toSpliced(i,1)}),false);
  for(const patch of [{cleanup:false},{deploymentEnabled:true},{combined:'CLEAN'},{postStateInverse:'FAILED'},
    {inverse:row.result.proposal},{events:row.result.events.slice(0,-1)}]){
   const changed=structuredClone(record);
   Object.assign(changed.trials[i].result,patch);
   assert.equal(matchesDetachedReceipts(changed),false);
  }
 }
});
