import test from 'node:test';
import assert from 'node:assert/strict';
import {asmProvisioningAudit} from '../scripts/rc91-asm-provisioning-audit.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {readReceipt,start} from '../scripts/rc91-review-baseline.mjs';
import {selectCases} from './ve-corpus.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';

test('ASM list availability is separate from both forward receipts and every modeled removal',async()=>{
 const {csv,summary}=await asmProvisioningAudit();
 assert.deepEqual(summary,{
  proposals:285,occurrences:289,policies:286,observations:570,stepsPerProfile:1742,
  risks:[{REVIEW:241,READY_FOR_REVIEW:37,BLOCK:7},{BLOCK:285}],
  proposalDigest:'13af3c8da6051bf02a86e8e18e97782214578df60ff243f54d29ceb4e345f310',
  digest:'57d40ebd02e22ff3d5f7dd92cdcf471940032ccd9769cb1a06c4a034cb463a1b',
  committedRecovery:false,deploymentEnabled:false
 });
 const [header,...rows]=csv.trimEnd().split('\n').map(row=>row.split(','));
 assert.equal(header.length,17);
 assert.equal(rows.length,summary.observations);
 assert.doesNotMatch(csv,/\/Common|password|credential|[{}"@;]/i);
 const ids=new Set();
 for(let i=0;i<rows.length;i+=2){
  const [asm,apm]=rows.slice(i,i+2);
  assert.equal(asm.length,17);
  assert.equal(apm.length,17);
  assert.deepEqual(asm.slice(0,6),apm.slice(0,6));
  for(const j of [2,4,5,7,9,12])for(const row of [asm,apm])assert.match(row[j],/^[a-f0-9]{64}$/);
  assert.ok(!ids.has(asm[5]));
  ids.add(asm[5]);
  assert.notEqual(asm[7],apm[7]);
  assert.deepEqual(asm.slice(11,15),apm.slice(11,15));
  assert.deepEqual([asm[6],asm[8],asm[10],asm[11],asm[16]],['asm+ltm','ACCEPTED','OK','PASS','0']);
  assert.deepEqual([apm[6],apm[8],apm[10],apm[11],apm[15],apm[16]],
   ['apm+ltm','ACCEPTED','UNEXPECTED','PASS','BLOCK','80']);
  assert.equal(asm[14],asm[0]==='3'&&asm[1]==='185'?'2':'1');
 }

 // A pre-existing traffic risk on a service with no ASM object must not
 // attract the provisioning hazard just because ASM is absent.
 const control=selectCases('rc88-full-asm-pairs')[8];
 assert.equal(control.module,'ltm+irules');
 const receipt=readReceipt('pairs'),{inspect}=editInspector(false,'merge');
 for(const [p,modules] of start.profiles.entries()){
  assert.deepEqual(receipt.reports[p][8],[0,'ACCEPTED']);
  const tx=await inspect(modeledBaseline(modules),control.text);
  assert.equal(tx.status,'PASS');
  assert.equal(tx.change_report.decision,'BLOCK');
  assert.deepEqual(tx.change_report.factors.filter(f=>f.points>=80).map(f=>f.code),['NO_BACKEND']);
 }
});
