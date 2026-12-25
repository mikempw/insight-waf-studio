import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {modeledBaseline,recordedMerge} from '../public/merge-generator.mjs';
import {clientSslComparison} from '../public/rc91-service-comparison.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
await prepareFull();
const cases=selectCases('rc88-full-asm-constraints');
const example=cases[33],original=cases[34];
const profiles=['asm,ltm','apm,ltm'];

test('only the recorded Client SSL proposal offers the separately accepted inheritance example',async()=>{
 const receipt=readReceipt('constraints');
 assert.equal(receipt.inputs,hash(JSON.stringify(cases.map(r=>hash(r.text)))));
 assert.deepEqual(receipt.profiles.map(p=>p.modules),profiles);
 assert.equal(receipt.validationOnly,true);
 assert.equal(receipt.rollbackVerified,false);
 assert.equal(receipt.deploymentEnabled,false);
 for(const report of receipt.reports){
  assert.deepEqual(report[33],[0,'ACCEPTED']);
  assert.deepEqual(report[34],[0,'ACCEPTED']);
 }
 assert.equal(original.text.replace('cert /Common/edge91_absent.crt ',''),example.text);
 const {inspect,target}=editInspector(false,'merge');
 for(const profile of profiles){
  const base=modeledBaseline(profile);
  const tx=await inspect(base,original.text);
  const held=await recordedMerge(base,original.text,profile,target,tx);
  assert.equal(held.record.native,'ACCEPTED');
  assert.equal(held.comparison.reason,'STRICT_REVIEW');
  assert.equal(tx.rollback_gate.verified,false);
  assert.deepEqual(tx.findings.map(f=>f.code).sort(),['ROLLBACK_REQUIRED','SSL_PAIR','UNRESOLVED']);
  const alt=await clientSslComparison(base,original.text,profile);
  assert.ok(Object.isFrozen(alt)&&alt.clientSsl);
  assert.equal(alt.text,example.text);
  assert.equal(alt.sha256,example.sha256);
  assert.notEqual(alt.sha256,held.record.proposalSha256);
  assert.equal(alt.strict,'PASS');
  for(const key of ['eligible','nativeVerified','deploymentEnabled','rollbackVerified'])assert.equal(alt[key],false);
  assert.match(alt.advice,/inherits settings from \/Common\/clientssl/);
  assert.match(alt.advice,/valid certificate and its matching key/);
  const candidate=await inspect(base,alt.text);
  const evidence=await recordedMerge(base,alt.text,profile,target,candidate);
  assert.equal(evidence.record.proposalSha256,example.sha256);
  assert.equal(evidence.record.native,'ACCEPTED');
  assert.equal(evidence.record.strict,'PASS');
  assert.equal(evidence.eligible,false);
  const undo=candidate.generated_rollback.script;
  assert.equal(undo,'delete ltm profile client-ssl /Common/edge91_ssl\n');
  const removed=await inspect(base,alt.text,undo);
  assert.equal(removed.rollback_gate.verified,true);
  assert.equal(removed.native_verified,false);
  assert.equal((await inspect(base,alt.text,undo.replace('edge91_ssl','wrong'))).rollback_gate.verified,false);
  const originalUndo=await inspect(base,original.text,undo);
  assert.equal(originalUndo.status,'REVIEW');
  assert.equal(originalUndo.rollback_gate.verified,false);
  assert.equal(originalUndo.change_report.decision,'BLOCK');
 }
});

test('edits, wrong inventories, and other fixed inputs cannot inherit the Client SSL comparison',async()=>{
 for(const profile of profiles){
  const base=modeledBaseline(profile);
  for(const text of [...cases.filter(r=>r!==original).map(r=>r.text),
   original.text.trimEnd(),original.text+' ',original.text.replace('\n','\r\n'),
   original.text.replaceAll('edge91_','another_'),original.text.replace('absent','customer'),
   original.text.replace('defaults-from','key /Common/customer.key defaults-from')]){
   assert.equal(await clientSslComparison(base,text,profile),null);
  }
  for(const wrong of [base+'\n',modeledBaseline(profiles.find(p=>p!==profile)),base+example.text,''])
   assert.equal(await clientSslComparison(wrong,original.text,profile),null);
 }
 const added='asm,apm,ltm';
 assert.equal(await clientSslComparison(modeledBaseline(added),original.text,added),null);
});
