import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {checkedEditorCases} from './rc80-editor.mjs';
import {isInspection} from './rc57-authority.mjs';
import {prefixScript} from './rc60-prefix.mjs';
import {generatedRecovery,combinedConstraint} from '../public/rollback-evidence.mjs';
import {ruleBatch,ruleModel} from '../public/change-wizard.mjs';

test('fixed editor scope has 19 validation-only batches and no arbitrary command input',()=>{
 const rows=checkedEditorCases();
 assert.equal(rows.length,19);
 assert.equal(new Set(rows.map(r=>r.commands.join('\n'))).size,19);
 assert.equal(isInspection('editor80'),true);
 assert.equal(isInspection('editor80-write'),false);
 const script=prefixScript('','editor80');
 assert.equal(script.match(/^check [0-9]+ /gm).length,19);
 assert.doesNotMatch(script,/submit|save sys|load sys/);
 for(const {commands} of rows)for(const line of commands)
  assert.match(line,/^(?:create|modify|delete) (?:ltm (?:virtual|pool|node)|net (?:vlan|self)) \/Common\/[a-z]+[ a-zA-Z0-9_.:{}\/-]*$/);
});

test('editor, full fixture and teardown are distinct checks with consistent inverse evidence',async()=>{
 const base='#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname lab.example.invalid }\n';
 let tx;
 const context={TextEncoder,TextDecoder,atob,postMessage:r=>{tx=r}};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),context);
 async function verify(original,lines){
  tx=null;
  await context.onmessage({data:{mode:7,base:original,change:lines.join('\n'),target:'17.5.1.6',strict:true,network:''}});
  assert.equal(tx.status,'PASS',JSON.stringify(tx.findings));
  assert.equal(tx.staged_count,lines.length);
  assert.equal(tx.native_verified,false);
 }
 const rejected=checkedEditorCases().find(r=>r.id==='self').commands.map(s=>s.replace('qa_client','vlan'));
 for(const command of rejected)assert.throws(()=>ruleBatch(command),/01070088/);
 await context.onmessage({data:{mode:7,base,change:rejected.join('\n'),target:'17.5.1.6',strict:true,network:''}});
 assert.equal(tx.status,'FAIL');
 assert.match(JSON.stringify(tx.findings),/01070088/);
 assert.ok(!generatedRecovery(tx));
 const tasks=new Set();
 for(const {id,stage,commands,undo} of checkedEditorCases()){
  await verify(base,commands);
  if(stage==='checkpoint-cleanup'){
   assert.equal(tx.change_report.decision,'NO_CHANGE');
   assert.equal(tx.rollback_gate.verified,false);
   assert.ok(Array.isArray(tx.changes)&&tx.changes.length===0);
   continue;
  }
  assert.ok(generatedRecovery(tx));
  assert.equal(tx.generated_rollback.script,undo.join('\n')+'\n');
  assert.notEqual(tx.change_report.decision,'BLOCK');
  assert.equal(!!combinedConstraint(tx),id==='vlan-fixed');
  const command=commands.at(-1);
  const edits=ruleBatch(command);
  tasks.add(edits[0].task);
  await verify(ruleModel(edits),[command]);
  assert.ok(generatedRecovery(tx),id);
  assert.equal(!!combinedConstraint(tx),id==='vlan-fixed');
 }
 assert.equal(tasks.size,9);
});

import {editorIndex} from '../scripts/rc80-evidence.mjs';
import {editorRows,recordedBatch} from '../public/recorded-batches.mjs';
import {run} from '../public/readiness.mjs';

test('each published editor match includes the original setup, exact arguments and stage',()=>{
 assert.deepEqual(editorRows,editorIndex(run));
 for(const {commands,kind} of editorRows){
  const text=commands.join('\n');
  assert.deepEqual(recordedBatch(text),{kind,count:commands.length});
  assert.equal(recordedBatch(text.replaceAll('/Common/','/Other/')),null);
  if(kind==='change'&&commands.length>1)assert.equal(recordedBatch(commands.at(-1)),null);
 }
 for(const change of [{rollbackVerified:true},{deploymentEnabled:true},{validationOnly:false},
   {editor:{...run.editor,acceptedPerProfile:run.editor.acceptedPerProfile.toReversed()}}])
  assert.throws(()=>editorIndex({...run,...change}));
});
