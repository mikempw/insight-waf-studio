import test from 'node:test';
import assert from 'node:assert/strict';
import {file107Entries,file107Form,file107Dispatch,file107Proposal} from '../public/file-scope107.mjs';
import {rule107} from '../lib/rule107-inventory.mjs';
import {fps107} from '../lib/fps107-inventory.mjs';
import {cgnat107} from '../lib/cgnat107-inventory.mjs';
import {fixedTemplate107,templatePlan107} from '../lib/template107.mjs';
import {link107} from './link107-inventory.mjs';
import {requestCases} from './request107.mjs';
import {requestLifecycleFixture} from './request107-lifecycle.mjs';
import {request107} from '../lib/request107-inventory.mjs';
import {remedyCases} from './remedy107.mjs';
import {pairedRows} from '../lib/paired107.mjs';

const [rule,template,lsn,napt,fps,link,request]=file107Entries;
const files=Object.fromEntries(remedyCases().declarations);

test('seven fixed file identities cover eight exact selections and never accept commands for lookup',()=>{
 assert.deepEqual(file107Entries.map(e=>e.id),['studio-file107-rule','studio-file107-template','studio-file107-lsn','studio-file107-napt','studio-file107-fps','studio-file107-link','studio-file107-request']);
 assert.deepEqual(file107Entries.map(e=>e.family),['rule','template','lsn','napt','fps','link','request']);
 assert.deepEqual(file107Entries.flatMap(e=>e.choices.map(r=>[r.module,r.task])),
  [['ltm','iRule'],['irules','Rule reference'],['app','Template'],['cgnat','LSN pool'],['cgnat','Translation settings'],['fps','Protection profile'],['lc','Link'],['apm','Per-request policy']]);
 assert.equal(file107Form('ltm','iRule'),file107Form('irules','Rule reference'));
 for(const entry of file107Entries){
  assert.match(entry.id,/^[a-z][a-z0-9-]+$/);
  assert.equal(file107Dispatch(entry.id),entry);
  assert.equal(file107Dispatch(entry.id,entry.merge),null);
  assert.equal(entry.command,undefined);
  assert.equal(entry.change,undefined);
  const [controller]=pairedRows([entry.id]);
  assert.equal(controller.merge,entry.merge);
  assert.equal(controller.command,entry.id);
  assert.equal(pairedRows([entry.merge]),null);
  for(const wrong of [entry.merge,entry.key,entry.undo,entry.id+' ',entry.id+'\n',entry.id+';quit',
   entry.id.toUpperCase(),entry.family,null,{},[entry.id]])assert.equal(file107Dispatch(wrong),null);
  for(const row of entry.choices){
   assert.equal(file107Form(row.module,row.task),entry);
   assert.equal(file107Proposal([row]),entry);
   assert.equal(file107Proposal([structuredClone(row)]),entry);
  }
 }
 for(const pair of [['ltm','Rule reference'],['irules','iRule'],['irules','Rule attachment'],
  ['app','Application service'],['app','Template '],['app','Template','extra']])assert.equal(file107Form(...pair),null);
});

test('the files and inverses match the controller and exact validation-only inputs byte for byte',()=>{
 assert.equal(rule.merge,files['rule-detached']);
 assert.equal(rule.merge,rule107.merge);
 assert.equal(rule.key,rule107.key);
 assert.equal(rule.undo,rule107.undo);
 assert.match(rule.scope,/detached.*No listener/);
 assert.equal(template.merge,files['template-action']);
 assert.equal(template.merge,fixedTemplate107);
 const p=templatePlan107(template.merge,{version:'17.5.1.6',build:'0.0.25',
  inventory:'sys provision ltm { level nominal }\nsys provision asm { level nominal }\n'});
 assert.equal(template.key,'sys application template /Common/qa_template');
 assert.equal(template.undo,p.undo);
 assert.match(template.scope,/detached.*No presentation/);
 assert.equal(file107Proposal(rule.choices),null);
 assert.equal(file107Proposal([rule.choices[0],template.choices[0]]),null);
 for(const [entry,id] of [[lsn,'lsn-merge'],[napt,'napt-original']]){
  const {key,merge,undo}=entry;
  assert.deepEqual({key,merge,undo},cgnat107(entry.family));
  assert.equal(merge,files[id]);
  assert.notEqual(merge,files['napt-range']);
  assert.equal(file107Proposal([{...entry.choices[0],merge}]),null);
 }
 assert.equal(lsn.key,napt.key);
 assert.deepEqual({key:fps.key,merge:fps.merge,undo:fps.undo},fps107);
 assert.equal(fps.merge,files['fps-form']);
 assert.equal(fps.key,'security anti-fraud profile /Common/qa_fraud');
 assert.deepEqual(fps.choices,[{file107:true,module:'fps',task:'Protection profile',object:'/Common/qa_fraud',value:'qa'}]);
 assert.equal(file107Proposal([...fps.choices,...lsn.choices]),null);
 assert.equal(pairedRows([fps.id,napt.id]),null);
 assert.deepEqual({create:link.merge,remove:link.undo,object:link.key},link107);
 assert.equal(link.merge,files['link-pair']);
 assert.equal(request.merge,requestCases().at(-1)[1]);
 assert.equal(request.merge,requestLifecycleFixture().create);
 assert.equal(request.undo,requestLifecycleFixture().remove);
 assert.equal(request.merge,request107.create);
 assert.equal(request.undo,request107.remove);
 assert.equal(request.key,'apm policy access-policy /Common/qa_request');
 assert.deepEqual(request.choices,[{file107:true,module:'apm',task:'Per-request policy',object:'/Common/qa_request',value:'per-rq-policy'}]);
 assert.equal(file107Proposal([{...request.choices[0],value:'per-request'}]),null);
 assert.equal(file107Proposal([...request.choices,...link.choices]),null);
 for(const [,merge] of requestCases())assert.equal(file107Dispatch(merge),null);
 assert.notEqual(link.merge,files['link-alone']);
 assert.deepEqual(link.choices,[{file107:true,module:'lc',task:'Link',object:'/Common/qa_link',value:'/Common/qa_dc'}]);
 assert.deepEqual(link.undo.split('\n'),['delete gtm link /Common/qa_link','delete gtm datacenter /Common/qa_dc']);
 assert.equal(file107Proposal([{...link.choices[0],value:'/Common/other'}]),null);
 assert.equal(file107Proposal([...link.choices,...fps.choices]),null);
 assert.equal(pairedRows([link.id,fps.id]),null);
 assert.equal(lsn.undo,napt.undo);
 assert.notEqual(lsn.merge,napt.merge);
 assert.equal(file107Proposal([...lsn.choices,...napt.choices]),null);
 assert.equal(pairedRows([lsn.id,napt.id]),null);
});

test('immutable entries reject edited, ambiguous or disguised file selections',()=>{
 assert.ok(Object.isFrozen(file107Entries));
 for(const entry of file107Entries){
  assert.ok(Object.isFrozen(entry)&&Object.isFrozen(entry.choices));
  for(const row of entry.choices){
   assert.ok(Object.isFrozen(row));
   assert.throws(()=>{row.object='/Common/other'},TypeError);
   assert.throws(()=>{entry.merge='new'},TypeError);
   const {file107,...editable}=row;
   assert.equal(file107,true);
   const hidden=Object.defineProperty({...row},'undo',{value:entry.undo});
   const accessor=Object.defineProperty({...row},'object',{get(){assert.fail('getter executed')}});
   for(const bad of [editable,{...row,file107:false},{...row,command:entry.id},{...row,id:entry.id},
    {...row,merge:entry.merge},{...row,object:row.object+' '},{...row,value:row.value+'\n'},hidden,accessor,
    Object.create(row),{...row,[Symbol()]:entry.undo}])assert.equal(file107Proposal([bad]),null);
   assert.equal(file107Proposal([row],entry.id),null);
   assert.equal(file107Proposal(Object.assign([row],{undo:entry.undo})),null);
  }
 }
 for(const rows of [null,[],[null],{},new Array(1)])assert.equal(file107Proposal(rows),null);
});
