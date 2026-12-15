import {test} from 'node:test';
import assert from 'node:assert/strict';
import {plan,stage,render,sha} from '../fleet.mjs';
import {compile,defaults} from '../public/policy.mjs';
const doc=compile(defaults());
const record={id:'one',hash:sha(render(doc)),doc};
const devices=[{id:'a',group:'pair'},{id:'b',group:'pair'},{id:'c'}];
const p=plan(record,['a','c'],devices);
test('scope includes revision, content and destinations',()=>{
  for(const ids of [[],['x'],['a','b'],['a','a']])assert.throws(()=>plan(record,ids,devices));
  assert.throws(()=>plan({...record,hash:'other'},['a'],devices));
  assert.notEqual(p.approval,plan(record,['a'],devices).approval);
});
test('staging sends reviewed bytes and waits for readback without apply or attach',async()=>{
  const calls=[];
  await stage(p,async(path,body,upload)=>{
    calls.push(path);
    switch(calls.length){
      case 1:return {items:[]};
      case 2:assert(upload);assert.equal(sha(body),p.hash);return {};
      case 3:assert.equal(body.policy.fullPath,'/Common/'+p.name);return {id:'123',status:'NEW'};
      case 4:assert(path.endsWith('/123'));return {id:'123',status:'COMPLETED'};
      case 5:return {items:[{fullPath:'/Common/'+p.name,enforcementMode:'transparent'}]};
    }
  },async()=>{});
  assert.equal(calls.length,5);
  assert.ok(!calls.some(x=>/apply|virtual/.test(x)));
});
test('collision, partial list, warning, failure, and mismatched readback stop rollout',async()=>{
  for(const first of [{items:[{name:p.name}]},{items:[],totalItems:1},{nextLink:'x',items:[]}]){
    let n=0;
    await assert.rejects(stage(p,async()=>{n++;return first}));
    assert.equal(n,1);
  }
  for(const task of [{id:'abc',status:'COMPLETED',warnings:['review']},{id:'abc',status:'FAILED'},{id:'abc',status:'COMPLETED'}]){
    const responses=[{items:[]},{},task,{items:[{name:p.name,partition:'Common',enforcementMode:'blocking'}]}];
    await assert.rejects(stage(p,async()=>responses.shift()));
  }
});

import {workspaceRecord} from '../fleet.mjs';
import {samplePolicy} from '../public/traffic.mjs';
test('workspace staging preserves content and never reuses the active policy path',()=>{
  const {policy}=JSON.parse(samplePolicy(6));
  policy.fullPath='/Common/orders';
  const record=workspaceRecord(JSON.stringify({policy}));
  const staged=plan(record,['a'],devices);
  assert.notEqual(staged.doc.policy.name,policy.name);
  assert.equal(staged.doc.policy.fullPath,undefined);
  assert.deepEqual(JSON.parse(render(staged.doc)).policy.urls,policy.urls);
  for(const bad of [{fullPath:'/Other/production'},{unrecognized:'unknown'},{urls:{$ref:'remote'}},
      {'open-api-files':[{link:'https://example.invalid/schema'}]},{'json-profiles':[]},
      {'json-validation-files':[{contents:'{"$ref":"remote"}'}]},{type:'parent'}]){
    assert.throws(()=>workspaceRecord(JSON.stringify({policy:{...policy,...bad}})));
  }
});
