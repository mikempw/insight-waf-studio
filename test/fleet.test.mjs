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
function device(reply,role='ACTIVE'){
  return async(path,...args)=>{
    const stats=entries=>({entries:{local:{nestedStats:{entries}}}});
    if(path.endsWith('/sys/version'))return stats({Version:{description:'17.1.0'},Build:{description:'1'}});
    if(path.endsWith('/cm/failover-status'))return stats({status:{description:role},color:{description:'green'}});
    if(path.endsWith('/cm/sync-status'))return stats({status:{description:'Standalone'},mode:{description:'standalone'}});
    if(path.endsWith('/cm/device-group'))return {items:[]};
    return reply(path,...args);
  };
}
test('staging verifies the entire re-export and never applies or attaches',async()=>{
  for(const issue of ['none','rewrite','active','warnings','failed','role']){
    let present=false;const calls=[];
    const run=stage(p,device(async(path,body,upload)=>{
      calls.push(path);
      const fullPath='/Common/'+p.name;
      if(path.includes('policies?'))return {items:present?[{id:'new',fullPath,active:issue==='active',enforcementMode:'transparent'}]:[]};
      if(upload){assert.equal(sha(body),p.hash);return {}}
      if(path.endsWith('/import-policy/')){assert.equal(body.policy.fullPath,fullPath);return {id:'123',status:'NEW'}}
      if(path.endsWith('/123')){
        present=true;return {id:'123',status:issue==='failed'?'FAILED':'COMPLETED',warnings:issue==='warnings'?['review']:[]};
      }
      assert(path.endsWith('/export-policy'));
      const copy=structuredClone(p.doc);copy.policy.fullPath=fullPath;
      if(issue==='rewrite')copy.policy.methods=[];
      return {id:'out',status:'COMPLETED',file:JSON.stringify(copy)};
    },issue==='role'?'STANDBY':'ACTIVE'),async()=>{});
    if(issue==='none')await run;else await assert.rejects(run);
    if(issue==='role')assert.equal(calls.length,1);
    assert.ok(!calls.some(x=>/apply-policy|ltm/.test(x)));
  }
});
test('partial inventory or name collision prevents any upload',async()=>{
  for(const first of [{items:[{name:p.name}]},{items:[],totalItems:1},{nextLink:'x',items:[]}]){
    let n=0;
    await assert.rejects(stage(p,async()=>{n++;return first}));
    assert.equal(n,1);
  }
});
test('4 MiB workspace budget and multi-byte chunk boundaries are enforced before import',async()=>{
  const original=structuredClone(doc);
  original.policy.description='é'.repeat(600000);
  const large=plan(workspaceRecord(JSON.stringify(original)),['a'],devices);
  const chunks=[];
  await assert.rejects(stage(large,device(async(path,body,range)=>{
    if(path.includes('policies?'))return {items:[]};
    if(range){
      const offset=chunks.length*524288;
      assert.equal(range,offset+'-'+(offset+body.length-1)+'/'+Buffer.byteLength(render(large.doc)));
      chunks.push(body);return {};
    }
    throw Error('import reached');
  })),/import reached/);
  assert.equal(chunks.length,3);assert.equal(sha(Buffer.concat(chunks)),large.hash);
  assert.throws(()=>workspaceRecord(' '.repeat(4194305)),/4 MiB/);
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
