import test from 'node:test';
import assert from 'node:assert/strict';
import {documentOf,changes} from '../public/document.mjs';
import {templatePreview} from '../public/wizard.mjs';

const target='POLICY_TEMPLATE_COMPREHENSIVE';
test('Preview changes only template.name, retaining metadata and lossless numbers',()=>{
  const raw='{"serial":9007199254740993,"policy":{"name":"Orders","template":{"name":"custom","extra":true},"urls":[{"name":"/test"}]}}';
  const original=documentOf(raw);
  const preview=templatePreview(original,target);
  assert.equal(preview.before,'custom');
  assert.equal(preview.field,'policy.template.name');
  assert.equal(preview.adds,false);
  assert.equal(original.policy.template.name,'custom');
  assert.equal(original.raw,raw);
  assert.match(preview.candidate.raw,/9007199254740993/);
  assert.deepEqual(changes(original.root,preview.candidate.root),[
    {path:['policy','template','name'],change:'Modified',before:'custom',after:target}
  ]);
});
test('Missing template on flat policy and partial violation flags have an explicit preview',()=>{
  const doc=documentOf(JSON.stringify({name:'A','blocking-settings':{violations:[
    {block:true},{block:false},{learn:true},{$action:'delete',block:true}
  ]},urls:{$ref:'local'},parameters:[{$action:'delete'},{$ref:'local'},{name:'id'}]}));
  const preview=templatePreview(doc,target);
  assert.equal(preview.adds,true);
  assert.equal(preview.field,'template.name');
  assert.equal(preview.candidate.policy.template.name,target);
  assert.equal(Object.hasOwn(doc.policy,'template'),false);
  const rows=Object.fromEntries(preview.rows);
  assert.equal(rows['Block flags'],'1 on · 1 off · 1 unspecified');
  assert.equal(rows['HTTP URLs'],'Unresolved');
  assert.equal(rows.Parameters,'1 declared');
  assert.equal(rows['Signature sets'],'Not specified');
});
test('Refuse unsupported template structures, references and invalid choices',()=>{
  const load=template=>documentOf(JSON.stringify({name:'A',template}));
  for(const field of [null,[], 'unsupported', {name:1},{$ref:'local',name:'custom'},{$action:'delete'}]){
    assert.throws(()=>templatePreview(load(field),target),/inline template/);
  }
  for(const next of [target,'unsupported','__proto__',['POLICY_TEMPLATE_FUNDAMENTAL']]){
    assert.throws(()=>templatePreview(load({name:target}),next),/different template/);
  }
});
