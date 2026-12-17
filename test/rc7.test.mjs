import {test} from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {violationNames} from '../public/catalog.mjs';
import {documentOf,edit,inspect} from '../public/document.mjs';
import {changeRule} from '../public/entities.mjs';
import {classifyLive,violationDelta,summarize} from '../public/comparison.mjs';
import {compare,samplePolicy} from '../public/traffic.mjs';
import {workspaceRecord} from '../fleet.mjs';
const base=documentOf('{"policy":{"name":"checkout","template":{"name":"POLICY_TEMPLATE_FUNDAMENTAL"},"enforcementMode":"blocking"}}');
const add=(d,k,n,v)=>changeRule(d,k,-1,n,v);
function block(d,...codes){
  return codes.reduce((p,code)=>add(p,'violations',code,{block:true,alarm:true}),d);
}
function replay(a,b,rows){
  return compare(a.raw,b.raw,JSON.stringify(rows));
}
test('guided edits retain metadata, unknown properties and large integers, with explicit unset and duplicate protection',()=>{
  const doc=documentOf('{"meta":true,"policy":{"name":"x","headers":[{"name":"X-Order","unknown":9007199254740993,"mandatory":false}]}}');
  const edited=changeRule(doc,'headers',0,null,{mandatory:true,maskValueInLogs:true});
  assert.match(edited.raw,/9007199254740993/);
  assert.equal(edited.root.meta,true);
  assert.equal(doc.policy.headers[0].mandatory,false);
  assert.ok(!Object.hasOwn(changeRule(edited,'headers',0,null,{mandatory:undefined}).policy.headers[0],'mandatory'));
  assert.throws(()=>add(doc,'headers','x-order',{mandatory:true}));
  assert.throws(()=>add(doc,'filetypes','pdf',{checkUrlLength:true,urlLength:-1}));
  assert.throws(()=>add(doc,'signatures','unknown',{enabled:false}));
  assert.throws(()=>add(doc,'violations','VIOL_MADE_UP',{block:true}));
  assert.throws(()=>add(edit(base,p=>p.cookies={$ref:'external'}),'cookies','cart',{maskValueInLogs:true}));
});
test('expanded declarations survive the same preflight used for guided replay',()=>{
  let d=block(base,'VIOL_FILETYPE','VIOL_MANDATORY_HEADER');
  for(const [key,name,settings] of [
    ['headers','X-Order',{mandatory:true}],['filetypes','pdf',{allowed:false}],
    ['parameters','sort',{checkMaxValueLength:true,maximumLength:24}],
    ['cookies','cart',{maskValueInLogs:true,enforcementType:'allow'}],['urls','/catalog',{mandatoryBody:true}]
  ])d=add(d,key,name,settings);
  d=edit(d,p=>{p.signatures=[{signatureId:2001,enabled:true}];p['signature-sets']=[{name:'Existing',alarm:false}]});
  d=changeRule(d,'signatures',0,null,{performStaging:true});
  d=changeRule(d,'signature-sets',0,null,{alarm:true});
  assert.deepEqual(inspect(d.policy).filter(x=>x.level==='Check'),[]);
  assert.deepEqual(workspaceRecord(d.raw).doc.policy,{...d.policy});
});
test('local header presence, repetition, missing evidence and redacted decision groups',()=>{
  const d=block(add(base,'headers','X-Order',{mandatory:true,allowRepeatedOccurrences:false}),'VIOL_MANDATORY_HEADER','VIOL_HEADER_REPEATED');
  const h={name:'x-order',value:'SENSITIVE'};
  const rows=[[],[h],[h,h],undefined].map(headers=>({path:'/hidden',method:'GET',headers}));
  const r=replay(base,d,rows);
  assert.equal(r.newBlocks,2);
  assert.equal(r.review,1);
  assert.equal(r.cases[1].changed,false);
  assert.equal(r.groups[0].count,2);
  assert.equal(r.cases[2].after.reason,'VIOL_HEADER_REPEATED');
  assert.equal(replay(d,base,rows).lostBlocks,2);
  for(const secret of ['SENSITIVE','X-Order','/hidden'])assert(!JSON.stringify(r).includes(secret));
});
test('query and file type checks use matching scopes and byte limits, refusing ambiguous input',()=>{
  let d=add(base,'parameters','item',{checkMaxValueLength:true,maximumLength:3,allowEmptyValue:false,allowRepeatedParameterName:false});
  d=add(d,'filetypes','txt',{checkPostDataLength:true,postDataLength:3,checkQueryStringLength:true,queryStringLength:8});
  d=block(d,'VIOL_PARAMETER_REPEATED','VIOL_PARAMETER_EMPTY_VALUE','VIOL_PARAMETER_VALUE_LENGTH','VIOL_POST_DATA_LENGTH','VIOL_QUERY_STRING_LENGTH');
  const r=replay(base,d,['item=abc','item=abcd','item=&item=1','item=%2F'].map((q,i)=>({method:'POST',path:'/test.txt?'+q,body:i?'éé':'é'})));
  assert.equal(r.cases[0].changed,false);
  assert.equal(r.cases[1].category,'newBlock');
  assert.deepEqual(r.cases[1].added,['VIOL_PARAMETER_VALUE_LENGTH','VIOL_QUERY_STRING_LENGTH','VIOL_POST_DATA_LENGTH']);
  assert.ok(r.cases[2].added.includes('VIOL_PARAMETER_REPEATED')&&r.cases[2].added.includes('VIOL_PARAMETER_EMPTY_VALUE'));
  assert.equal(r.cases[3].category,'unknown');
  assert(!JSON.stringify(r).includes('abcd'));
});
test('URL actions distinguish monitored violations from blocks and warn about unmodeled changes',()=>{
  const prior=block(add(base,'urls','/orders',{isAllowed:true}),'VIOL_MANDATORY_REQUEST_BODY');
  const after=add(changeRule(prior,'urls',0,null,{mandatoryBody:true}),'cookies','session',{maskValueInLogs:true});
  const records=[{method:'POST',path:'/orders',body:''}];
  assert.equal(replay(prior,after,records).newBlocks,1);
  const monitoring=edit(after,p=>p.enforcementMode='transparent');
  const result=replay(prior,monitoring,records);
  assert.equal(result.cases[0].after.result,'Monitor');
  assert.deepEqual(result.unmodeled,['Cookie integrity']);
});
test('live comparisons preserve uncertainty and separate evidence, decision, simulator, violation and response changes',()=>{
  const a={valid:true,status:200,decision:'allow',violations:[]};
  const classify=(candidate,baseline=a)=>classifyLive({expected:baseline.decision,baseline,candidate:{...a,...candidate}});
  assert.equal(classify({decision:'block'}),'newBlock');
  assert.equal(classify({}, {...a,decision:'block'}),'lostBlock');
  assert.equal(classify({valid:false,signals:['backend']}),'routing');
  assert.equal(classify({valid:false,signals:['body']}),'response');
  assert.equal(classify({decision:'unknown',signals:['transport']}),'unknown');
  assert.equal(classify({decision:'block'},{...a,valid:false}),'baseline');
  assert.equal(classify({violations:['VIOL_URL']}),'changed');
  assert.equal(violationDelta(a,{}),null);
  assert.deepEqual(violationDelta(a,{violations:['VIOL_URL']}),{added:['VIOL_URL'],removed:[]});
  assert.deepEqual(summarize([{category:'same',id:1},{category:'lostBlock',id:2}]).map(x=>x.category),['lostBlock','same']);
  assert.deepEqual(readFileSync('replay/src/violations.txt','utf8').trim().split('\n'),violationNames);
});

test('monitoring changes remain visible when both drafts would block the same request',()=>{
  const prior=block(add(base,'headers','X-Order',{mandatory:true}),'VIOL_MANDATORY_HEADER');
  const after=changeRule(prior,'violations',0,null,{alarm:false});
  const r=replay(prior,after,[{method:'GET',path:'/catalog',headers:[]}]);
  assert.equal(r.newBlocks+r.lostBlocks,0);
  assert.equal(r.cases[0].category,'changed');
  assert.deepEqual(r.cases[0].actionChanges,['VIOL_MANDATORY_HEADER alarm · true → false']);
});

test('the documented Orders sample produces one new header block and one unchanged result',()=>{
  let draft=add(documentOf(samplePolicy(3)),'headers','X-Order',{mandatory:true});
  draft=block(draft,'VIOL_MANDATORY_HEADER');
  const report=compare(samplePolicy(6),draft.raw,readFileSync('samples/rc7-headers.ndjson','utf8'));
  assert.deepEqual(report.cases.map(c=>c.category),['newBlock','same']);
  assert.equal(report.review,0);
});
