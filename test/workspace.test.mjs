import {test} from 'node:test';
import assert from 'node:assert/strict';
import {fields,violationNames} from '../public/catalog.mjs';
import {documentOf,update,parse,edit,changes,reorder,bind,addSchemas,inspect,kind,specAt,accepts} from '../public/document.mjs';
import {seal,unseal} from '../public/checkpoint.mjs';
import {samplePolicy,compare,example,capture} from '../public/traffic.mjs';
import {defaults,compile,fromJSON} from '../public/policy.mjs';

const base=samplePolicy(6);
const doc=documentOf(base);
const cred='a synthetic example passphrase';
const sample={method:'POST',path:'/api/orders',contentType:'application/json',body:{items:[1,2]}};
const one=(raw,row=sample)=>compare(base,raw,JSON.stringify([row])).cases[0].after;
test('all indexed sections, nested types, legacy and current builder revisions',()=>{
  assert.equal(Object.keys(fields).length,75);
  assert.equal(violationNames.length,105);
  for(const name of Object.keys(fields))assert(kind(specAt([name])));
  assert.equal(kind(specAt(['urls',0,'urlContentProfiles',0,'headerName'])),'string');
  assert.equal(kind(specAt(['websocket-urls',0,'jsonProfile','name'])),'string');
  assert.equal(accepts(specAt(['enforcementMode']),'invalid'),false);
  for(const n of [6,8]){
    const d=defaults();d.violations.length=n;
    assert.deepEqual(compile(fromJSON(compile(d))),compile(d));
  }
});
test('wrappers, references, large identifiers, noncanonical numbers and foreign fields survive edits',()=>{
  const raw='\ufeff{"policy":{"name":"bank","enforcementMode":"transparent","nested":{"id":98765432101234567890,"ratio":1.200,"$ref":"local"}},"opaque":[true]}';
  const before=documentOf(raw),after=update(before,['enforcementMode'],'blocking');
  assert.equal(before.raw,raw);assert.match(after.raw,/98765432101234567890/);assert.match(after.raw,/1\.200/);
  assert.equal(after.policy.nested.$ref,'local');assert.equal(after.root.opaque[0],true);
  assert.deepEqual(changes(before.root,after.root).map(x=>x.path),[['policy','enforcementMode']]);
  assert.equal(update(before,['name'],'bank').raw,raw);
  assert.throws(()=>update(doc,['__proto__','bad'],true));
  assert.equal({}.bad,undefined);
});
test('strict parser rejects ambiguous, oversized, malformed or deeply nested documents',()=>{
  for(const s of ['{"a":1,"\\u0061":2}','42x','1 2','[1,]','{"k":1,}','[','[true false]','['.repeat(121)+'0'+']'.repeat(121),'true'+' '.repeat(16777216)])assert.throws(()=>parse(s));
  assert.throws(()=>documentOf('{"name":"bad"}'));
});
test('profile bindings support HTTP, parameters, WebSocket and header precedence',()=>{
  let d=doc;
  for(const target of ['urls','parameters','websocket-urls'])d=bind(d,{name:target==='parameters'?'q':'/api/search/*',profile:'Orders',target,protocol:target==='urls'?'https':'wss'});
  assert.equal(d.policy.parameters[0].contentProfile.contentProfile.name,'Orders');
  assert.equal(d.policy['websocket-urls'][0].checkPayload,true);
  assert.equal(d.policy.urls[1].type,'wildcard');
  assert.throws(()=>bind(d,{name:'/api/orders',profile:'Orders',target:'urls',protocol:'https'}));
  d=bind(d,{name:'/api/orders',profile:'Orders',target:'urls',protocol:'https',pattern:'application/custom'});
  const moved=reorder(d,['urls',0,'urlContentProfiles',1],-1);
  assert.equal(moved.policy.urls[0].urlContentProfiles[0].headerOrder,1);
  assert.equal(moved.policy.urls[0].urlContentProfiles[0].headerValue,'application/custom');
  assert.deepEqual(inspect(moved.policy),[]);
  const deleted=update(d,['json-profiles',0],null,true);
  assert(inspect(deleted.policy).some(x=>x.level==='Check'));
});
const files=[
  {name:'main.json',text:JSON.stringify({type:'object',required:['items'],properties:{items:{$ref:'types.json#/$defs/items'}}})},
  {name:'types.json',text:JSON.stringify({$defs:{items:{type:'array',maxItems:2,items:{type:'integer'}}}})}
];
test('local multi-file schemas resolve before commit, disable parameter parsing, reject missing dependencies',()=>{
  const d=addSchemas(doc,0,files);
  assert.equal(d.policy['json-profiles'][0].handleJsonValuesAsParameters,false);
  assert(!inspect(d.policy).some(x=>x.level==='Check'));
  assert.throws(()=>addSchemas(doc,0,files.slice(0,1)));
  assert.throws(()=>addSchemas(doc,0,[{name:'main.json',text:'{"$ref":"https://example.invalid/else"}'}]));
  assert.equal(one(d.raw).result,'No finding');
  assert.equal(one(d.raw,{...sample,body:{items:[1,2,3]}}).reason,'VIOL_JSON_SCHEMA');
  assert.equal(one(d.raw,{...sample,body:{}}).reason,'VIOL_JSON_SCHEMA');
  assert.equal(one(addSchemas(doc,0,[{name:'x',text:'{"$ref":"#"}'}]).raw).result,'Review');
  assert.equal(one(addSchemas(doc,0,[{name:'x',text:'{"pattern":"unused"}'}]).raw).result,'Review');
});
test('encrypted snapshots preserve originals, authenticate contents and reject the wrong key',async()=>{
  const blob=await seal(base,samplePolicy(2),cred);
  assert(!(await blob.text()).includes('orders'));
  assert.deepEqual(await unseal(blob,cred),[base,samplePolicy(2)]);
  await assert.rejects(unseal(blob,cred+'z'));
  const b=new Uint8Array(await blob.arrayBuffer());b[60]^=1;
  await assert.rejects(unseal(new Blob([b]),cred));
});
test('replay differentiates new and lost flags, incomplete coverage and monitoring',()=>{
  const report=compare(base,samplePolicy(3),example);
  assert.equal(report.changed,1);assert.equal(report.review,1);assert.equal(report.newBlocks,1);
  assert.equal(compare(samplePolicy(3),base,example).lostBlocks,1);
  assert.equal(compare(base,base,example,'POST','/api/orders').cases.length,3);
  assert.equal(one(base,{...sample,body:'{'}).reason,'VIOL_JSON_MALFORMED');
  assert.equal(one(update(doc,['enforcementMode'],'transparent').raw,{...sample,body:'{'}).result,'Monitor');
  assert.equal(one(base,{...sample,contentType:'APPLICATION/JSON'}).result,'Review');
  assert.equal(one(base,{...sample,body:'{"a":1,"a":2}'}).result,'Review');
  assert.equal(one(edit(doc,p=>p.urls.push(p.urls[0])).raw).result,'Review');
  assert.equal(one(base,{...sample,body:undefined}).result,'Review');
});
test('HAR replay reports omit paths, host, query, headers, cookies, payload and response',()=>{
  const secret='secret-value-123';
  const raw=JSON.stringify({log:{entries:[{request:{method:'POST',url:'https://example.invalid/api/orders?q='+secret,headers:[{name:'Cookie',value:secret},{name:'Content-Type',value:'application/json'}],postData:{text:JSON.stringify({x:secret})}},response:{content:{text:secret}}}]}});
  const r=compare(base,base,raw);
  assert.equal(r.review,0);assert.equal(r.cases[0].method,'POST');
  for(const s of [secret,'example.invalid','/api/orders'])assert(!JSON.stringify(r).includes(s));
  assert.equal(capture(JSON.stringify(sample)+'\n'+JSON.stringify(sample)).length,2);
  assert.throws(()=>capture('[]'));
  assert.throws(()=>capture('x'.repeat(8388609)));
  assert.throws(()=>capture(JSON.stringify(Array(2001).fill({}))));
});
