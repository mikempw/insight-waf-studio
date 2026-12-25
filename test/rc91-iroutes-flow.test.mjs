// Static request scenarios only. No Tcl evaluation, DNS or socket activity.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {iroutesExamples} from '../public/rc91-iroutes-examples.mjs';
import {iroutecustomExamples} from './rc91-iroutecustom-examples.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';

const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.tx=structuredClone(r)};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),worker);
async function trace(change,profile,request){
 worker.tx=null;
 await worker.onmessage({data:{mode:1,target:'17.5.1.6',base:modeledBaseline(profile),
  strict:true,network:'',change,flow:JSON.stringify(request)}});
 const tx=worker.tx;
 assert.ok(tx?.flow&&!tx.error&&!tx.applied,tx?.error);
 assert.equal(tx.change_report.decision,'BLOCK');
 assert.equal(tx.native_verified,false);
 assert.equal(tx.rollback_gate.verified,false);
 const card=tx.flow.after?.irule;
 assert.ok(card,change);
 for(const flag of ['compiled','executed','native_verified','traffic_verified']){
  assert.equal(card[flag],false);
 }
 return card;
}
for(const [rows,destination,http,tls,path,hostname,conditional,otherwise] of [
 [iroutesExamples(),'198.51.100.98',80,443,'/shop','shop.example.invalid','ir91_shop','ir91_main'],
 [iroutecustomExamples(),'198.51.100.198',8081,8443,'/v2','orders.example.invalid','api92_catalog','api92_origin']
]){
 test('static iRule targets and fallthrough for '+hostname,async()=>{
  for(const profile of ['asm,ltm','apm,ltm']){
   for(const row of rows.filter(r=>['standard','https','no-default'].includes(r.key))){
    const secure=row.key==='https';
    const request={source:'192.0.2.19',destination,port:secure?tls:http,protocol:'tcp',uri:path,hostname};
    for(const [override,pathMatch,hostMatch] of [
     [{},true,true],
     [{uri:path+'per?q=yes',hostname:hostname.toUpperCase()},true,false],
     [{uri:'/outside?next='+path},false,true],
     [{uri:'/elsewhere',hostname:'other.example.invalid'},false,false]
    ]){
     const card=await trace(row.text,profile,{...request,...override});
     const match=row.group==='path'?pathMatch:row.group==='host'?hostMatch:true;
     const unresolved=!match&&row.key==='no-default';
     assert.equal(card.status,unresolved?'UNRESOLVED':match?'SELECTED':'FALLTHROUGH',row.id);
     assert.equal(card.client_ssl,secure);
     assert.equal(card.candidate_pool,unresolved?null:'/Common/'+(match?conditional:otherwise));
    }
   }
  }
 });
 test('ambiguous paths and unsupported rule bodies stay unresolved for '+hostname,async()=>{
  const request={source:'192.0.2.19',destination,port:http,protocol:'tcp',uri:path,hostname};
  const original=rows.find(r=>r.group==='path'&&r.key==='standard').text;
  for(const uri of [path+'//x',path+'/../other',path+'%2Fitem']){
   assert.equal((await trace(original,'asm,ltm',{...request,uri})).status,'UNRESOLVED');
  }
  for(const change of [original.replace('starts_with','ends_with'),original.replace('when HTTP_REQUEST','when HTTP_REQUEST priority 499')]){
   assert.equal((await trace(change,'asm,ltm',request)).status,'UNRESOLVED');
  }
 });
}

test('whole-service removal does not resolve duplicate or FastL4 HTTP rule invocation',async()=>{
 const request={source:'192.0.2.8',destination:'198.51.100.98',port:80,protocol:'tcp',uri:'/shop',hostname:'shop.example.invalid'};
 for(const profile of ['asm,ltm','apm,ltm']){
  const base=modeledBaseline(profile);
  const rows=iroutesExamples().filter(row=>['duplicate','fast-http'].includes(row.key));
  assert.equal(rows.length,8);
  for(const {id,text,key} of rows){
   const code=key==='duplicate'?'DUPLICATE_REF':'FASTL4_CONFLICT';
   for(const change of [text,text.replaceAll('/Common/ir91_','/Common/demo_')]){
    await worker.onmessage({data:{mode:1,target:'17.5.1.6',base,change,strict:true,network:''}});
    const tx=worker.tx;
    assert.equal(tx.status,'PASS',id);
    assert.equal(tx.rollback_gate.verified,true,id);
    assert.equal(tx.change_report.decision,'BLOCK',id);
    assert.ok(tx.change_report.factors.some(f=>f.code===code&&f.points===80),id);
    assert.equal(tx.native_verified,false,id);
    const rule=await trace(change,profile,request);
    assert.equal(rule.status,'UNRESOLVED',id);
    assert.equal(rule.candidate_pool,null,id);
   }
  }
 }
});
