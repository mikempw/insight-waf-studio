import {parseCorpus} from './ve-corpus.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {afmMatrix,afmMatrixPin,controls} from './rc30-afm-services.mjs';

test('AFM fixtures isolate transport and action changes from policy references',()=>{
 assert.equal(afmMatrixPin,'7548f3232f20b82ca67287f3c95ae7ad102d3e10cef529a14e38d3f4a708ddae');
 assert.equal(afmMatrix.length,21);
 const inputs=new Map(afmMatrix.map(r=>[r.module,r.text]));
 for(const proto of ['tcp','udp','icmp'])for(const action of ['accept','drop']){
   const key=['afm',proto,action].join('/');
   const list=inputs.get(key+'/list');
   assert.ok(list.includes('action '+action+' ip-protocol '+proto));
   assert.equal(inputs.get(key+'/inline'),list.replace('rule-list /Common/qa_set','policy /Common/qa_policy'));
   assert.equal(inputs.get(key+'/linked'),list+'security firewall policy /Common/qa_policy { rules { qa_reference { rule-list /Common/qa_set } } }\n');
 }
 assert.equal(controls.length,3);
 for(const {bad,good} of controls){
   assert.equal(afmMatrix[bad].text.replace('/Common/qa_absent','/Common/qa_set'),afmMatrix[good].text);
 }
});

const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
async function check(change,target='17.5.1.6'){
 ctx.result=null;
 await ctx.onmessage({data:{mode:1,strict:true,base:'sys global-settings { hostname lab.example.invalid }\n',network:'',change,target}});
 assert.equal(ctx.result.native_verified,false);
 assert.notEqual(ctx.result.status,'PASS');
 assert.notEqual(ctx.result.rollback_gate?.verified,true);
 return ctx.result;
}

test('detached firewall policy checks cannot authorize deployment or assert enforcement',async()=>{
 for(const {text} of afmMatrix){
   const r=await check(text);
   assert.ok(r.findings.some(f=>f.code==='ROLLBACK_REQUIRED'));
 }
});

test('AFM controls bind each original failure to a clean same-context native retest',async()=>{
 const capture=suffix=>{
   const record=JSON.parse(readFileSync('test/rc30-afm-'+suffix+'.json','utf8'));
   const lines=record.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' '));
   assert.deepEqual(parseCorpus([...lines,'UNCHANGED'].join('\n'),'afm-'+suffix),record);
   assert.deepEqual(record.provisioned,['afm','asm','gtm','ltm']);
   return record;
 };
 const primary=capture('services');
 const repeated=capture('retests');
 assert.deepEqual(primary.provisioned,repeated.provisioned);
 assert.deepEqual(repeated.rows,controls.map(c=>primary.rows[c.good]));
 for(const {index,module,text} of afmMatrix){
   const row=primary.rows[index];
   const bad=controls.some(c=>c.bad===index);
   assert.equal(row.status,bad?'MCPD_REJECTED':'ACCEPTED',module);
   assert.deepEqual(row.codes,bad?['01020036']:[]);
   const issue=r=>r.findings.find(f=>f.code==='AFM_RULE_LIST_REFERENCE');
   const finding=issue(await check(text));
   if(!bad){
     assert.equal(finding,undefined,module);
     continue;
   }
   assert.equal(finding?.f5_reference.message_id,row.codes[0],module);
   assert.equal(issue(await check(text,'17.5.1.5')),undefined);
   const resolved=text.replace('/Common/qa_absent','/Common/qa_set');
   assert.equal(issue(await check(resolved)),undefined);
   assert.ok(issue(await check(resolved.replace('rule-list /Common/qa_set {','rule-list /Tenant/qa_set {'))));
 }
});
