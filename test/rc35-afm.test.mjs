import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {afm35,afm35Pin} from './rc35-afm.mjs';
import {parseCorpus} from './ve-corpus.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
const read=name=>JSON.parse(readFileSync('test/'+name+'.json','utf8'));

test('AFM order pairs differ only in declaration order on accepted listener baselines',()=>{
 const previous=read('rc30-firewall-services').rows;
 assert.equal(afm35Pin,'8e0e0be1381d4640d4d2669042d251c6955384e26a0c5d6f30c3e49a34416839');
 assert.equal(afm35.length,24);
 assert.equal(new Set(afm35.map(r=>r.sha256)).size,24);
 for(const [family,type] of [['ipv4','inline'],['ipv4','list'],['ipv6','inline']]){
   for(const protocol of ['tcp','udp'])for(const mode of ['staged','enforced']){
     const base=previous.find(r=>r.module===['firewall',family,protocol,mode,type].join('/'));
     assert.equal(base.status,'ACCEPTED');
     const allow='qa_allow { action accept ip-protocol '+protocol+' }';
     const drop='qa_drop { action drop ip-protocol '+(protocol==='tcp'?'udp':'tcp')+' }';
     for(const order of ['accept-first','drop-first']){
       const id=['afm35',family,protocol,mode,type,order].join('/');
       const {text,sha256}=afm35.find(r=>r.module===id);
       const rules=order==='accept-first'?allow+' '+drop:drop+' '+allow;
       assert.ok(text.includes('rules { '+rules+' }'),id);
       assert.ok(text.includes('fw-'+mode+'-policy /Common/qa_guard'));
       assert.equal(sha(text),sha256);
       assert.equal(sha(text.replace(rules,allow)),base.sha256);
     }
   }
 }
});

test('AFM order and attachment remain under review and broken references are identified',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 async function held(change,code){
   ctx.result=null;
   await ctx.onmessage({data:{mode:1,strict:true,target:'17.5.1.6',network:'',change,
     base:'sys global-settings { hostname lab.example.invalid }\n'}});
   const r=ctx.result;
   assert.equal(r.status,'REVIEW');
   assert.equal(r.rollback_gate.verified,false);
   assert.equal(r.native_verified,false);
   for(const expected of [code,'ROLLBACK_REQUIRED','OPAQUE']){
     assert.ok(r.findings.some(f=>f.code===expected),expected);
   }
 }
 for(const {text,module} of afm35){
   await held(text,'AFM_ATTACHMENT_REVIEW');
   await held(text.replace('policy /Common/qa_guard {','policy /Tenant/qa_guard {'),'AFM_POLICY_REFERENCE');
   if(module.includes('/list/')){
     await held(text.replace('rule-list /Common/qa_filter }','rule-list /Tenant/qa_filter }'),'AFM_RULE_LIST_REFERENCE');
   }
 }
});

test('native AFM verify-merge evidence covers both orders for every attachment pair',()=>{
 const capture=read('rc35-afm');
 const lines=capture.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' '));
 const parse=rows=>parseCorpus([...rows,'UNCHANGED'].join('\n'),'rc35-afm');
 assert.deepEqual(parse(lines),capture);
 assert.ok(capture.provisioned.includes('afm')&&capture.provisioned.includes('ltm'));
 assert.equal(capture.rows.length,afm35.length);
 for(const row of capture.rows){
   assert.equal(row.status,'ACCEPTED',row.module);
   assert.deepEqual(row.codes,[]);
 }
 assert.throws(()=>parse(lines.toReversed()));
 assert.throws(()=>parse(lines.slice(1)));
});
