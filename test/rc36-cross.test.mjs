import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {cross,crossPin} from './rc36-cross.mjs';
import {parseCorpus} from './ve-corpus.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
const read=name=>JSON.parse(readFileSync('test/'+name+'.json','utf8'));

test('16 distinct HTTPS services link a GTM A fallback, both DNS listeners and two separate security policies',()=>{
 assert.equal(crossPin,'ecdc093a112f018897fb1bba7c2f8f8d4183d181ea8d9991f09b322010a54d51');
 assert.equal(cross.length,16);
 assert.equal(new Set(cross.map(r=>r.sha256)).size,16);
 const previous=read('rc34-asm').rows;
 for(const blocking of ['enabled','disabled'])for(const logging of ['quiet','log']){
   const base=previous.find(r=>r.module===['asm34',blocking,'https',logging,'cookie'].join('/'));
   assert.equal(base.status,'ACCEPTED');
   for(const mode of ['enforced','staged'])for(const type of ['inline','list']){
     const id=['cross',blocking,logging,mode,type].join('/');
     const {text,sha256}=cross.find(r=>r.module===id);
     assert.equal(sha(text),sha256);
     const vip=text.match(/fallback-ip fallback-ip ([\d.]+) /)[1];
     assert.ok(text.includes('pools { /Common/qa_dnspool { } }'));
     for(const p of ['udp','tcp']){
       assert.ok(text.includes('qa_listener_'+p+' { destination /Common/198.51.100.25:53 ip-protocol '+p+' profiles { /Common/'+p+' { } /Common/qa_dns { } }'));
     }
     const attachment='fw-'+mode+'-policy /Common/qa_edge ';
     assert.ok(text.includes('qa_service { destination /Common/'+vip+':443 ip-protocol tcp '+attachment));
     assert.equal(sha(text.slice(text.indexOf('ltm profile server-ssl')).replace(attachment,'')),base.sha256);
     assert.ok(text.includes('security firewall policy /Common/qa_edge {'));
     assert.equal(text.includes('rule-list /Common/qa_filter }'),type==='list');
     assert.ok(text.includes('qa_allow { action accept ip-protocol tcp } qa_drop { action drop ip-protocol udp }'));
   }
 }
});

const unprovisioned='sys global-settings { hostname lab.example.invalid }\n';
const provisioned=unprovisioned+read('rc36-cross').provisioned
 .map(module=>'sys provision '+module+' { level nominal }\n').join('');

test('strict four-module verification requires known provisioning and resolved AFM, ASM and GTM references',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 async function check(change,base=provisioned){
   ctx.result=null;
   await ctx.onmessage({data:{mode:1,strict:true,target:'17.5.1.6',network:'',change,base}});
   const r=ctx.result;
   assert.equal(r.native_verified,false);
   return r;
 }
 async function held(change,base){
   const r=await check(change,base);
   assert.notEqual(r.status,'PASS');
   assert.equal(r.rollback_gate.verified,false);
   const codes=new Set(r.findings.map(f=>f.code));
   assert.ok(codes.has('ROLLBACK_REQUIRED'));
   return codes;
 }
 for(const {text,module} of cross){
   const r=await check(text);
   assert.equal(r.status,'PASS',module);
   assert.equal(r.rollback_gate.verified,true,module);
   assert.equal(r.generated_rollback.matches_baseline,true,module);
   const expected=text.trimEnd().split('\n').map(line=>'delete '+line.split(' {')[0]);
   assert.deepEqual(r.generated_rollback.script.trim().split('\n').toSorted(),expected.toSorted(),module);
   const missing=await held(text,unprovisioned);
   for(const code of ['DNS_SCOPE','AFM_ATTACHMENT_REVIEW','OPAQUE'])assert.ok(missing.has(code),code);
   for(const feature of ['afm','asm','gtm']){
     const disabled=provisioned.replace(feature+' { level nominal',feature+' { level none');
     assert.ok((await held(text,disabled)).has('MODULE_DISABLED'),module+' '+feature);
   }
   for(const [from,to,code] of [
     ['-policy /Common/qa_edge','-policy /Common/qa_guard','AFM_POLICY_REFERENCE'],
     ['asm enable policy /Common/qa_guard','asm enable policy /Common/qa_edge','ASM_ACTION_REFERENCE'],
     ['pools { /Common/qa_dnspool','pools { /Common/qa_pool','WIDEIP_POOL_REFERENCE']
   ]){
     assert.ok(!r.findings.some(f=>f.code===code));
     assert.ok((await held(text.replace(from,to))).has(code),code);
   }
 }
});

test('four-module verify-merge capture binds all 16 proposals to an unchanged baseline',()=>{
 const capture=read('rc36-cross');
 const lines=capture.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' '));
 const replay=(rows,end='UNCHANGED')=>parseCorpus([...rows,end].join('\n'),'rc36-cross');
 assert.deepEqual(replay(lines),capture);
 assert.deepEqual(capture.provisioned.toSorted(),['afm','asm','gtm','ltm']);
 assert.equal(capture.rows.length,cross.length);
 for(const [index,row] of capture.rows.entries()){
   assert.equal(row.sha256,cross[index].sha256);
   assert.equal(row.status,'ACCEPTED',row.module);
   assert.deepEqual(row.codes,[]);
 }
 assert.throws(()=>replay(lines,'CHANGED'));
 assert.throws(()=>replay(lines.toReversed()));
 assert.throws(()=>replay(lines.slice(1)));
});

test('only a complete four-module inverse verifies restoration on the provisioned baseline',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 for(const {module,text} of cross){
   // Withdraw the Wide IP before its GTM pool, then remove both DNS listeners
   // and the application virtual before their profiles, pools and policies.
   const objects=text.trimEnd().split('\n').map(line=>'delete '+line.split(' {')[0]);
   const inverse=[...objects.slice(0,5).reverse(),...objects.slice(5).reverse()];
   assert.equal(inverse.length,module.endsWith('/list')?14:13);
   for(let n=1;n<=inverse.length;n++){
     ctx.result=null;
     await ctx.onmessage({data:{mode:9,strict:true,target:'17.5.1.6\n'+inverse.slice(0,n).join('\n'),
       network:'',change:text,base:provisioned}});
     const r=ctx.result;
     assert.equal(r.native_verified,false);
     assert.equal(r.rollback_gate.verified,n===inverse.length,module+' prefix '+n);
     assert.equal(r.manual_rollback.matches_baseline,n===inverse.length,module+' prefix '+n);
     if(n===inverse.length){
       assert.equal(r.status,'PASS');
       assert.equal(r.manual_rollback.residual_objects.length,0);
       assert.equal(r.manual_rollback.status,'PASS');
     }else{
       assert.notEqual(r.status,'PASS');
     }
   }
 }
});
