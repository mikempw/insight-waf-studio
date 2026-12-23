import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {apm38,apm38Pin} from './rc38-apm.mjs';
import {parseCorpus} from './ve-corpus.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
const read=name=>JSON.parse(readFileSync('test/'+name+'.json','utf8'));

test('16 APM variants retain the accepted access policy, HTTPS pool and explicit logging',()=>{
 assert.equal(apm38Pin,'9e9222060f93ced802875d9378d5e5531e23eb838616e1386e0f165fecdc9822');
 assert.equal(apm38.length,16);
 assert.equal(new Set(apm38.map(r=>r.sha256)).size,16);
 const seed=read('rc29-access').rows.find(r=>r.module==='apm/complete/tls/cookie');
 assert.equal(seed.status,'ACCEPTED');
 for(const tls of ['default','dedicated'])for(const event of ['CLIENT_ACCEPTED','HTTP_REQUEST']){
   for(const source of ['192.0.2.0/24','192.0.2.128/25'])for(const persist of ['cookie','source_addr']){
     const id=['apm38',tls,event,source.split('/')[1],persist].join('/');
     const {text,sha256}=apm38.find(r=>r.module===id);
     assert.equal(sha(text),sha256);
     assert.doesNotMatch(text,/^net /m);
     assert.ok(text.includes('when '+event+' { return }'));
     assert.ok(text.includes('persist { /Common/'+persist+' { default yes } }'));
     assert.equal(text.startsWith('ltm profile server-ssl /Common/qa_apm_tls '),tls==='dedicated');
     assert.equal(text.includes('/Common/qa_apm_tls { context serverside }'),tls==='dedicated');
     const restored=text.slice(text.indexOf('apm policy access-policy'))
       .replace('source '+source+' rules { /Common/qa_hook } ','')
       .replace('/Common/qa_apm_tls','/Common/serverssl')
       .replace('/Common/'+persist,'/Common/cookie');
     assert.equal(sha(restored),seed.sha256,id);
   }
 }
});

const provisioned='sys global-settings { hostname lab.example.invalid }\nsys provision apm { level nominal }\n';

test('only complete APM service rollback verifies restoration with a return-only iRule',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 for(const {module,text} of apm38){
   const inverse=text.trimEnd().split('\n').filter(line=>/^(ltm |apm )/.test(line))
     .map(line=>'delete '+line.split(' {')[0]).reverse();
   assert.equal(inverse.length,module.includes('/dedicated/')?8:7);
   for(let n=1;n<=inverse.length;n++){
     ctx.result=null;
     await ctx.onmessage({data:{mode:9,strict:true,target:'17.5.1.6\n'+inverse.slice(0,n).join('\n'),
       network:'',change:text,base:provisioned}});
     const r=ctx.result;
     assert.equal(r.native_verified,false);
     const complete=n===inverse.length;
     assert.equal(r.rollback_gate.verified,complete,module+' prefix '+n);
     assert.equal(r.manual_rollback.matches_baseline,complete,module+' prefix '+n);
     if(complete){
       assert.equal(r.status,'PASS',module);
       assert.equal(r.manual_rollback.status,'PASS');
       assert.equal(r.manual_rollback.residual_objects.length,0);
     }else{
       assert.notEqual(r.status,'PASS',module);
       assert.ok(r.manual_rollback.residual_objects.length>0);
     }
   }
   // A return value changes the body. This synthetic mutation has no native verdict.
   const change=text.replace('{ return }','{ return 1 }');
   ctx.result=null;
   await ctx.onmessage({data:{mode:9,strict:true,target:'17.5.1.6\n'+inverse.join('\n'),
     network:'',change,base:provisioned}});
   const r=ctx.result;
   assert.equal(r.native_verified,false);
   assert.equal(r.rollback_gate.verified,false);
   assert.notEqual(r.status,'PASS');
   for(const code of ['IRULE_STATIC','UNDO_STRUCTURE_ONLY']){
     assert.ok(r.findings.some(f=>f.code===code && f.object==='ltm rule /Common/qa_hook'),module+' '+code);
   }
 }
});

test('APM and LTM verify-merge evidence binds every variant in order with no baseline change',()=>{
 const capture=read('rc38-apm');
 const lines=capture.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' '));
 const replay=(rows,end='UNCHANGED')=>parseCorpus([...rows,end].join('\n'),'rc38-apm');
 assert.deepEqual(replay(lines),capture);
 assert.deepEqual(capture.provisioned,['apm','ltm']);
 assert.equal(capture.rows.length,apm38.length);
 assert.equal(capture.proposalVerified,false);
 for(const [index,row] of capture.rows.entries()){
   assert.equal(row.sha256,apm38[index].sha256);
   assert.equal(row.status,'ACCEPTED',row.module);
   assert.deepEqual(row.codes,[]);
 }
 assert.throws(()=>replay(lines,'CHANGED'));
 assert.throws(()=>replay(lines.toReversed()));
 assert.throws(()=>replay(lines.slice(1)));
});

test('offline model distinguishes missing policy, log and virtual references',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 const {text}=apm38.find(r=>r.module==='apm38/dedicated/HTTP_REQUEST/25/source_addr');
 const inverse=text.trimEnd().split('\n').filter(line=>/^(ltm |apm )/.test(line))
   .map(line=>'delete '+line.split(' {')[0]).reverse().join('\n');
 for(const [token,code] of [
   ['qa_access { }','UNRESOLVED'],
   ['qa_hook }','UNRESOLVED'],
   ['qa_apm_tls { context','UNRESOLVED'],
   ['qa_ap log-settings','ACCESS_POLICY_REFERENCE'],
   ['default-log-setting','ACCESS_LOG_REFERENCE']
 ]){
   const change=text.replace(token,token.replace(/^\S+/,'qa_absent'));
   ctx.result=null;
   await ctx.onmessage({data:{mode:9,strict:true,target:'17.5.1.6\n'+inverse,
     network:'',change,base:provisioned}});
   assert.equal(ctx.result.native_verified,false);
   assert.equal(ctx.result.rollback_gate.verified,false);
   assert.ok(ctx.result.findings.some(f=>f.code===code),token);
 }
});
