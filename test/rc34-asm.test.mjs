import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {parseCorpus} from './ve-corpus.mjs';
import {asm34,asm34Pin} from './rc34-asm.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
const read=name=>JSON.parse(readFileSync('test/'+name+'.json','utf8'));
const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
async function check(change,undo){
 await ctx.onmessage({data:{mode:undo===undefined?1:9,strict:true,target:'17.5.1.6'+(undo===undefined?'':'\n'+undo),network:'',change,
   base:'sys global-settings { hostname lab.example.invalid }\n'}});
 const r=ctx.result;
 assert.equal(r.native_verified,false);
 assert.equal(r.rollback_gate.verified,r.status==='PASS');
 return r;
}

test('ASM matrix adds 24 distinct services to eight accepted policy and logging baselines',()=>{
 const previous=read('rc30-asm-services').rows;
 assert.equal(asm34.length,24);
 assert.equal(new Set(asm34.map(r=>r.sha256)).size,24);
 assert.equal(asm34Pin,sha(JSON.stringify(asm34)));
 for(const blocking of ['enabled','disabled'])for(const transport of ['http','https']){
   for(const logging of ['quiet','log']){
     const base=previous.find(r=>r.module===['asm','active',blocking,'disabled',transport,logging].join('/'));
     assert.equal(base.status,'ACCEPTED');
     for(const persist of ['cookie','source_addr','none']){
       const id=['asm34',blocking,transport,logging,persist].join('/');
       const {text,sha256}=asm34.find(r=>r.module===id);
       assert.equal(sha(text),sha256);
       assert.ok(!previous.some(r=>r.sha256===sha256));
       assert.ok(text.startsWith('ltm profile server-ssl /Common/qa_guard_tls { defaults-from /Common/serverssl }\n'));
       assert.ok(text.includes('/Common/qa_guard_tls { context serverside }'));
       assert.equal(text.includes('/Common/clientssl { context clientside }'),transport==='https');
       assert.equal(text.includes('security-log-profiles { "/Common/Log illegal requests" }'),logging==='log');
       const attachment='persist { /Common/'+persist+' { default yes } } ';
       assert.equal(text.includes('persist {'),persist!=='none');
       const normalized=text.slice(text.indexOf('\n')+1)
         .replace('/Common/qa_guard_tls','/Common/serverssl')
         .replace(persist==='none'?'policies {':attachment,
           'persist { /Common/cookie { default yes } } '+(persist==='none'?'policies {':''));
       assert.equal(sha(normalized),base.sha256,id);
     }
   }
 }
});

test('offline ASM verifies modeled logging references and holds broken dependencies',async()=>{
 for(const {module,text} of asm34){
   const r=await check(text);
   assert.equal(r.status,'PASS',module);
   assert.equal(r.findings.length,0,module);
   assert.equal(r.generated_rollback.matches_baseline,true,module);
   assert.equal(r.generated_rollback.command_count,7,module);
 }
 const log=asm34.find(r=>r.module==='asm34/enabled/https/log/cookie').text;
 for(const [before,after,code] of [
   ['asm enable policy /Common/qa_guard','asm enable policy /Common/qa_absent','ASM_ACTION_REFERENCE'],
   ['/Common/Log illegal requests','/Common/qa_absent','ASM_LOG_REFERENCE'],
   ['policies { /Common/qa_enforce','policies { /Common/qa_absent','UNRESOLVED'],
   ['/Common/websecurity { } ','','ASM_WEBSECURITY'],
   ['/Common/http { } ','','ASM_HTTP_REQUIRED']
 ]){
   const result=await check(log.replace(before,after));
   assert.ok(result.findings.some(f=>f.code===code),code);
   assert.equal(result.rollback_gate.verified,false,code);
 }
});

test('all seven inverse steps are required to verify ASM rollback offline',async()=>{
 const inverse=[
   'delete ltm virtual /Common/qa_service',
   'delete ltm policy /Common/qa_enforce',
   'delete asm policy /Common/qa_guard',
   'delete ltm profile server-ssl /Common/qa_guard_tls',
   'delete ltm pool /Common/qa_pool',
   'delete ltm node /Common/qa_a',
   'delete ltm node /Common/qa_b'
 ];
 for(const {module,text} of asm34){
   for(let n=1;n<=inverse.length;n++){
     const {manual_rollback,status}=await check(text,inverse.slice(0,n).join('\n'));
     assert.equal(status,n===inverse.length?'PASS':'FAIL',module);
     assert.equal(manual_rollback.matches_baseline,n===inverse.length,module+' inverse '+n);
     if(n===inverse.length)assert.deepEqual(Array.from(manual_rollback.residual_objects),[]);
   }
 }
});

test('all 24 ASM attachments have unchanged, ordered native verify-merge evidence',()=>{
 const record=read('rc34-asm');
 const lines=record.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' '));
 const replay=(input,end='UNCHANGED')=>parseCorpus([...input,end].join('\n'),'rc34-asm');
 assert.deepEqual(replay(lines),record);
 assert.deepEqual(record.provisioned,['asm','ltm']);
 assert.equal(record.rows.length,asm34.length);
 assert.ok(record.rows.every(r=>r.status==='ACCEPTED'));
 assert.throws(()=>replay(lines,'CHANGED'));
 assert.throws(()=>replay(lines.toReversed()));
});
