import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {ltm} from './rc32-ltm.mjs';
import {parseCorpus} from './ve-corpus.mjs';

const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
async function check(change,undo){
 const target='17.5.1.6'+(undo===undefined?'':'\n'+undo);
 await ctx.onmessage({data:{mode:undo===undefined?1:9,strict:true,network:'',
   base:'sys global-settings { hostname lab.example.invalid }\n',change,target}});
 assert.equal(ctx.result.native_verified,false);
 return ctx.result;
}

test('priority matrix varies both families, three service monitors, thresholds and timings',()=>{
 assert.equal(ltm.length,24);
 assert.equal(new Set(ltm.map(r=>r.sha256)).size,24);
 const labels=new Set();
 for(const family of ['ipv4','ipv6'])for(const kind of ['tcp','http','https']){
   for(const minimum of [1,2])for(const times of ['3/10','10/31']){
     labels.add(['priority',family,kind,minimum,times].join('/'));
   }
 }
 for(const {module,text} of ltm){
   assert.ok(labels.delete(module));
   const [,family,kind,minimum,interval,timeout]=module.split('/');
   assert.ok(text.includes('ltm monitor '+kind+' /Common/qa_probe { defaults-from /Common/'+kind+
     ' interval '+interval+' timeout '+timeout+' }'));
   assert.ok(text.includes('min-active-members '+minimum+' monitor /Common/qa_probe members'));
   const v6=family==='ipv6';
   assert.ok(text.includes('destination /Common/'+(v6?'2001:db8:1::91.443':'198.51.100.91:443')));
   for(const [member,priority] of [[1,10],[2,5]]){
     const address=(v6?'2001:db8:2::':'192.0.2.')+member;
     assert.ok(text.includes('qa_n'+member+':8443 { priority-group '+priority+' address '+address+' }'));
   }
 }
 assert.equal(labels.size,0);
});

test('offline replay restores all five objects and rejects every truncated rollback',async()=>{
 for(const {text,module} of ltm){
   const r=await check(text);
   assert.equal(r.status,'PASS',module);
   assert.equal(r.generated_rollback.matches_baseline,true);
   const commands=r.generated_rollback.script.trim().split('\n');
   assert.deepEqual(commands,[
     'delete ltm virtual /Common/qa_front',
     'delete ltm pool /Common/qa_origin',
     'delete ltm node /Common/qa_n1',
     'delete ltm node /Common/qa_n2',
     'delete ltm monitor '+module.split('/')[2]+' /Common/qa_probe'
   ]);
   for(let n=0;n<=commands.length;n++){
     const replay=await check(text,commands.slice(0,n).join('\n'));
     assert.equal(replay.rollback_gate.verified,n===commands.length,module+' prefix '+n);
   }
 }
});

test('native merge evidence is bound to all 24 priority fixtures',()=>{
 const capture=JSON.parse(readFileSync('test/rc32-ltm.json','utf8'));
 const lines=capture.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' '));
 assert.deepEqual(parseCorpus([...lines,'UNCHANGED'].join('\n'),'rc32-ltm'),capture);
 assert.equal(capture.rows.length,ltm.length);
 assert.ok(capture.rows.every(r=>r.status==='ACCEPTED'));
 assert.throws(()=>parseCorpus([...lines.reverse(),'UNCHANGED'].join('\n'),'rc32-ltm'));
});
