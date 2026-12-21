import test from 'node:test';
import assert from 'node:assert/strict';
import {runInNewContext} from 'node:vm';
import {readFileSync} from 'node:fs';
import {extended} from './rc30-ltm-services.mjs';
import {parseCorpus} from './ve-corpus.mjs';

const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
const base='sys global-settings { hostname lab.example.invalid }\n';
async function check(change,{target='17.5.1.6',baseline=base,undo}={}){
 await ctx.onmessage({data:{mode:undo===undefined?1:9,strict:true,network:'',base:baseline,change,
   target:undo===undefined?target:target+'\n'+undo}});
 assert.equal(ctx.result.native_verified,false);
 return ctx.result;
}

test('TLS and monitor rollback removes the listener first and restores every dependency',async()=>{
 const cases=extended.filter(r=>r.module.startsWith('extended/'));
 assert.equal(cases.length,54);
 for(const {module,text} of cases){
   const r=await check(text);
   assert.equal(r.status,'PASS',module);
   assert.equal(r.generated_rollback.matches_baseline,true);
   const commands=r.generated_rollback.script.trim().split('\n');
   assert.equal(commands.length,module.includes('/both/')?7:6);
   assert.equal(commands[0],'delete ltm virtual /Common/qa_service');
   assert.equal(commands[1],'delete ltm pool /Common/qa_pool');
   assert.match(commands.at(-1),/^delete ltm monitor (tcp|http|https) \/Common\/qa_probe$/);
   for(const side of ['client','server']){
     const command='delete ltm profile '+side+'-ssl /Common/qa_'+side;
     assert.equal(commands.includes(command),module.includes('/both/')||module.includes('/'+side+'/'));
   }
 }
 const {text}=cases.find(c=>c.module==='extended/https/3/both/ssl');
 const commands=(await check(text)).generated_rollback.script.trim().split('\n');
 for(let n=0;n<=commands.length;n++){
   const r=await check(text,{undo:commands.slice(0,n).join('\n')});
   assert.equal(r.rollback_gate.verified,n===commands.length,'prefix '+n);
 }
});

test('server profile inverse cannot delete built-ins or assume arbitrary inheritance or edits',async()=>{
 const parent='ltm profile server-ssl /Common/qa_new { defaults-from /Common/serverssl }\n';
 const good=await check(parent);
 assert.equal(good.generated_rollback.script,'delete ltm profile server-ssl /Common/qa_new\n');
 for(const name of ['serverssl','serverssl-insecure-compatible']){
   const r=await check(parent.replace('qa_new',name));
   assert.notEqual(r.rollback_gate?.verified,true);
 }
 const insecure='/Common/clientssl-insecure-compatible';
 for(const options of ['defaults-from /Common/clientssl','cert /Common/default.crt key /Common/default.key']){
   const r=await check('ltm profile client-ssl '+insecure+' { '+options+' }\n');
   assert.notEqual(r.rollback_gate?.verified,true);
 }
 for(const r of [
   await check(parent,{target:'17.5.1.5'}),
   await check(parent.replace('serverssl','serverssl-insecure-compatible')),
   await check(parent.replace(' }',' server-name example.invalid }')),
   await check(parent,{baseline:base+parent.replace(' }',' server-name example.invalid }')})
 ])assert.notEqual(r.rollback_gate?.verified,true);
});

test('extended native captures remain bound to all inputs without promoting static hook checks',async()=>{
 const data=JSON.parse(readFileSync('test/rc30-ltm-services.json','utf8'));
 const transcript=data.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' '));
 assert.deepEqual(parseCorpus([...transcript,'UNCHANGED'].join('\n'),'virtual-ltm'),data);
 assert.equal(data.rows.length,70);
 for(const [i,{module,text}] of extended.entries()){
   const r=await check(text);
   assert.equal(data.rows[i].status,'ACCEPTED',module);
   if(module.startsWith('hooks/')&&!module.endsWith('/plain/none')){
     assert.equal(r.status,'REVIEW');
     assert.notEqual(r.rollback_gate?.verified,true);
     if(module.includes('/policy/'))assert.ok(r.findings.some(f=>f.code==='LTM_POLICY_SCOPE'));
     if(!module.endsWith('/none'))assert.ok(r.findings.some(f=>f.code==='IRULE_STATIC'));
   }else assert.equal(r.status,'PASS');
 }
});
