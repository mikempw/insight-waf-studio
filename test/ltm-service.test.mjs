import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {serviceCases,variantCases,webCases} from './ltm-service.mjs';
import {parseCorpus} from './ve-corpus.mjs';

import {repairs,repairCases} from './ltm-repairs.mjs';
import {commands} from './ltm-transaction.mjs';
const correctedCapture=JSON.parse(readFileSync('test/ltm-corrected.json','utf8'));
const web=JSON.parse(readFileSync('test/ltm-web.json','utf8'));
const capture=JSON.parse(readFileSync('test/ltm-verdicts.json','utf8'));
const variants=JSON.parse(readFileSync('test/ltm-variants.json','utf8'));
const context={TextEncoder,TextDecoder,atob,postMessage:r=>context.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),context);
async function verify(change,undo,mode=1){
 const base='#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname lab.example.invalid }\n';
 const target=capture.version+(undo===undefined?'':'\n'+undo);
 await context.onmessage({data:{mode:undo===undefined?mode:9,strict:true,base,change,network:'',target}});
 assert.ok(!context.result.error);
 return context.result;
}

function verifyWebUndo(r,text,id){
 assert.equal(r.status,'PASS',id);
 assert.equal(r.native_verified,false,id);
 assert.equal(r.rollback_gate.verified,true,id);
 assert.equal(r.generated_rollback.matches_baseline,true,id);
 const undo=r.generated_rollback.script.trim().split('\n');
 const expected=[...text.matchAll(/^((?:ltm|asm) [^/{\n]+\/Common\/[\w-]+) \{/gm)].map(m=>'delete '+m[1]);
 assert.deepEqual([...undo].sort(),expected.sort(),id);
 assert.equal(undo[0],'delete ltm virtual /Common/qa_service',id);
 const binding=undo.findIndex(line=>line.startsWith('delete ltm policy '));
 assert.ok(binding>0 && undo.findIndex(line=>line.startsWith('delete asm policy '))>binding,id);
}

for(const [label,items,record,selector] of [['service',serviceCases,capture,true],['variants',variantCases,variants,'variants'],['web',webCases,web,'web'],['repairs',repairCases,correctedCapture,'repairs']]){
test(label+' LTM evidence binds exact service inputs and cannot authorize application',()=>{
 const lines=record.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' '));
 const transcript=lines.concat('UNCHANGED').join('\n');
 assert.deepEqual(parseCorpus(transcript,selector),record);
 assert.throws(()=>parseCorpus(transcript));
 assert.throws(()=>parseCorpus(lines.reverse().concat('UNCHANGED').join('\n'),selector));
 assert.throws(()=>parseCorpus(transcript.replace('UNCHANGED','CHANGED'),selector));
});

test(label+' LTM service merge never passes a native rejection or unproven recovery',async()=>{
 const failures=[];
 for(const [i,{module,text}] of items.entries()){
   const native=record.rows[i];
   const r=await verify(text);
   assert.ok(['PASS','FAIL','REVIEW'].includes(r.forward_status),module);
   if(native.status==='ACCEPTED')assert.notEqual(r.forward_status,'FAIL',module);
   if(native.status==='MONITOR_WARNING')assert.equal(r.status,'REVIEW',module);
   if(native.status!=='ACCEPTED'&&(r.forward_status==='PASS'||r.status==='PASS'))failures.push(module);
   if(r.status==='PASS'){
     assert.equal(r.rollback_gate.verified,true,module);
     assert.equal(r.generated_rollback.matches_baseline,true,module);
   }
   if(label==='web' && native.status==='ACCEPTED'){
     if(['web/binding/inactive','web/disabled-action'].includes(module)){
       assert.equal(r.status,'REVIEW',module);
       assert.notEqual(r.rollback_gate.verified,true,module);
       assert.ok(r.findings.some(f=>f.code===(module.endsWith('inactive')?'ASM_ASSOCIATION':'ASM_DISABLED')),module);
     }else verifyWebUndo(r,text,module);
   }else if(label==='web'||module.startsWith('waf/')||module.startsWith('binding/')||module.startsWith('factor/1'))assert.notEqual(r.status,'PASS',module);
 }
 assert.deepEqual(failures,[]);
});

}

test('HTTPS recovery restores the baseline and blocks every truncated inverse',async()=>{
 const {text}=serviceCases.find(c=>c.module==='service/https');
 const result=await verify(text);
 assert.equal(result.status,'PASS');
 const commands=result.generated_rollback.script.trim().split('\n');
 assert.equal(commands.length,4);
 assert.match(commands[0],/^delete ltm virtual /);
 assert.match(commands[1],/^delete ltm pool /);
 for(let i=0;i<=commands.length;i++){
   const r=await verify(text,commands.slice(0,i).join('\n'));
   assert.equal(r.rollback_gate.verified,i===commands.length,'prefix '+i);
   if(i<commands.length)assert.notEqual(r.status,'PASS');
 }
});

test('native HTTPS transaction contexts and offline rollback',async()=>{
 const transaction=commands.join('\n');
 const r=await verify(transaction,undefined,7);
 assert.equal(r.status,'PASS');
 assert.equal(r.rollback_gate.verified,true);
 assert.equal(r.generated_rollback.command_count,4);
 // Both 17.5.1.6 VEs isolated the bare HTTP name as the cause of the
 // historical failure. Empty HTTP braces work even if TCP is also bare.
 const bare=transaction.replaceAll(' { context all }','');
 for(const script of [bare,transaction.replace('/Common/http { context all }','/Common/http')]){
   const invalid=await verify(script,undefined,7);
   assert.equal(invalid.status,'FAIL');
   assert.equal(invalid.rollback_gate.verified,false);
   const f=invalid.findings.find(f=>f.code==='TLS_TRANSPORT_CONTEXT');
   assert.equal(f.level,'FAIL');
   assert.equal(f.f5_reference.message_id,'01070734');
   assert.equal(f.f5_reference.mode,'transaction');
 }
 const braced=await verify(bare.replace('/Common/http ','/Common/http { } '),undefined,7);
 assert.equal(braced.status,'PASS');
 assert.equal(braced.rollback_gate.verified,true);
 assert.equal(braced.generated_rollback.script,r.generated_rollback.script);
 for(let i=1;i<=commands.length;i++){
   const failed=await verify([...commands.slice(0,i),'modify ltm pool /Common/absent monitor /Common/http'].join('\n'),undefined,7);
   assert.equal(failed.status,'FAIL');
 }
});

test('ASM binding needs the websecurity profile and the appropriate policy controls',async()=>{
 const check=async(items,label,code)=>{
   const r=await verify(items.find(c=>c.module===label).text);
   assert.ok(r.findings.some(f=>f.code===code),label);
 };
 await check(serviceCases,'waf/attached','POLICY_RULE_NAME');
 await check(variantCases,'binding/attached','ASM_WEBSECURITY');
 await check(webCases,'web/binding/no-controls','ASM_CONTROL_REQUIRED');
 await check(webCases,'web/binding/inactive','ASM_ASSOCIATION');
 const corrected=await verify(webCases[0].text);
 assert.ok(!corrected.findings.some(f=>f.code==='ASM_WEBSECURITY'));
 assert.equal(web.rows[0].status,'ACCEPTED');
 assert.equal(corrected.native_verified,false);
});

test('six binary switches cover all 64 combinations and 32 WAF profile follow-ups',()=>{
 const get=(record,id)=>record.rows.find(r=>r.module===id);
 for(let n=0;n<64;n++){
   const id='factor/'+n.toString(2).padStart(6,'0');
   const original=get(variants,id);
   assert.ok(original);
   if(n&32){
     const corrected=get(web,'web/'+id);
     assert.equal(original.status,'MCPD_REJECTED');
     assert.equal(corrected.status,n&1?'ACCEPTED':'MCPD_REJECTED');
   }
 }
});

test('every rejected or warned service has an exact, clean VE-verified correction',async()=>{
 const original=[...capture.rows,...variants.rows,...web.rows];
 const required=original.filter(r=>r.status!=='ACCEPTED'||r.module==='web/binding/inactive');
 assert.equal(required.length,131);
 assert.deepEqual(repairs.map(r=>r.id).sort(),required.map(r=>r.module).sort());
 assert.equal(new Set(repairs.map(r=>r.corrected)).size,repairCases.length);
 for(const {id,original:before,corrected:after,reason} of repairs){
   const input=required.find(r=>r.module===id);
   assert.equal(input.sha256,before,id);
   assert.notEqual(before,after,id);
   assert.ok(reason.length>10,id);
   const native=correctedCapture.rows.find(r=>r.sha256===after);
   assert.equal(native?.status,'ACCEPTED',id);
   assert.equal(native.exit,0);
   assert.deepEqual(native.codes,[]);
   const fixed=repairCases.find(r=>r.sha256===after);
   const r=await verify(fixed.text);
   assert.ok(['PASS','REVIEW'].includes(r.status),id);
   if(id==='profile/access'){
     assert.ok(r.findings.some(f=>f.code==='ACCESS_PROFILE_REVIEW'));
     assert.ok(!r.findings.some(f=>f.code==='UNRESOLVED'));
   }
   if(id.startsWith('monitor/https-'))assert.equal(r.rollback_gate.verified,true);
   if(id.includes('binding/')||id.startsWith('waf/')||id.includes('factor/1')){
     assert.match(fixed.text,/asm policy \/Common\/qa_waf \{ active \}/);
     assert.match(fixed.text,/asm enable policy \/Common\/qa_waf/);
     assert.match(fixed.text,/\/Common\/websecurity \{ \}/);
     verifyWebUndo(r,fixed.text,id);
   }
 }
});

test('TMOS 17.5.1.6 additional balancing modes and primary attachments keep recovery and release boundaries',async()=>{
 const methods=['observed-node','predictive-node','dynamic-ratio-member','dynamic-ratio-node',
   'fastest-node','fastest-app-response','least-sessions','ratio-least-connections-member','ratio-least-connections-node'];
 for(const label of [...methods.map(m=>'balance/'+m),'persist/dest_addr','persist/hash','persist/universal','profile/analytics']){
   const c=serviceCases.find(x=>x.module===label);
   assert.ok(c);
   assert.equal(capture.rows.find(x=>x.sha256===c.sha256).status,'ACCEPTED');
   const r=await verify(c.text);
   assert.equal(r.status,'PASS',label);
   assert.equal(r.generated_rollback.matches_baseline,true);
   assert.equal(r.native_verified,false);
   await context.onmessage({data:{mode:1,strict:true,base:'sys global-settings { hostname lab.example.invalid }\n',
     network:'',change:c.text,target:'17.5.1.5'}});
   assert.notEqual(context.result.status,'PASS',label);
 }
});
