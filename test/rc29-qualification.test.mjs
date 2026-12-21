import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {createHash} from 'node:crypto';
import {commands} from './ltm-transaction.mjs';
import {prepare} from '../public/change-wizard.mjs';
import {repairCases} from './ltm-repairs.mjs';
import {networkCases,isolated,recovery,dual,dualUndo} from './rc29-network.mjs';
import {plain,rc29Cases,poolCases,listenerCases} from './rc29-service.mjs';
import {parseCorpus} from './ve-corpus.mjs';

const evidence=JSON.parse(readFileSync('test/rc29-results.json','utf8'));
const context={TextEncoder,TextDecoder,atob,postMessage:r=>context.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),context);
async function check(change,target=evidence.version){
 await context.onmessage({data:{mode:1,strict:true,base:'sys global-settings { hostname lab.example.invalid }\n',network:'',change,target}});
 return context.result;
}
test('RC.29 evidence binds each independent merge and every rejection has a clean control',async()=>{
 const lines=evidence.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' '));
 assert.deepEqual(parseCorpus([...lines,'UNCHANGED'].join('\n'),'rc29'),evidence);
 assert.equal(evidence.rows.length,40);
 for(const [i,c] of rc29Cases.entries()){
   const r=await check(c.text);
   const row=evidence.rows[i];
   assert.equal(r.native_verified,false,c.module);
   if(row.status==='ACCEPTED'){
     assert.equal(r.status,'PASS',c.module);
     assert.equal(r.rollback_gate.verified,true,c.module);
     assert.equal(r.generated_rollback.matches_baseline,true,c.module);
     assert.notEqual((await check(c.text,'17.1.0')).status,'PASS',c.module);
   }else{
     assert.ok(['REVIEW','FAIL'].includes(r.forward_status),c.module);
     assert.notEqual(r.status,'PASS',c.module);
     const [category,kind]=c.module.split('/');
     const corrected=category==='weighted'?'weighted/'+kind+'/1-1':category+'/clientssl/disabled';
     assert.equal(evidence.rows.find(x=>x.module===corrected)?.status,'ACCEPTED',c.module);
   }
 }
});

test('two-tier pool limits agree with native evidence and each rejection has a control',async()=>{
 const record=JSON.parse(readFileSync('test/rc29-pools.json','utf8'));
 const lines=record.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' '));
 assert.deepEqual(parseCorpus([...lines,'UNCHANGED'].join('\n'),'pools'),record);
 assert.equal(poolCases.length,44);
 for(const [i,{module,text}] of poolCases.entries()){
   const row=record.rows[i];
   const r=await check(text,record.version);
   assert.equal(r.native_verified,false);
   if(row.status==='ACCEPTED'){
     assert.notEqual(r.status,'FAIL',module);
     if(r.status==='PASS')assert.equal(r.rollback_gate.verified,true,module);
   }else{
     assert.match(row.status,/^(INPUT|SYNTAX|MCPD)_REJECTED$/,module);
     assert.notEqual(r.forward_status,'PASS',module);
     const field=module.split('/')[1];
     const corrected='pool/'+field+'/'+(field==='service-down-action'?'none':'1');
     assert.equal(record.rows.find(c=>c.module===corrected)?.status,'ACCEPTED',module);
   }
 }
});

test('a later pool edit cannot hide an out-of-range reselection count',async()=>{
 for(const n of [65535,65536]){
   const change='create ltm pool /Common/qa_pool reselect-tries '+n+'\nmodify ltm pool /Common/qa_pool reselect-tries 1';
   await context.onmessage({data:{mode:7,strict:true,base,change,target:evidence.version,network:''}});
   const r=context.result;
   assert.equal(r.status==='PASS',n===65535,JSON.stringify(r.findings));
   if(n===65536)assert.ok(r.findings.some(f=>f.code==='POOL_RESELECT_LIMIT'));
 }
 const unknown=await check(poolCases.find(c=>c.module==='pool/reselect-tries/65536').text,'17.1.0');
 assert.equal(unknown.status,'REVIEW');
});

test('listener admission limits and modes are pinned to native merge observations',async()=>{
 const record=JSON.parse(readFileSync('test/rc29-listeners.json','utf8'));
 const lines=record.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' '));
 assert.deepEqual(parseCorpus([...lines,'UNCHANGED'].join('\n'),'listeners'),record);
 assert.equal(listenerCases.length,56);
 for(const [i,{module,text}] of listenerCases.entries()){
   const row=record.rows[i];
   const r=await check(text,record.version);
   assert.equal(r.native_verified,false);
   const [,field,value]=module.split('/');
   if(row.status==='ACCEPTED'){
     const held=field.endsWith('-mask')&&Number(value)>32;
     assert.equal(r.status,held?'REVIEW':'PASS',module+JSON.stringify(r.findings));
     if(!held)assert.equal(r.rollback_gate.verified,true,module);
   }else{
     assert.match(row.status,/^(INPUT|SYNTAX|MCPD)_REJECTED$/,module);
     assert.equal(r.forward_status,'FAIL',module);
     const corrected='listener/'+field+'/'+(field==='rate-limit-mode'?'object':'1');
     assert.equal(record.rows.find(c=>c.module===corrected)?.status,'ACCEPTED',module);
   }
 }
});

test('listener edits restore prior limits and flow warns about live admission',async()=>{
 const service=listenerCases.find(c=>c.module==='listener/rate-limit/1').text;
 const input={base:base+service,mode:7,strict:true,network:'',target:evidence.version};
 const change='modify ltm virtual /Common/qa_service rate-limit 65535';
 await context.onmessage({data:{...input,change}});
 const r=context.result;
 assert.equal(r.status,'PASS',JSON.stringify(r.findings));
 assert.equal(r.rollback_gate.verified,true);
 assert.match(r.generated_rollback.script,/rate-limit 1\b/);
 assert.equal(r.changes[0].routing['rate-limit'].before,'1');
 assert.equal(r.changes[0].routing['rate-limit'].after,'65535');
 await context.onmessage({data:{...input,change:change.replace('65535','4294967296')+'\n'+change}});
 assert.notEqual(context.result.status,'PASS');
 const flow=JSON.stringify({source:'192.0.2.8',destination:'198.51.100.91',port:443,protocol:'tcp'});
 await context.onmessage({data:{...input,base,mode:1,change:service,flow}});
 assert.match(JSON.stringify(context.result.flow.after.warnings),/live connection and rate counters/);
 assert.equal((await check(service,'17.1.0')).status,'REVIEW');
});

test('persistence, HTTP, TLS and custom monitor matrix restores every accepted setup',async()=>{
 const record=JSON.parse(readFileSync('test/rc29-plain.json','utf8'));
 const lines=record.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' '));
 assert.deepEqual(parseCorpus([...lines,'UNCHANGED'].join('\n'),'plain'),record);
 assert.equal(plain.cases.length,48);
 for(const [i,{module,text}] of plain.cases.entries()){
   const row=record.rows[i];
   const r=await check(text,record.version);
   assert.equal(r.native_verified,false);
   if(module.startsWith('plain/cookie/nohttp/')){
     assert.equal(row.status,'MCPD_REJECTED');
     assert.deepEqual(row.codes,['01070309']);
     assert.ok(r.findings.some(f=>f.code==='COOKIE_HTTP'));
     assert.notEqual(r.forward_status,'PASS');
     assert.equal(record.rows.find(c=>c.module===module.replace('/nohttp/','/http/'))?.status,'ACCEPTED');
     continue;
   }
   assert.equal(row.status,'ACCEPTED',module);
   assert.equal(r.status,'PASS',module+JSON.stringify(r.findings));
   assert.equal(r.rollback_gate.verified,true);
   assert.equal(r.generated_rollback.matches_baseline,true);
   const undo=r.generated_rollback.script.trim().split('\n');
   assert.equal(undo.at(-1),'delete ltm monitor '+module.split('/').at(-1)+' /Common/qa_probe');
   assert.ok(undo.includes('delete ltm pool /Common/qa_pool'));
 }
});

const network=JSON.parse(readFileSync('test/rc29-network.json','utf8'));
const base='#TMSH-VERSION: 17.5.1.6\nsys global-settings { hostname lab.example.invalid }\n';
const flow=JSON.stringify({source:'198.18.77.5',destination:'198.18.77.4',port:443,protocol:'tcp',vlan:'/Common/qa_isolated'});
test('isolated network merge, dependency order and flow readiness',async()=>{
 const lines=network.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' '));
 assert.deepEqual(parseCorpus([...lines,'UNCHANGED'].join('\n'),'network'),network);
 const controls={missingVlan:'self',invalidMask:'self',overlappingSelf:'self',missingListenerVlan:'complete',missingPool:'complete',missingMonitor:'complete'};
 for(const [i,{text,module}] of networkCases.entries()){
   const r=await check(text);
   if(network.rows[i].status!=='ACCEPTED'){
     assert.notEqual(r.forward_status,'PASS',module);
     assert.equal(network.rows.find(c=>c.module===controls[module])?.status,'ACCEPTED');
     continue;
   }
   assert.equal(r.status,'PASS',module);
   assert.equal(r.rollback_gate.verified,true,module);
   if(module==='complete')assert.deepEqual(r.generated_rollback.script.trim().split('\n'),recovery);
   if(['complete','oneDisabled','allDisabled','disabledListener'].includes(module)){
     await context.onmessage({data:{mode:1,base,change:text,network:'',target:network.version,strict:true,flow}});
     const trace=context.result.flow;
     assert.equal(trace.rollback.matches_modeled_path,true);
     if(module==='allDisabled')assert.equal(trace.after.outcome,'NO_CANDIDATES');
     if(module==='disabledListener')assert.notEqual(trace.after.outcome,'FORWARD');
     if(['complete','oneDisabled'].includes(module)){
       assert.equal(trace.after.members.filter(m=>!m.admin_disabled).length,module==='complete'?2:1);
     }
   }
 }
});
// SHA-256 of LF-joined commands without a final newline. Captured on
// 17.5.1.6 build 0.0.25 with unchanged scoped fingerprints in all five runs.
test('native validation-only observations stay bound to the exact transaction scripts',async()=>{
 const tlsUndo=['ltm virtual /Common/qa_service','ltm pool /Common/qa_pool','ltm node /Common/qa_a','ltm node /Common/qa_b'].map(x=>'delete '+x);
 for(const [batch,native,sha] of [
   [[isolated[0]],'CLEAN','e62f730652581ef37d13c1e19961958610e98292e1cda88a563bbecb2e7126c9'],
   [[isolated[0],recovery.at(-1)],'01070061','012faa015e4432c59fc822d634d7c7198feb85d9c966835a2b33db65c48d2446'],
   [isolated,'CLEAN','bde5d6b51f8885a4b6b36b1ac63ca3d72c6cef71bf92bb9c986cae688eff2a42'],
   [[...isolated,...recovery],'01070061','85d3350abed5fb6fa8ff1fe9d92630043de8527a72737dd15c89ff25ad5889c5'],
   [[...commands,...tlsUndo],'CLEAN','df68963cb3e2d06590a282395cfbcd9dbfec57624cd406c9abd55c7618fe51a0']
 ]){
   const change=batch.join('\n');
   assert.equal(createHash('sha256').update(change).digest('hex'),sha);
   await context.onmessage({data:{mode:7,strict:true,network:'',base,change,target:network.version}});
   assert.equal(context.result.status==='PASS',native==='CLEAN');
   if(native!=='CLEAN'){
     assert.ok(context.result.findings.some(f=>f.code==='VLAN_BATCH_RECOVERY'&&f.message.includes(native)));
     assert.equal(context.result.rollback_gate.verified,false);
   }
 }
});

test('separate VLAN recovery restores the baseline in strict mode',async()=>{
 for(const [setup,undo] of [[[isolated[0]],[recovery.at(-1)]],[isolated,recovery]]){
   const input={strict:true,base,network:'',change:setup.join('\n'),target:network.version,mode:7};
   await context.onmessage({data:{...input,mode:8,target:network.version+'\n'+undo.join('\n')}});
   const accepted=context.result;
   assert.equal(accepted.status,'PASS',JSON.stringify(accepted).slice(0,350));
   assert.equal(accepted.manual_rollback.matches_baseline,true);
   assert.equal(accepted.rollback_gate.verified,true);
 }
});

test('dual-network transaction checks membership and dependency-ordered rollback',async()=>{
 const input={mode:7,base,network:'',target:network.version,strict:true,change:dual.join('\n')};
 await context.onmessage({data:input});
 assert.equal(context.result.status,'PASS');
 assert.deepEqual(context.result.generated_rollback.script.trim().split('\n'),dualUndo);
 for(const replacement of ['1.1','1.9','mgmt','1.2 tagged']){
   await context.onmessage({data:{...input,change:input.change.replace('1.2 { untagged',replacement+' { untagged')}});
   assert.notEqual(context.result.status,'PASS',replacement);
   if(replacement==='1.1')assert.ok(context.result.findings.some(f=>f.code==='UNTAGGED_CONFLICT'));
 }
 await context.onmessage({data:{...input,target:'17.1.0'}});
 assert.notEqual(context.result.status,'PASS');
});

for(const [name,commands] of [['isolated',isolated],['dual',dual]])test('sequential recovery restores every interrupted prefix of '+name,async()=>{
 for(let n=1;n<=commands.length+1;n++){
   const input={operation:'recovery',base,change:commands.join('\n'),execution:'sequential',target:network.version,strict:true};
   if(n<=commands.length)input.fail_before=n;
   await context.onmessage({data:{mode:11,base:JSON.stringify(input),network:'',change:'',target:''}});
   const result=context.result;
   assert.equal(result.accepted,n-1,JSON.stringify(result).slice(0,500));
   assert.equal(result.decision,n<=commands.length?'BLOCK':'REVIEW');
   assert.equal(result.recovery.matches_baseline,true);
   assert.equal(result.recovery.residual_objects.length,0);
   assert.equal(result.recovery.command_count,n-1);
 }
});

// These are candidate rollback commands replayed on the offline graph only.
// They never leave this worker and cannot clear a forward policy review.
test('new ASM service recovery removes bindings before policies without clearing runtime review',async()=>{
 const fixtures=repairCases.filter(r=>r.text.includes('asm policy ')&&!r.text.includes('ltm rule '));
 assert.equal(fixtures.length,17);
 const undo=['ltm virtual /Common/qa_service','ltm policy /Common/qa_bind','asm policy /Common/qa_waf',
   'ltm pool /Common/qa_pool','ltm node /Common/qa_a','ltm node /Common/qa_b'].map(k=>'delete '+k);
 for(const {text,module} of fixtures){
   for(let n=1;n<=undo.length;n++){
     const target=evidence.version+'\n'+undo.slice(0,n).join('\n');
     await context.onmessage({data:{mode:9,base,change:text,network:'',target,strict:true}});
     const r=context.result;
     assert.equal(r.forward_status,'REVIEW',module);
     assert.equal(r.manual_rollback.matches_baseline,n===undo.length,module);
     assert.equal(r.rollback_gate.verified,false,module);
     if(n===undo.length){
       assert.equal(r.manual_rollback.residual_objects.length,0);
       assert.equal(r.manual_rollback.status,'REVIEW');
       assert.ok(r.findings.some(f=>f.code==='STRICT_COVERAGE'&&f.phase==='rollback'));
     }
     assert.equal(r.status,n===undo.length?'REVIEW':'FAIL',module);
     assert.equal(r.native_verified,false);
   }
 }
});

test('wizard orders self IP after its VLAN and never opens management services',()=>{
 const self={module:'net',task:'Self IP',object:'/Common/qa_local',value:'/Common/qa_isolated',address:'198.18.77.1/29'};
 const vlan={module:'net',task:'Create tagged VLAN',object:self.value,value:'3290'};
 const plan=prepare([self,vlan]);
 assert.deepEqual(plan.holds,[]);
 assert.deepEqual(plan.changes.map(c=>c.command),isolated.slice(0,2));
 assert.equal(plan.changes[1].adapter.apply,false);
 for(const address of ['0.0.0.0/0','198.18.77.1','198.18.77.0/29','198.18.77.7/29','198.18.77.1/29/','127.0.0.1/8','224.0.0.1/24','198.18.77.1/29; quit']){
   assert.throws(()=>prepare([{...self,address}]),address);
 }
});
