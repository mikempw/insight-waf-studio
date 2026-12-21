import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {networkCases,isolated,recovery} from './rc29-network.mjs';
import {rc29Cases} from './rc29-service.mjs';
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
test('sequential recovery restores every interrupted prefix of the isolated lab',async()=>{
 for(let n=1;n<=isolated.length+1;n++){
   const input={operation:'recovery',base,change:isolated.join('\n'),execution:'sequential',target:network.version,strict:true};
   if(n<=isolated.length)input.fail_before=n;
   await context.onmessage({data:{mode:11,base:JSON.stringify(input),network:'',change:'',target:''}});
   const result=context.result;
   assert.equal(result.accepted,n-1,JSON.stringify(result).slice(0,500));
   assert.equal(result.decision,n<=isolated.length?'BLOCK':'REVIEW');
   assert.equal(result.recovery.matches_baseline,true);
   assert.equal(result.recovery.residual_objects.length,0);
   assert.equal(result.recovery.command_count,n-1);
 }
});
