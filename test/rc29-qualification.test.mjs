import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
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
