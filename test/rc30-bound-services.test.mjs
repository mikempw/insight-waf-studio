import test from 'node:test';
import assert from 'node:assert/strict';
import {runInNewContext} from 'node:vm';
import {readFileSync} from 'node:fs';
import {boundMatrix,controls} from './rc30-bound-services.mjs';
import {asmMatrix} from './rc30-asm-services.mjs';
import {bound} from './rc29-service.mjs';

test('protected listeners add a complete independent TLS and monitor matrix',()=>{
 const prior=new Set([...asmMatrix,...bound.cases].map(r=>r.sha256));
 const fixtures=new Map(boundMatrix.map(r=>[r.module,r.text]));
 assert.equal(boundMatrix.length,24);
 assert.equal(boundMatrix.filter(r=>prior.has(r.sha256)).length,0);
 for(const monitor of ['tcp','https'])for(const side of ['client','server','both'])for(const persistence of ['cookie','source_addr','ssl']){
   const text=fixtures.get(['protected',monitor,side,persistence].join('/'));
   assert.ok(text.includes('ltm monitor '+monitor+' /Common/qa_probe'));
   assert.ok(text.includes('persist { /Common/'+persistence+' { default yes } }'));
   assert.ok(text.includes('asm enable policy /Common/qa_guard'));
   assert.ok(text.includes('policies { /Common/qa_enforce { } }'));
   assert.ok(text.includes('/Common/websecurity { }'));
   for(const kind of ['client','server']){
     const inherited=side==='both'||side===kind;
     const name='/Common/qa_'+kind;
     assert.equal(text.includes('ltm profile '+kind+'-ssl '+name+' { defaults-from /Common/'+kind+'ssl }'),inherited);
     assert.ok(text.includes((inherited?name:'/Common/'+kind+'ssl')+' { context '+kind+'side }'));
   }
 }
});

test('only repaired references allow offline verification and exact rollback',async()=>{
 const vm={TextEncoder,TextDecoder,atob,postMessage:r=>vm.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),vm);
 assert.equal(controls.length,6);
 for(const {module,text,index} of boundMatrix){
   const repair=controls.find(c=>c.bad===index);
   if(repair){
     const expected=boundMatrix[repair.good].text.split(' ');
     const differences=text.split(' ').filter((v,i)=>v!==expected[i]);
     assert.deepEqual(differences,['/Common/qa_absent'],module);
   }
   vm.result=null;
   await vm.onmessage({data:{mode:1,strict:true,base:'sys global-settings { hostname lab.example.invalid }\n',network:'',change:text,target:'17.5.1.6'}});
   const r=vm.result;
   assert.equal(r.status,repair?'REVIEW':'PASS',module);
   assert.equal(r.native_verified,false,module);
   assert.equal(r.rollback_gate.verified,!repair,module);
   if(!repair)assert.equal(r.generated_rollback.matches_baseline,true,module);
   assert.equal(r.findings.some(f=>f.code==='LTM_POLICY_SCOPE'),module.endsWith('/missing-asm'),module);
   assert.equal(r.findings.some(f=>f.code==='UNRESOLVED'),Boolean(repair),module);
 }
});

test('appliance accepts every restored protected service reference with no drift',async()=>{
 const {parseCorpus}=await import('./ve-corpus.mjs');
 function read(scope){
   const data=JSON.parse(readFileSync('test/rc30-'+scope+'.json','utf8'));
   const lines=data.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' '));
   assert.deepEqual(parseCorpus([...lines,'UNCHANGED'].join('\n'),scope),data);
   return data.rows;
 }
 const rows=read('bound-services');
 const retest=read('bound-retests');
 assert.deepEqual(retest,[rows[15]]);
 assert.equal(rows.filter(r=>r.status==='ACCEPTED').length,18);
 for(const {bad,good} of controls){
   const negative=rows[bad];
   assert.equal(negative.status,'MCPD_REJECTED',negative.module);
   assert.deepEqual(negative.codes,[({16:'01070022',19:'01020056'})[bad]??'01020036'],negative.module);
   assert.equal(rows[good].status,'ACCEPTED');
   assert.deepEqual(retest[0],rows[good]);
 }
});
