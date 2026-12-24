import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {dnsMatrix,controls,types} from './rc30-dns-services.mjs';

test('GTM matrix crosses typed east/west pools, TTLs, selection strategies and monitor timing',()=>{
 assert.equal(dnsMatrix.length,52);
 assert.equal(new Set(dnsMatrix.map(r=>r.sha256)).size,52);
 const lookup=new Map(dnsMatrix.map(({module,text})=>[module,text]));
 for(const type of types){
   for(const method of ['round-robin','global-availability','ratio']){
     for(const ttl of [30,300]){
       const text=lookup.get('gtm/'+type+'/'+method+'/'+ttl);
       assert.equal(text.split('ttl '+ttl+' ').length,3);
       assert.equal(text.split('gtm pool '+type+' ').length,3);
       assert.ok(text.includes('gtm wideip '+type+' /Common/site.example.invalid { pool-lb-mode '+method+' '));
       assert.ok(text.includes('qa_east { order 0 ratio 2 } /Common/qa_west { order 1 ratio 1 }'));
     }
   }
 }
 for(const protocol of ['tcp','http','https']){
   for(const seconds of [5,10]){
     const text=lookup.get('gtm/monitor/'+protocol+'/'+seconds);
     assert.ok(text.includes('defaults-from /Common/'+protocol+' interval '+seconds+' timeout '+(seconds*3+1)));
   }
 }
 assert.ok(lookup.get('gtm/a/fallback').includes('fallback-ip 192.0.2.60'));
 assert.ok(lookup.get('gtm/aaaa/fallback').includes('fallback-ip 2001:db8::60'));
});

test('each dependency repair restores only the missing prerequisite',()=>{
 assert.equal(controls.length,7);
 for(const {bad,good} of controls){
   const original=dnsMatrix[bad];
   const fixed=dnsMatrix[good].text.split('\n');
   const type=original.module.split('/')[1];
   const [added]=fixed.splice(type==='link'?0:1,1);
   assert.ok(added.startsWith(type==='link'?'gtm datacenter /Common/qa_dc ':'gtm pool '+type+' /Common/qa_west '));
   assert.equal(fixed.join('\n'),original.text);
 }
});

const c={TextEncoder,TextDecoder,atob,postMessage:r=>c.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),c);
async function check(change,target='17.5.1.6',level='nominal'){
 c.result=null;
 const base='sys global-settings { hostname lab.example.invalid }\n'+
   (level?'sys provision gtm { level '+level+' }\n':'');
 await c.onmessage({data:{mode:1,strict:true,base,network:'',change,target}});
 assert.equal(c.result.native_verified,false);
 return c.result;
}
function held(result,label){
 assert.notEqual(result.status,'PASS',label);
 assert.equal(result.rollback_gate.verified,false,label);
}
test('GTM verification requires baseline provisioning even for accepted merge fixtures',async()=>{
 for(const {text,module} of dnsMatrix){
   for(const level of ['', 'none']){
     const result=await check(text,'17.5.1.6',level);
     held(result,module);
     assert.ok(result.findings.some(f=>f.code==='DNS_SCOPE'),module);
   }
 }
});

test('isolated standalone DNS cleanup removes listeners, Wide IP and pool before both networks',async()=>{
 const {dualTls}=await import('./rc29-network.mjs');
 const {recoveryTable}=await import('./rc29-rehearsal.mjs');
 const {appendDns,dnsStages}=await import('./rc29-dns-lab.mjs');
 const network=dualTls.slice(0,4);
 const stages=network.concat(dnsStages);
 const table=appendDns(recoveryTable(dualTls).slice(0,5));
 assert.equal(stages.length,8);
 assert.equal(table.length,9);
 const dependencies=[[],[],[0],[1],[],[4],[0,2],[0,2]];
 // Match the full type and path. A Wide IP can refer to a pool only until
 // it is deleted, and both listeners must disappear before network teardown.
 const inverse=stages.map(line=>line.split(' ').slice(0,/^create gtm (pool|wideip) /.test(line)?5:4).join(' ').replace(/^create /,'delete '));
 for(const [n,undo] of table.entries()){
   const pending=new Set(stages.slice(0,n).map((_,i)=>i));
   assert.equal(undo.length,n);
   for(const cmd of undo){
     const idx=inverse.indexOf(cmd);
     assert.ok(pending.has(idx),cmd);
     for(const other of pending)assert.ok(!dependencies[other].includes(idx),cmd);
     pending.delete(idx);
   }
   assert.equal(pending.size,0);
 }
});

test('standalone GTM observations bind to the exact input, provisioned build and matching controls',async()=>{
 const {parseCorpus}=await import('./ve-corpus.mjs');
 const record=JSON.parse(readFileSync('test/rc30-dns-services.json','utf8'));
 const transcript=record.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' ')).concat('UNCHANGED').join('\n');
 assert.deepEqual(parseCorpus(transcript,'dns-services'),record);
 assert.deepEqual(record.provisioned,['asm','gtm','ltm']);
 assert.throws(()=>parseCorpus(transcript.replace('UNCHANGED','CHANGED'),'dns-services'));
 for(const {index,text,module} of dnsMatrix){
   const observation=record.rows[index];
   const control=controls.find(({bad})=>bad===index);
   const result=await check(text);
   const issue=result.findings.find(f=>['LINK_DATACENTER_REFERENCE','WIDEIP_POOL_REFERENCE'].includes(f.code));
   if(!control){
     assert.equal(observation.status,'ACCEPTED',module);
     assert.equal(issue,undefined,module);
     assert.equal(result.status,'PASS',module);
     assert.equal(result.rollback_gate.verified,true,module);
     assert.equal(result.generated_rollback.matches_baseline,true,module);
     const undo=result.generated_rollback.script.trim().split('\n');
     const expected=text.trim().split('\n').map(line=>'delete '+line.split(' {')[0]);
     assert.deepEqual(undo.toSorted(),expected.toSorted(),module);
     // Each Wide IP or link must be removed before its prerequisites.
     assert.equal(undo[0],expected.at(-1),module);
     held(await check(text,'17.5.1.5'),module);
     continue;
   }
   held(result,module);
   const link=module==='gtm/link/missing-dc';
   assert.equal(observation.status,'MCPD_REJECTED');
   assert.deepEqual(observation.codes,[link?'01070178':'01070233']);
   assert.equal(record.rows[control.good].status,'ACCEPTED');
   assert.equal(issue?.code,link?'LINK_DATACENTER_REFERENCE':'WIDEIP_POOL_REFERENCE',module);
   assert.equal(issue.f5_reference.message_id,observation.codes[0]);
   assert.equal(issue.f5_reference.target,record.version);
   assert.equal(issue.f5_reference.build,record.build);
   const other=await check(text,'17.5.1.5');
   held(other,module);
   assert.ok(!other.findings.some(f=>f.code===issue.code));
   if(!link){
     const wrongType=module.startsWith('gtm/a/')?'aaaa':'a';
     const mismatch=await check('gtm pool '+wrongType+' /Common/qa_west { }\n'+text);
     held(mismatch,module);
     assert.ok(mismatch.findings.some(f=>f.code===issue.code));
   }
 }
});
