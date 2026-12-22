import test from 'node:test';
import assert from 'node:assert/strict';
import {runInNewContext} from 'node:vm';
import {readFileSync} from 'node:fs';
import {dns,dnsPin} from './rc33-dns.mjs';

const worker=readFileSync('public/offline-worker.js','utf8');
const c={TextEncoder,TextDecoder,atob,postMessage:r=>c.result=r};
runInNewContext(worker,c);
async function inspect(text){
 c.result=null;
 await c.onmessage({data:{mode:1,strict:true,base:'sys global-settings { hostname lab.example.invalid }\n',network:'',change:text,target:'17.5.1.6'}});
 assert.equal(c.result.native_verified,false);
 assert.notEqual(c.result.status,'PASS');
 assert.notEqual(c.result.rollback_gate?.verified,true);
 return c.result;
}

test('dual-site Wide IP order changes leave both GTM targets aligned with their service VIPs',()=>{
 assert.equal(dnsPin,'4f70feb85c1a8cf53c0dde05667080f5ff721e08c49bf3cc8affdce0044d277d');
 assert.equal(dns.length,24);
 const cases=new Map(dns.map(r=>[r.module,r.text]));
 for(const rr of ['a','aaaa'])for(const service of ['tcp','https']){
   for(const method of ['global-availability','ratio','round-robin']){
     const key=['dns-failover',rr,service,method].join('/');
     const east=cases.get(key+'/east').trimEnd().split('\n');
     const west=cases.get(key+'/west').trimEnd().split('\n');
     assert.equal(east.length,12);
     assert.deepEqual(east.with(2,west[2]),west);
     for(const [first,second,wide] of [['east','west',east[2]],['west','east',west[2]]]){
       assert.ok(wide.includes('pool-lb-mode '+method+' pools { /Common/qa_'+first+' { order 0 ratio 2 } /Common/qa_'+second+' { order 1 ratio 1 }'));
     }
     const targets=new Set();
     for(const [i,site] of ['east','west'].entries()){
       const [,target]=east[i].match(/fallback-ip ([0-9a-f.:]+) [}]/);
       targets.add(target);
       assert.ok(east[i].startsWith('gtm pool '+rr+' /Common/qa_'+site+' '));
       const virtual=east[5+3*i];
       assert.ok(virtual.includes('destination /Common/'+target+(rr==='a'?':443 ':'.443 ')));
       assert.ok(virtual.includes('pool /Common/qa_'+site+'_pool '));
       assert.equal(virtual.includes('/Common/serverssl'),service==='https');
       assert.ok(east[4+3*i].includes('monitor /Common/'+service+' '));
     }
     assert.equal(targets.size,2);
   }
 }
});

test('DNS dependency graph preserves typed references, two origin chains and one shared DNS profile',async()=>{
 for(const {text,module} of dns){
   const rr=module.split('/')[1];
   const report=await inspect(text);
   assert.equal(report.status,'REVIEW');
   assert.deepEqual([...new Set(report.findings.map(f=>f.code))].sort(),['DNS_SCOPE','ROLLBACK_REQUIRED']);
   const {objects,after}=report.dependency_map;
   assert.equal(after.virtual_count,4);
   function expects(object,...deps){
     const idx=objects.indexOf(object);
     assert.ok(idx>=0,object);
     assert.deepEqual(Array.from(after.dependencies[idx],n=>objects[n]).sort(),deps.sort(),object);
   }
   expects('gtm wideip '+rr+' /Common/site.example.invalid','gtm pool '+rr+' /Common/qa_east','gtm pool '+rr+' /Common/qa_west');
   for(const side of ['east','west']){
     const path='/Common/qa_'+side;
     expects('ltm virtual '+path+'_service','ltm pool '+path+'_pool');
     expects('ltm pool '+path+'_pool','ltm node '+path+'_origin');
   }
   for(const proto of ['udp','tcp'])expects('ltm virtual /Common/qa_listener_'+proto,'ltm profile dns /Common/qa_dns');
 }
});

test('DNS dependency mutations remain offline-only diagnostics',async()=>{
 for(const rr of ['a','aaaa']){
   const {text}=dns.find(c=>c.module==='dns-failover/'+rr+'/https/global-availability/west');
   for(const [before,after,code] of [
     ['gtm pool '+rr+' /Common/qa_west','gtm pool '+(rr==='a'?'aaaa':'a')+' /Common/qa_west','WIDEIP_POOL_REFERENCE'],
     ['pool /Common/qa_west_pool profiles','pool /Common/qa_absent profiles','UNRESOLVED'],
     ['defaults-from /Common/dns','defaults-from /Common/missing','DNS_PARENT']
   ]){
     const report=await inspect(text.replace(before,after));
     assert.ok(report.findings.some(f=>f.code===code),rr+' '+code);
   }
 }
});

test('RC33 requires all 24 native acceptances and an unchanged GTM-provisioned lab',async()=>{
 const {parseCorpus}=await import('./ve-corpus.mjs');
 const record=JSON.parse(readFileSync('test/rc33-dns.json','utf8'));
 const lines=record.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' '));
 const parse=rows=>parseCorpus([...rows,'UNCHANGED'].join('\n'),'rc33-dns');
 assert.deepEqual(parse(lines),record);
 assert.deepEqual(record.provisioned,['asm','gtm','ltm']);
 assert.equal(record.rows.length,dns.length);
 assert.ok(record.rows.every(r=>r.status==='ACCEPTED'&&r.exit===0));
 assert.equal(record.proposalVerified,false);
 assert.throws(()=>parse(lines.slice(1)));
 assert.throws(()=>parse(lines.toReversed()));
 assert.throws(()=>parseCorpus([...lines,'CHANGED'].join('\n'),'rc33-dns'));
});
