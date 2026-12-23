import {parseCorpus} from './ve-corpus.mjs';
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {combined,combinedPin,controls} from './rc30-combined-services.mjs';
import {dualTls} from './rc29-network.mjs';
import {recoveryTable} from './rc29-rehearsal.mjs';
import {appendDns,dnsStages,dnsUndo} from './rc29-dns-lab.mjs';

test('paired GTM and LTM fixtures cover both families, listener transports and TLS choices',()=>{
 assert.equal(combinedPin,'9b22cd8bb98a129e41c80cbb9d0126c7ed8c0ddc24e85e529b1f2c86af8d28b8');
 const positive=combined.filter(c=>!c.module.includes('/missing-'));
 assert.equal(positive.length,24);
 const byLabel=new Map(positive.map(c=>[c.module,c.text]));
 for(const type of ['a','aaaa'])for(const profile of ['builtin','custom']){
   for(const transport of ['udp','tcp','both'])for(const service of ['tcp','https']){
     const text=byLabel.get(['combined',type,profile,transport,service].join('/'));
     const lines=text.trim().split('\n');
     assert.ok(lines[0].startsWith('gtm pool '+type+' '));
     assert.ok(lines[1].startsWith('gtm wideip '+type+' '));
     assert.ok(text.includes('monitor /Common/'+service+' '));
     assert.equal(text.includes('/Common/clientssl'),service==='https');
     assert.equal(text.includes('/Common/serverssl'),service==='https');
     assert.equal(text.includes('ltm profile dns /Common/qa_dns'),profile==='custom');
     const listeners=lines.filter(s=>s.startsWith('ltm virtual /Common/qa_listener_'));
     assert.equal(listeners.length,transport==='both'?2:1);
     for(const p of transport==='both'?['udp','tcp']:[transport]){
       const line=listeners.find(s=>s.includes('qa_listener_'+p+' '));
       assert.ok(line.includes('ip-protocol '+p+' profiles { /Common/'+p+' { }'));
       assert.ok(line.includes(type==='a'?'.25:53 ':':25.53 '));
       assert.ok(line.includes(profile==='custom'?'/Common/qa_dns ':'/Common/dns '));
     }
   }
 }
});

test('each missing reference has a one-token correction preserving the rest of the service',()=>{
 assert.equal(controls.length,10);
 assert.equal(new Set(controls.map(c=>c.bad)).size,10);
 for(const {bad,good,reason} of controls){
   const before=combined[bad].text.split(/\s+/);
   const after=combined[good].text.split(/\s+/);
   const changes=before.flatMap((t,i)=>t===after[i]?[]:[i]);
   assert.equal(before.length,after.length);
   assert.equal(changes.length,1);
   assert.equal(before[changes[0]],'/Common/qa_absent');
   assert.match(after[changes[0]],/^\/Common\/(qa_dnspool|qa_pool|dns|qa_dns)$/);
   assert.ok(reason);
 }
});

test('standalone DNS and combined DNS plus LTM rollback order reverses every GTM prefix',()=>{
 for(const size of [4,8]){
   const base=recoveryTable(dualTls).slice(0,size+1);
   const undo=appendDns(base);
   for(let prefix=0;prefix<undo.length;prefix++){
     const expected=prefix<=size?base[prefix]:[...dnsUndo.slice(size-prefix),...base[size]];
     assert.deepEqual(undo[prefix],expected);
     const staged=[...dualTls.slice(0,size),...dnsStages].slice(0,prefix);
     const pending=new Set(staged.map(cmd=>cmd.split(' ').slice(1,/^create gtm (wideip|pool) /.test(cmd)?5:4).join(' ')));
     const dependencies=[
       ['ltm virtual /Common/qa_vip','ltm pool /Common/qa_origin'],
       ['ltm virtual /Common/qa_vip','net vlan /Common/qa_client'],
       ['ltm pool /Common/qa_origin','ltm node /Common/qa_backend_a'],
       ['ltm pool /Common/qa_origin','ltm node /Common/qa_backend_b'],
       ['gtm wideip a /Common/qa.example.invalid','gtm pool a /Common/qa_dnspool'],
       ...['udp','tcp'].map(p=>['gtm listener /Common/qa_dns_'+p,'net vlan /Common/qa_client'])
     ];
     for(const cmd of undo[prefix]){
       assert.match(cmd,/^delete /);
       const target=cmd.slice(7);
       for(const [consumer,dependency] of dependencies){
         if(target===dependency)assert.ok(!pending.has(consumer),consumer+' before '+dependency);
       }
       assert.ok(pending.delete(target),cmd);
     }
     assert.equal(pending.size,0);
   }
   assert.throws(()=>appendDns(base,dnsStages.toReversed(),dnsUndo));
   assert.throws(()=>appendDns(base,dnsStages,dnsUndo.slice(1)));
 }
});

test('offline paired fixtures block incomplete dependencies and never claim native verification',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:v=>ctx.result=v};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 async function check(change,level){
   ctx.result=null;
   const base='sys global-settings { hostname lab.example.invalid }\n'+
     (level?'sys provision gtm { level '+level+' }\n':'');
   await ctx.onmessage({data:{mode:1,strict:true,network:'',target:'17.5.1.6',change,base}});
   assert.equal(ctx.result.native_verified,false);
   return ctx.result;
 }
 for(const {text,module,index} of combined){
   for(const level of ['','none']){
     const held=await check(text,level);
     assert.notEqual(held.status,'PASS',module);
     assert.equal(held.rollback_gate.verified,false,module);
     assert.ok(held.findings.some(f=>f.code===(level?'MODULE_DISABLED':'DNS_SCOPE')),module);
   }
   const r=await check(text,'nominal');
   if(controls.some(c=>c.bad===index)){
     assert.notEqual(r.status,'PASS',module);
     assert.equal(r.rollback_gate.verified,false,module);
     const code=module.endsWith('missing-5')?'DNS_PARENT':module.endsWith('missing-1')?'WIDEIP_POOL_REFERENCE':'UNRESOLVED';
     assert.ok(r.findings.some(f=>f.code===code),module);
   }else{
     assert.equal(r.status,'PASS',module);
     assert.equal(r.rollback_gate.verified,true,module);
     assert.equal(r.generated_rollback.matches_baseline,true,module);
     const undo=r.generated_rollback.script.trim().split('\n');
     const expected=text.trim().split('\n').map(line=>'delete '+line.split(' {')[0]);
     assert.deepEqual(undo.toSorted(),expected.toSorted(),module);
     const before=(consumer,prerequisite)=>{
       const i=undo.findIndex(line=>line.startsWith('delete '+consumer));
       const j=undo.findIndex(line=>line.startsWith('delete '+prerequisite));
       assert.ok(i>=0 && j>i,module+' remove '+consumer+' before '+prerequisite);
     };
     before('gtm wideip ','gtm pool ');
     before('ltm virtual /Common/qa_service','ltm pool ');
     before('ltm pool ','ltm node ');
     if(text.includes('ltm profile dns ')){
       for(const line of undo.filter(cmd=>cmd.startsWith('delete ltm virtual /Common/qa_listener_'))){
         before(line.slice(7),'ltm profile dns ');
       }
     }
   }
 }
});

test('MCPD rejections match the missing object and the corrected service was reverified',()=>{
 const native=(name,scope)=>{
   const record=JSON.parse(readFileSync(new URL('./rc30-combined-'+name+'.json',import.meta.url),'utf8'));
   const transcript=record.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' '));
   assert.deepEqual(parseCorpus([...transcript,'UNCHANGED'].join('\n'),scope),record);
   assert.deepEqual(record.provisioned,['asm','gtm','ltm']);
   return record.rows;
 };
 const rows=native('services','combined');
 const repeats=native('retests','combined-retests');
 assert.deepEqual(repeats.map(r=>r.index),[11,28]);
 assert.equal(rows.filter(r=>r.status==='ACCEPTED').length,24);
 for(const {bad,good} of controls){
   const reject=rows[bad];
   assert.equal(reject.status,'MCPD_REJECTED');
   const code=reject.module.endsWith('missing-1')?'01070233':reject.module.endsWith('missing-4')?'01020056':'01020036';
   assert.deepEqual(reject.codes,[code]);
   assert.equal(rows[good].status,'ACCEPTED');
   assert.deepEqual(repeats.find(r=>r.index===good),rows[good]);
 }
});

test('attended A-record probes and TLS cookie replay restored both isolated baselines',()=>{
 const traffic=JSON.parse(readFileSync(new URL('./rc30-combined-traffic.json',import.meta.url),'utf8'));
 for(const mode of ['dns','combined']){
   const record=traffic[mode];
   const base=mode==='dns'?4:dualTls.length;
   assert.equal(record.result,'INSPECTED');
   assert.equal(record.mode,mode);
   assert.equal(record.validated,true);
   assert.equal(record.restored,true);
   assert.equal(record.proposalVerified,false);
   assert.equal(record.stages,base+dnsStages.length);
   assert.deepEqual(record.samples,mode==='dns'?['DNS_PASS 8']:['DNS_PASS 8\nAFFINITY 2 24']);
 }
 assert.ok(dnsStages[0].endsWith('fallback-ip 198.18.77.3'));
 assert.match(dualTls.at(-1),/destination \/Common\/198\.18\.77\.3:443 .*\/Common\/cookie /);
});
