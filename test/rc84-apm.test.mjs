import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import test from 'node:test';
import {runInNewContext} from 'node:vm';
import {selectCases} from './ve-corpus.mjs';

const read=name=>JSON.parse(readFileSync(new URL('./'+name+'.json',import.meta.url),'utf8'));
const recovery=new Map(read('rc46-recovery').map(([key,method,count])=>[key,{method,count}]));
const hidden=new Map(read('rc46-hidden'));
const target='17.5.1.6';
const host='sys global-settings { hostname lab.example.invalid }\n';
// Nominal is a synthetic provisioning marker, not a captured allocation.
const enabled=host+'sys provision apm { level nominal }\n';
const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.report=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),worker);

async function verify(change,{base=enabled,version=target,undo}={}){
 worker.report=null;
 await worker.onmessage({data:{mode:undo===undefined?1:9,base,network:'',strict:true,change,
   target:undo===undefined?version:version+'\n'+undo}});
 const report=worker.report;
 assert.equal(report.native_verified,false);
 return report;
}

async function blocked(text,options){
 const r=await verify(text,options);
 assert.notEqual(r.status,'PASS',text);
 assert.equal(r.rollback_gate.verified,false,text);
 return r;
}

function declarations(text){
 return text.trimEnd().split('\n').filter(line=>/^(ltm |apm )/.test(line))
   .map(line=>'delete '+line.split(' {')[0]);
}

test('APM replay binds accepted declarations to exact recovery evidence and provisioning',async()=>{
 const promoted=new Set();
 for(const [name,scope] of [
   ['rc29-apm-controls','apm-controls'],['rc29-access','access'],['rc38-apm','rc38-apm'],
   ['rc41-mixed','rc41-mixed'],['rc41-primary','rc41-primary']
 ]){
   const record=read(name);
   const fixtures=selectCases(scope);
   assert.equal(record.version,target);
   assert.equal(record.build,'0.0.25');
   assert.equal(record.unchanged,true);
   assert.equal(record.proposalVerified,false);
   assert.equal(fixtures.length,record.rows.length);
   for(const [i,{text}] of fixtures.entries()){
     const row=record.rows[i];
     const digest=createHash('sha256').update(text).digest('hex');
     assert.equal(row.sha256??row.templateSha256,digest);
     const key=[record.version,record.build,record.provisioned.toSorted().join(','),digest].join('/');
     const apm=record.provisioned.includes('apm');
     const base=(apm?enabled:host)+(record.provisioned.includes('asm')?'sys provision asm { level nominal }\n':'');
     if(row.status!=='ACCEPTED'||row.templateSha256||!apm){
       await blocked(text,{base});
       if(!apm){
         assert.ok(hidden.has(key),key);
         assert.ok(!recovery.has(key));
       }
       continue;
     }
     const objects=declarations(text);
     assert.deepEqual(recovery.get(key),{method:'live',count:objects.length},key);
     const r=await verify(text,{base});
     assert.equal(r.status,'PASS',key);
     assert.equal(r.rollback_gate.verified,true);
     assert.equal(r.generated_rollback.matches_baseline,true);
     const inverse=r.generated_rollback.script.trim().split('\n');
     assert.deepEqual(inverse.toSorted(),objects.toSorted(),key);
     const order=prefix=>inverse.findIndex(line=>line.startsWith('delete '+prefix));
     if(order('apm profile access ')>=0){
       assert.ok(order('apm policy access-policy ')>order('apm profile access '));
       if(order('ltm virtual ')>=0)assert.ok(order('apm profile access ')>order('ltm virtual '));
     }
     promoted.add(key);
     await blocked(text,{base:host});
     await blocked(text,{base:enabled.replace('nominal','none')});
     await blocked(text,{version:'17.5.1.5'});
   }
 }
 assert.equal(promoted.size,26);
});

test('a complete deletion set must also respect APM consumer order',async()=>{
 const change=selectCases('access')[0].text;
 const undo=declarations(change).reverse();
 const valid=await verify(change,{undo:undo.join('\n')});
 assert.equal(valid.status,'PASS');
 assert.equal(valid.manual_rollback.matches_baseline,true);
 for(const name of ['apm policy access-policy ','apm profile access ']){
   const cmd=undo.find(line=>line.startsWith('delete '+name));
   assert.ok(cmd);
   await blocked(change,{undo:[cmd,...undo.filter(s=>s!==cmd)].join('\n')});
   await blocked(change,{undo:undo.filter(s=>s!==cmd).join('\n')});
 }
});

test('unsupported APM declarations and log bindings cannot borrow recovery from a positive control',async()=>{
 const pair=selectCases('apm-controls')[8].text;
 const [policy,profile]=pair.trimEnd().split('\n');
 const undo=declarations(pair).reverse().join('\n');
 for(const change of [
   policy,profile,profile+'\n'+policy,
   pair.replace('type access-policy','type access-policy type access-policy'),
   pair.replace('type access-policy','type access-policy extra enabled'),
   pair.replace('log-settings {','log-settings { /Common/other '),
   pair.replace('default-log-setting','other'),
   pair.replace('/Common/qa_ap ','/Tenant/qa_ap '),
   pair.replace('access-policy /Common/qa_missing log-settings','access-policy /Common/qa_missing unknown true log-settings'),
   pair+'apm profile access /Common/second { access-policy /Common/qa_missing log-settings { /Common/default-log-setting } }\n'
 ]){
   assert.notEqual(change,pair);
   await blocked(change);
 }
 await blocked(pair,{base:enabled+policy+'\n',undo});
 await blocked(pair,{base:enabled+'apm log-setting /Common/default-log-setting { }\n'});
 await blocked(pair,{base:host,undo});
 await blocked('sys provision apm { level nominal }\n'+pair,{base:host});
});

test('APM attachment changes outside the captured service shapes stay held',async()=>{
 const service=selectCases('access')[0].text;
 const hook=selectCases('rc38-apm')[0].text;
 for(const [input,from,to] of [
   [service,':443 ',':444 '],[service,'ip-protocol tcp','ip-protocol udp'],
   [service,'monitor /Common/https','monitor /Common/tcp'],
   [service,'source-address-translation { type automap }',''],
   [service,'/Common/qa_access { }','/Common/qa_access { } /Common/qa_access { }'],
   [hook,'CLIENT_ACCEPTED','HTTP_RESPONSE'],[hook,'192.0.2.0/24','192.0.2.0/16'],
   [hook,'/Common/clientssl { context clientside }','']
 ]){
   const changed=input.replace(from,to);
   assert.notEqual(changed,input);
   await blocked(changed);
 }
 await blocked(service,{base:enabled+'sys provision ltm { level none }\n'});
});

test('each hidden APM namespace remains blocked for the recorded provisioning set',async()=>{
 const fixtures=[...selectCases(),...selectCases('apm-controls'),...selectCases('access')];
 const entries=Array.from(hidden).filter(([,kind])=>kind.startsWith('apm '));
 assert.equal(entries.length,7);
 for(const [key,kind] of entries){
   const [version,build,modules,digest]=key.split('/');
   assert.equal(version,target);
   assert.equal(build,'0.0.25');
   assert.ok(!recovery.has(key));
   const {text}=fixtures.find(row=>row.sha256===digest);
   assert.ok(text.split('\n').some(line=>line.startsWith(kind+' ')));
   const base=host+modules.split(',').map(m=>'sys provision '+m+' { level nominal }\n').join('');
   await blocked(text,{base});
   await blocked(text,{base,undo:declarations(text).reverse().join('\n')});
 }
});

test('webtop support is limited to fresh full declarations with a reversible name',async()=>{
 const full=selectCases('apm-controls')[6].text.replace('qa_webtop','staff_portal');
 const report=await verify(full);
 assert.equal(report.status,'PASS');
 assert.equal(report.generated_rollback.script,'delete apm resource webtop /Common/staff_portal\n');
 assert.equal(report.generated_rollback.matches_baseline,true);
 for(const change of [
   full.replace('full','network-access'),full.replace('full','full webtop-type full'),
   full.replace('full','full extra enabled'),full.replace('staff_portal','all'),
   full.replace('/Common/','/Tenant/')
 ])await blocked(change);
 await blocked(full,{base:enabled+full.replace('full','network-access')});
});
