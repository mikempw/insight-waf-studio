import test from 'node:test';
import assert from 'node:assert/strict';
import {runInNewContext} from 'node:vm';
import {readFileSync} from 'node:fs';
import {firewallMatrix,firewallMatrixPin,controls} from './rc30-firewall-services.mjs';

test('AFM and LTM proposals explicitly bind both listener families and transports',()=>{
 assert.equal(firewallMatrixPin,'5fbb07c3094042a40a0b30951ae90e1695fd024b65006a1e11ec2517382f7ab5');
 assert.equal(firewallMatrix.length,24);
 const map=new Map(firewallMatrix.map(({module,text})=>[module,text]));
 for(const family of ['ipv4','ipv6'])for(const transport of ['tcp','udp']){
   const v6=family==='ipv6';
   for(const mode of ['enforced','staged'])for(const type of ['inline','list']){
     const key=['firewall',family,transport,mode,type].join('/');
     const text=map.get(key);
     assert.ok(text,key);
     assert.ok(text.includes(v6?'destination /Common/2001:db8:1::24.8443 source 2001:db8:3::/64':'destination /Common/198.51.100.24:8443 source 203.0.113.0/24'));
     assert.equal(text.split(v6?'address 2001:db8:2::4 ':'address 192.0.2.4 ').length,3);
     assert.equal(text.split('ip-protocol '+transport+' ').length,3);
     assert.ok(text.includes('profiles { /Common/'+transport+' { } } fw-'+mode+'-policy /Common/qa_guard'));
     assert.equal(text.includes('security firewall rule-list /Common/qa_filter'),type==='list');
     assert.equal(text.includes('qa_group { rule-list /Common/qa_filter }'),type==='list');
   }
 }
});

test('each AFM + LTM correction changes exactly the target policy reference',()=>{
 assert.equal(controls.length,8);
 assert.equal(new Set(controls.map(c=>c.good)).size,8);
 for(const {bad,good,reason} of controls){
   const before=firewallMatrix[bad],after=firewallMatrix[good];
   assert.equal(before.module,after.module+'/missing-policy');
   assert.equal(before.text.replace('/Common/qa_absent','/Common/qa_guard'),after.text);
   assert.match(reason,/AFM policy/);
 }
});

const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
runInNewContext(readFileSync('public/offline-worker.js','utf8'),worker);
async function check(change,target='17.5.1.6'){
 worker.result=null;
 await worker.onmessage({data:{mode:1,strict:true,base:'sys global-settings { hostname lab.example.invalid }\n',network:'',target,change}});
 const r=worker.result;
 assert.equal(r.native_verified,false);
 assert.notEqual(r.status,'PASS');
 assert.equal(r.rollback_gate.verified,false);
 assert.ok(r.findings.some(f=>f.code==='ROLLBACK_REQUIRED'));
 return r;
}
test('AFM + LTM offline checks cannot authorize a policy attachment',async()=>{
 for(const {text} of firewallMatrix)await check(text);
});
import {parseCorpus} from './ve-corpus.mjs';

test('MCPD rejects missing virtual policies and every same-family correction passes a separate retest',async()=>{
 function capture(batch){
   const data=JSON.parse(readFileSync('test/rc30-firewall-'+batch+'.json'));
   const transcript=data.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' ')).concat('UNCHANGED').join('\n');
   assert.deepEqual(parseCorpus(transcript,'firewall-'+batch),data);
   assert.deepEqual(data.provisioned,['afm','asm','gtm','ltm']);
   return data.rows;
 }
 const rows=capture('services');
 assert.deepEqual(capture('retests'),controls.map(({good})=>rows[good]));
 for(const {text,index,module} of firewallMatrix){
   const bad=controls.some(c=>c.bad===index);
   assert.equal(rows[index].status,bad?'MCPD_REJECTED':'ACCEPTED',module);
   assert.deepEqual(rows[index].codes,bad?['01070712']:[]);
   const report=await check(text);
   const specific=report.findings.filter(f=>['AFM_POLICY_REFERENCE','AFM_ATTACHMENT_REVIEW'].includes(f.code));
   assert.equal(specific.length,1,module);
   assert.equal(specific[0].code,bad?'AFM_POLICY_REFERENCE':'AFM_ATTACHMENT_REVIEW');
   assert.equal(specific[0].level,'REVIEW');
   if(bad)assert.match(specific[0].message,/01070712/);
   const other=await check(text,'17.5.1.5');
   assert.ok(!other.findings.some(f=>f.code===specific[0].code));
 }
 const wrongPartition=firewallMatrix[0].text.replace('policy /Common/qa_guard {','policy /Tenant/qa_guard {');
 assert.ok((await check(wrongPartition)).findings.some(f=>f.code==='AFM_POLICY_REFERENCE'));
});
