import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {groups} from './rc29-module-groups.mjs';
import {prepare} from '../public/change-wizard.mjs';

const sha=s=>createHash('sha256').update(s+'\n').digest('hex');
// Reported by the provisioned VE for each clean, unchanged merge.
const accepted={
 cgnat:'7d69fa51b45a864dd33e774b1a6ebf6916cda6d4c5dbe2612e9eddd2c78f862e',
 pem:'b9186beb3436dee371bc2e1a98c3fe4133c55afa665c5cc039e2e951622cbb41',
 avr:'d63e7179e01173a405e439271502f67e17209c318ad86176bcca516a11cf80ab',
 sslo:'069248e5f8664ec684007a78876d974727014ba5ce8e0de517c868bf084b2aab',
 fps:'c28b083a5e01a5dd647d7aeac7277c5db744139211e4187042e705e67556771a',
 dos:'f7b2045e35c0631f82936ce05f0659c440df338c18b536b484cb2f725f788740',
 lc:'8559ad6f363ac5618fff3148945483a8dc7489b99c7795261851217bfe0222ca',
 urldb:'30527630eaeea57771f4467c5884314bfab3a59c3a619aca8824aa30b1aee89a',
 schedule:'20621c3205486d8784a48b605948491483e7badd86c4e90b5f578f48ab4c857a',
 swg:'7b4a62440f0576db4258f4a736458543cf1fa613e287710f1793393476bf5c91'
};
async function check(change){
 const c={TextEncoder,TextDecoder,atob,postMessage:r=>c.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),c);
 await c.onmessage({data:{mode:1,strict:true,target:'17.5.1.6',network:'',base:'sys global-settings { hostname lab.example.invalid }\n',change}});
 assert.equal(c.result.native_verified,false);
 return c.result;
}

test('replayed provisioned inputs remain tied to their native digest',async()=>{
 for(const {levels,inputs} of Object.values(groups)){
   assert.ok(!levels.includes('swg')||!levels.includes('urldb'));
   for(const [name,input] of Object.entries(inputs)){
     assert.equal(sha(input),accepted[name],name);
     assert.notEqual((await check(input+'\n')).status,'FAIL',name);
   }
 }
});
test('CGNAT merge port range requires hyphen',async()=>{
 const bad=groups.services.inputs.cgnat.replace('4000-5000','4000:5000');
 assert.ok((await check(bad)).findings.some(f=>f.code==='LSN_PORT_RANGE'));
});
test('dedicated APM logon group and the HTTP result branch are preserved',async()=>{
 const input=readFileSync('test/rc29-apm-session.conf','utf8');
 assert.match(input,/session\.http\.last\.result/);
 assert.doesNotMatch(input,/authresult|kerberos_auth_config_default/);
 const missing=input.replace('{ customization-group /Common/qa_login_ui type','{ type');
 assert.ok((await check(missing)).findings.some(f=>f.code==='APM_LOGIN_GROUP'));
 assert.ok(!(await check(input)).findings.some(f=>f.code==='APM_LOGIN_GROUP'));
});
test('wizard flags incompatible provisioning on mixed URL filtering requests',()=>{
 const edits=[['swg','URL filter'],['urldb','Category']].map(([module,task])=>({module,task,object:'/Common/qa',value:'intent'}));
 assert.ok(prepare(edits).holds.some(h=>h.includes('01071ad3')));
 assert.ok(!prepare(edits.slice(0,1)).holds.some(h=>h.includes('01071ad3')));
});
