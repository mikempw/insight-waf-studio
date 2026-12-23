import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {runInNewContext} from 'node:vm';
import {groups} from './rc29-module-groups.mjs';
import {prepare} from '../public/change-wizard.mjs';

const sha=s=>createHash('sha256').update(s+'\n').digest('hex');
// Reported by the provisioned VE for each clean, unchanged merge.
const accepted=JSON.parse(readFileSync('test/rc29-provisioned.json','utf8'));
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
