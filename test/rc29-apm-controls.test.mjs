import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {cases,parseCorpus} from './ve-corpus.mjs';
import {apmControls} from './rc29-apm-controls.mjs';

test('APM prerequisites have native positive controls with no stored bind value',async()=>{
 const data=JSON.parse(readFileSync('test/rc29-apm-controls.json','utf8'));
 const lines=data.rows.map(r=>[r.sha256??r.templateSha256,r.exit,r.status,...r.codes].join(' '));
 assert.deepEqual(parseCorpus([...lines,'UNCHANGED'].join('\n'),'apm-controls'),data);
 const fixtures=apmControls(cases,s=>createHash('sha256').update(s).digest('hex'));
 const c={TextEncoder,TextDecoder,atob,postMessage:r=>c.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),c);
 const base='sys global-settings { hostname lab.example.invalid }\n';
 const pairs=[
   [0,10,'01071175','LDAP_ADMIN_DN'],[1,8,'01020036','ACCESS_POLICY_REFERENCE'],
   [2,9,'01071c08','ACCESS_PROFILE_BINDING'],[3,6,null,'WEBTOP_PROPERTY'],[4,10,'01071176','LDAP_ADMIN_PASSWORD'],
   [5,6,'01071341','WEBTOP_TYPE'],[7,10,'01071381','LDAP_POOL_SELECTION']
 ];
 for(const [bad,good,code,finding] of pairs){
   assert.equal(data.rows[bad].status,code?'MCPD_REJECTED':'SYNTAX_REJECTED');
   assert.deepEqual(data.rows[bad].codes,code?[code]:[]);
   assert.equal(data.rows[good].status,'ACCEPTED');
   for(const i of [bad,good]){
     const change=fixtures[i].text;
     if([7,10].includes(i)){
       assert.match(change,/admin-encrypted-password @EPHEMERAL@ /);
       assert.equal(data.rows[i].templateSha256,fixtures[i].sha256);
       assert.equal(data.rows[i].sha256,undefined);
     }
     await c.onmessage({data:{mode:1,strict:true,base,network:'',change,target:data.version}});
     if(finding)assert.equal(c.result.findings.some(f=>f.code===finding),i===bad,finding);
     assert.equal(c.result.native_verified,false);
     assert.equal(c.result.rollback_gate.verified,false);
   }
 }
});
