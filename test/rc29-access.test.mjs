import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {repairCases} from './ltm-repairs.mjs';
import {buildAccess} from './rc29-access.mjs';
import {parseCorpus} from './ve-corpus.mjs';

const record=JSON.parse(readFileSync('test/rc29-access.json','utf8'));
const lines=record.rows.map(r=>[r.sha256,r.exit,r.status,...r.codes].join(' '));
const transcript=[...lines,'UNCHANGED'].join('\n');
const {cases}=buildAccess(repairCases,s=>createHash('sha256').update(s).digest('hex'));

test('APM warnings are scoped to the missing log setting case',()=>{
 assert.deepEqual(parseCorpus(transcript,'access'),record);
 assert.throws(()=>parseCorpus(transcript.replace('ACCEPTED','APM_LOG_WARNING'),'access'),/Unexpected APM/);
 assert.throws(()=>parseCorpus(transcript.replace('UNCHANGED','CHANGED'),'access'));
});

test('each APM repair restores the exact accepted service and keeps offline assurance limited',async()=>{
 const c={TextEncoder,TextDecoder,atob,postMessage:r=>c.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),c);
 const base='sys global-settings { hostname lab.example.invalid }\n';
 for(const [i,{module,text}] of cases.entries()){
   const [,variant,,cookie]=module.split('/');
   const row=record.rows[i];
   const code={'absent-policy':'01020036','missing-log':'01070734','missing-profile':'01020036',
     'missing-http':cookie==='cookie'?'01070309':'01070734'}[variant];
   assert.equal(row.status,code?'MCPD_REJECTED':variant==='absent-log'?'APM_LOG_WARNING':'ACCEPTED');
   assert.deepEqual(row.codes,code?[code]:[]);
   const j=cases.findIndex(x=>x.module===module.replace('/'+variant+'/','/complete/'));
   assert.equal(record.rows[j].status,'ACCEPTED');
   const repaired={
     'absent-policy':'apm policy access-policy /Common/qa_ap { type access-policy }\n'+text,
     'missing-profile':text.replace('/Common/qa_absent','/Common/qa_access'),
     'missing-log':text.replace('/Common/qa_unknown','/Common/default-log-setting'),
     'absent-log':text.replace('qa_ap }','qa_ap log-settings { /Common/default-log-setting } }'),
     'missing-http':text.replace('/Common/tcp { }','/Common/tcp { } /Common/http { }'),
     complete:text
   }[variant];
   assert.equal(repaired,cases[j].text);
   await c.onmessage({data:{mode:1,strict:true,base,network:'',change:text,target:record.version}});
   for(const [v,id] of Object.entries({'missing-http':'ACCESS_HTTP_REQUIRED','missing-log':'ACCESS_LOG_REFERENCE',
     'absent-policy':'ACCESS_POLICY_REFERENCE','absent-log':'ACCESS_LOG_DEFAULT'})){
     assert.equal(c.result.findings.some(f=>f.code===id),variant===v,module+' '+id);
   }
   assert.equal(c.result.native_verified,false);
   assert.equal(c.result.rollback_gate.verified,false);
   const provisioned=base+'sys provision apm { level nominal }\n';
   for(const change of [text,repaired]){
     await c.onmessage({data:{mode:1,strict:true,base:provisioned,network:'',change,target:record.version}});
     const pass=change===repaired;
     assert.equal(c.result.status==='PASS',pass,module);
     assert.equal(c.result.rollback_gate.verified,pass,module);
     if(pass)assert.equal(c.result.generated_rollback.matches_baseline,true);
     assert.equal(c.result.native_verified,false);
   }
 }
});
