import {runInNewContext} from 'node:vm';
import test from 'node:test';
import assert from 'node:assert/strict';
import {DatabaseSync} from 'node:sqlite';
import {readFileSync} from 'node:fs';
import {refresh,validateRecord} from './rc30-coverage.mjs';
import {parseTopics} from './rc30-catalog.mjs';
import {axes,matrix} from './rc30-virtual.mjs';

test('discovery requires a complete appliance response and unique paths',()=>{
 const sample='@@ltm virtual\nsource-port [change | preserve | preserve-strict]\n@@ltm pool\n@@ltm node\n';
 assert.equal(parseTopics(sample+'UNCHANGED').proposalVerified,false);
 for(const tail of ['','CHANGED','@@ltm pool\nUNCHANGED','@@ltm ;ls\nUNCHANGED'])
   assert.throws(()=>parseTopics(sample+tail));
});
test('reject incomplete, reordered or drifted captures',()=>{
 const data=JSON.parse(readFileSync('test/rc30-https.json'));
 for(const rows of [data.rows.slice(1),data.rows.toReversed()])assert.throws(()=>validateRecord({...data,rows},'virtual-https'));
 assert.throws(()=>validateRecord({...data,unchanged:false},'virtual-https'));
});
test('coverage is idempotent and cannot promote native rejections',async()=>{
 const db=new DatabaseSync(':memory:');
 try{
   const report=await refresh(db);
   assert.deepEqual(await refresh(db),report);
   assert.equal(report.observations,965);
   assert.equal(report.cases,902);
   assert.equal(report.remedies,296);
   assert.equal(matrix.length,216);
   assert.equal(new Set(matrix.map(r=>r.sha256)).size,216);
   const count=sql=>db.prepare('SELECT count(*) AS n FROM '+sql).get().n;
   assert.equal(count("observations JOIN replay USING(case_id) WHERE batch='rc30-https' AND status='ACCEPTED' AND verdict='PASS' AND rollback=1"),216);
   assert.equal(count("observations JOIN replay USING(case_id) WHERE status='INCONCLUSIVE'"),0);
   assert.equal(count("remedies WHERE kind='BLOCKED'"),1);
   assert.equal(count("remedies WHERE kind='LIVE_ONLY'"),4);
   assert.equal(count("observations JOIN replay USING(case_id) WHERE batch='rc30-options' AND status='SYNTAX_REJECTED' AND verdict='FAIL' AND findings LIKE '%VIRTUAL_OPTION_SYNTAX%'"),6);
   assert.equal(count('dimensions'),matrix.length*Object.keys(axes).length);
   assert.equal(count("observations JOIN replay USING(case_id) WHERE status!='ACCEPTED' AND verdict='PASS'"),0);
   assert.equal(count("observations LEFT JOIN remedies USING(batch,ordinal) WHERE status!='ACCEPTED' AND reason IS NULL"),0);
   assert.equal(count("replay WHERE verdict='PASS' AND rollback=0"),0);
 }finally{db.close()}
});

test('a pinned capture conflict fails without partially rebuilding the database',async()=>{
 const db=new DatabaseSync(':memory:');
 try{
   await refresh(db);
   db.exec("UPDATE imports SET digest='bad' WHERE batch='rc30-https'; DELETE FROM topics");
   await assert.rejects(refresh(db));
   assert.equal(db.prepare('SELECT count(*) n FROM topics').get().n,0);
 }finally{db.close()}
});

test('HTTPS calibration holds unrelated versions and missing profile context',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.result=r};
 runInNewContext(readFileSync('public/offline-worker.js','utf8'),ctx);
 for(const [target,change] of [['17.5.1.5',matrix[0].text],['17.5.1.6',matrix[0].text.replace('/Common/serverssl { context serverside }','')]]){
   await ctx.onmessage({data:{mode:1,strict:true,base:'sys global-settings { hostname lab.example.invalid }\n',network:'',change,target}});
   assert.notEqual(ctx.result.status,'PASS');
   assert.ok(ctx.result.findings.some(f=>f.code==='HTTPS_OPTION_REVIEW'));
   assert.equal(ctx.result.native_verified,false);
 }
});
