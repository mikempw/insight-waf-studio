import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {runInNewContext} from 'node:vm';
import {forecastHttp} from '../scripts/rc91-http-replay.mjs';
import {checkHttpReceipt,checkAutoReceipt} from './rc91-protocol-trial.mjs';
import {httpVectors} from '../public/rc91-http-vectors.mjs';
import {labBase,tmshForecast} from '../public/rc91-tmsh.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
const read=file=>readFileSync(file,'utf8').replaceAll('\r\n','\n');
const fixture=(file,pin)=>{
 const input=read(file);
 assert.equal(sha(input),pin);
 return JSON.parse(input);
};

for(const [suite,validate,plan,receipt,unknown] of [
 ['http',checkHttpReceipt,'f103851c275e7c525c5f217463559b59af12669d110ba29b925fa20930e1e294',
  '85797963cbfc32562c8ceecdb09832affc152d613ebc83313ed395e52e213b2f',6],
 ['auto',checkAutoReceipt,'ff2568267c2adb3c20305189cccbe40d609aefde1a3f863c99fe793902833b80',
  '0f7f79a6187e6cad4a113badeda5a2b434cce8f539dc4ca8cfefb0e26cb169a7',2]
]){
 test(suite+' predictions match both VE outcomes, separately test the proposed inverse',async()=>{
  const initial=fixture('test/rc91-'+suite+'-plan.json',plan);
  const live=validate(fixture('test/rc91-ve-'+suite+'.json',receipt));
  assert.throws(()=>validate({...live,rollbackVerified:true}));
  assert.throws(()=>validate({...live,unchanged:false}));
  const current=await forecastHttp(false,suite==='auto');
  assert.deepEqual([current.baseline,current.fixture],[initial.baseline,initial.fixture]);
  assert.equal(current.rows.length,live.perProfile);
  assert.equal(initial.rows.filter(r=>r.prediction==='UNKNOWN').length,unknown);
  assert.equal(live.reports.length,2);
  for(const [i,r] of current.rows.entries()){
   const before=initial.rows[i];
   assert.deepEqual({...r,prediction:before.prediction},before);
   if(before.prediction!=='UNKNOWN')assert.equal(r.prediction,before.prediction,r.id);
   for(const report of live.reports){
    const [id,outcome]=report[i];
    assert.equal(r.id,id);
    assert.equal(r.prediction,{ACCEPTED:'ACCEPTANCE_POSSIBLE',MCPD_REJECTED:'REJECTION_RISK'}[outcome],id);
    if(outcome==='MCPD_REJECTED')assert.notEqual(r.status,'PASS',id);
   }
   if(r.id.includes('omit-'))assert.equal(r.inverse.verified,false,r.id);
   else if(r.inverse)assert.equal(r.inverse.verified,true,r.id);
  }
  assert.equal(current.rows.filter(r=>r.inverse?.verified===false).length,8);
 });
}

test('missing service dependencies are specific to the self-contained lab and the reported owner',async()=>{
 const ctx={TextEncoder,TextDecoder,atob,postMessage:r=>ctx.report=structuredClone(r)};
 runInNewContext(read('public/offline-worker.js'),ctx);
 for(const base of [labBase,labBase+'# External customer inventory\n']){
  for(const {commands,id} of httpVectors().filter(r=>r.id.startsWith('absent-')||r.id.startsWith('duplicate-'))){
   const change=commands.join('\n');
   await ctx.onmessage({data:{mode:7,base,change,target:'17.5.1.6',network:'',strict:true}});
   assert.equal(await tmshForecast(ctx.report,base,change),base===labBase?'REJECTION_RISK':'UNKNOWN',id);
   const f=ctx.report.findings.find(f=>f.source==='candidate');
   f.line=1;
   assert.equal(await tmshForecast(ctx.report,base,change),'UNKNOWN',id);
  }
 }
});
