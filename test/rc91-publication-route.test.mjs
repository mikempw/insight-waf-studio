// Trace only the frozen configurations. The request is a local diagnostic.
// The appliance receipts cannot establish traffic, TLS or enforcement.
import assert from 'node:assert/strict';
import test from 'node:test';
import {createHash} from 'node:crypto';
import {readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {dnswafExamples} from '../public/rc91-dnswaf-examples.mjs';
import {dnswafcustomExamples} from '../public/rc91-dnswafcustom-examples.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const {inspect}=editInspector(process.env.STUDIO_NATIVE_TRACE==='1','merge');
const profiles=['asm,ltm','apm,ltm'];

for(const [part,rows,indices] of [
 ['dnswaf',dnswafExamples(),[0,3,31,32,35,63,64,67]],
 ['dnswafcustom',dnswafcustomExamples(),[0,7,8,15,16]]
]){
 test(part+' conditional WAF routing preserves the unverified traffic and recovery flags',async()=>{
  const receipt=readReceipt(part);
  assert.equal(receipt.inputs,hash(JSON.stringify(rows.map(r=>hash(r.text)))));
  assert.deepEqual(receipt.profiles.map(r=>r.modules),profiles);
  assert.deepEqual([receipt.validationOnly,receipt.unchanged,receipt.deploymentEnabled],[true,true,false]);
  const custom=part==='dnswafcustom';
  const destination=custom?'198.51.100.151':'198.51.100.97';
  const port=custom?8443:443;
  const hostname=custom?'orders.example.invalid':'shop.example.invalid';
  const path=custom?'/catalog':'/shop';
  const prefix=custom?'/Common/shop92_':'/Common/waf91_';
  for(const i of indices){
   const {text,group,key,id}=rows[i];
   assert.deepEqual(receipt.reports.map(r=>r[i]),[[0,'ACCEPTED'],[0,'ACCEPTED']],id);
   const host=key==='different-host'?(custom?'away.example.invalid':'other.example.invalid'):hostname;
   const request=(uri,hostname)=>JSON.stringify({protocol:'tcp',source:'192.0.2.44',destination,port,hostname,uri});
   for(const profile of profiles){
    const base=modeledBaseline(profile);
    const other=modeledBaseline(profile==='asm,ltm'?'asm,gtm,ltm':'apm,asm,gtm,ltm');
    const original=await inspect(base,text,undefined,request(path,host));
    assert.equal(original.rollback_gate.verified,false,id);
    assert.equal(original.flow.after.outcome,'UNRESOLVED_POLICY',id);
    for(const uri of [path+'/item','/home']){
     const tx=await inspect(other,text,undefined,request(uri,host));
     const after=tx.flow.after;
     const route=prefix+(group==='host'||uri.startsWith(path)?'shop':'main');
     assert.equal(after.publication.status,'MATCHED_ENDPOINT',id);
     assert.deepEqual([after.outcome,after.pool,after.waf.candidate_pool],['POOL',route,route],id);
     assert.deepEqual([after.waf.policy,after.waf.blocking],[prefix+'guard',true],id);
     assert.deepEqual([after.publication.response_verified,after.publication.traffic_verified,
      after.waf.enforcement_verified,tx.native_verified],[false,false,false,false],id);
     assert.equal(tx.flow.review,true,id);
     assert.equal(tx.change_report.decision,'BLOCK',id);
    }
    const unmatched=await inspect(other,text,undefined,request(path,'absent.example.invalid'));
    assert.equal(unmatched.flow.after.publication.status,'HOST_UNLISTED',id);
    assert.equal(unmatched.flow.after.outcome,'UNRESOLVED_POLICY',id);
    assert.equal(unmatched.change_report.decision,'BLOCK',id);
   }
  }
 });
}
