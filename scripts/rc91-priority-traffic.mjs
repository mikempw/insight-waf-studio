// Audit the archived service samples separately from today's configuration checks.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import history from '../public/rc91-priority-history.mjs';
import {priorityReplay} from '../public/rc91-priority-evidence.mjs';
import {editInspector} from './rc91-edit-replay.mjs';

export async function auditTraffic(native=false){
 const raw=readFileSync('test/rc49-traffic.json','utf8').replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(raw).digest('hex'),'5f02227d144478dd31a109ac45f8108230bcf00260820179cdd36fe9643997e6');
 assert.deepEqual(history,JSON.parse(raw));
 const {inspect}=editInspector(native);
 const results=[];
 for(const scenario of ['normal','fault']){
  const {base,change,rollback,request,observations}=await priorityReplay(scenario);
  const {flow,...rest}=await inspect(base,change,rollback,JSON.stringify({...request,observations}));
  const {flow:without,...plain}=await inspect(base,change,rollback,JSON.stringify(request));
  const {observations:compared,...path}=flow;
  assert.deepEqual(path,{...without,review:true});
  assert.deepEqual(rest,plain);
  assert.equal(rest.status,'PASS');
  assert.equal(rest.rollback_gate.verified,true);
  const o=compared;
  for(const field of ['traffic_verified','native_verified','committed_recovery','deployment_enabled'])
   assert.equal(o[field],false);
  const summary={scenario};
  for(const [phase,key,expected] of [['before','BEFORE','A'],['after','CHANGED','B'],['rollback','REVERTED','A']]){
   const samples=history[results.length].samples[key],p=o[phase];
   assert.equal(p.status,'STABLE');
   assert.equal(p.all_matched,phase!=='before');
   assert.equal(p.all_2xx,scenario==='normal'||phase==='rollback');
   assert.equal(p.final_2xx,scenario==='normal'||phase!=='after');
   assert.deepEqual(p.expected_members,['/Common/qa_backend_'+expected.toLowerCase()+':8443']);
   assert.deepEqual(p.rounds,samples.map(row=>{
    const matched=Array.from(row).filter(x=>(x==='X'?'B':x)===expected).length;
    const codes=Array.from(row,x=>x==='X'?503:200);
    const http_statuses={};
    for(const code of codes)http_statuses[code]=(http_statuses[code]??0)+1;
    return {samples:row.length,matched,unexpected:row.length-matched,unknown:0,
      success:http_statuses[200]??0,http_statuses};
   }));
   summary[phase]={requests:samples.join('').length,success:p.rounds.reduce((a,r)=>a+r.success,0)};
  }
  results.push(summary);
 }
 return {source:'RC.49',results,committedRecovery:false,deploymentEnabled:false};
}
if(import.meta.main)console.log(await auditTraffic(process.argv.includes('--native')));
