// Independent local comparison of the RC.50 client transcripts with the
// modeled priority path. Never split a single round to manufacture stability.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {editInspector} from './rc91-edit-replay.mjs';
import {priorityEdit,priorityVectors} from '../public/rc91-priority-vectors.mjs';
import {change,undo} from '../test/rc49-service.mjs';
import {priority} from '../test/rc32-live.mjs';

const source=()=>readFileSync('test/rc50-live.json','utf8');
const phaseNames={baseline:'before',changed:'after',restored:'rollback'};
const a='/Common/qa_backend_a:8443',b='/Common/qa_backend_b:8443';

export async function pairedTraffic(native=false,raw=source()){
 const text=raw.replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(text).digest('hex'),'4decc0a5568a43953a13781463646dc45659ed0e449f8fa2412b9c1ac4c39e43');
 const {single,pair}=JSON.parse(text);
 const {base,rollback,request}=priorityEdit();
 assert.equal(rollback,undo+'\n');
 assert.deepEqual(priorityVectors()[2].commands,[...priority.map(c=>c.replace(/ tag 329[01] /,' ')),change,undo]);
 const {inspect}=editInspector(native);
 const rows=[];
 const groups=[['single',single],...pair.map(t=>[t.fault?'follower-fault':'pair',t.devices])];
 for(const [group,devices] of groups){
  for(const {modules,scenario,samples,result} of devices){
   const observations={};
   for(const [key,batch] of Object.entries(samples)){
    assert.match(batch,/^[ABX]{16}$/);
    observations[phaseNames[key]]=[Array.from(batch,c=>({member:c==='A'?a:b,status:c==='X'?503:200}))];
   }
   const uri=scenario==='failure'?'/rc49-health':'/';
   const tx=await inspect(base,change,rollback,JSON.stringify({...request,uri,observations}));
   assert.equal(tx.status,'PASS');
   assert.equal(tx.rollback_gate.verified,true);
   const o=tx.flow.observations;
   assert.equal(o.traffic_verified,false);
   assert.equal(o.committed_recovery,false);
   assert.equal(o.deployment_enabled,false);
   const row={group,modules,scenario,result,requests:0,successful:0,changed:'NO_SAMPLE'};
   for(const phase of Object.values(phaseNames)){
    const r=o[phase];
    if(scenario==='disconnect'&&phase==='after'){
     assert.equal(r,undefined);
     continue;
    }
    const failed=phase==='after'&&scenario==='failure';
    assert.deepEqual(r.expected_members,[phase==='after'?b:a]);
    assert.equal(r.status,'INCOMPLETE');
    assert.equal(r.stable,false);
    assert.deepEqual(r.rounds,[{samples:16,matched:16,unknown:0,unexpected:0,success:failed?0:16,
     http_statuses:failed?{503:16}:{200:16}}]);
    row.requests+=r.rounds[0].samples;
    row.successful+=r.rounds[0].success;
    if(phase==='after')row.changed=failed?'HTTP_503':'HTTP_200';
   }
   rows.push(row);
  }
 }
 return {source:'RC.50',rows,trafficVerified:false,deploymentEnabled:false};
}
if(import.meta.main)console.log(JSON.stringify(await pairedTraffic(process.argv.includes('--native')),null,2));
