import lab from './rc45-ve.json' with {type:'json'};
import {createHash} from 'node:crypto';
import test from 'node:test';
import assert from 'node:assert/strict';
import {runInNewContext} from 'node:vm';
import {readFileSync} from 'node:fs';
import {forward,reverse} from './rc45-lab.mjs';

const base='sys global-settings { hostname lab.example.invalid }\n';
const worker={TextEncoder,TextDecoder,atob,postMessage:r=>worker.result=r};
runInNewContext(readFileSync(new URL('../public/offline-worker.js',import.meta.url),'utf8'),worker);
async function verify(mode,change,baseline=base){
 worker.result=null;
 await worker.onmessage({data:{mode,base:baseline,network:'',strict:true,change,target:'17.5.1.6'}});
 assert.equal(worker.result.native_verified,false);
 return worker.result;
}
test('VE 17.5.1.6 duplicate node rejection and distinct-address correction',async()=>{
 for(const mode of [1,7]){
  const node=(name,address)=>mode===1?'ltm node /Common/'+name+' { address '+address+' }':
    'create ltm node /Common/'+name+' address '+address;
  const batch=address=>node('rc45_node','192.0.2.81')+'\n'+node('rc45_duplicate',address);
  for(const result of [await verify(mode,batch('192.0.2.81')),
    await verify(mode,node('rc45_duplicate','192.0.2.81'),base+'ltm node /Common/rc45_node { address 192.0.2.81 }\n')]){
   assert.equal(result.status,'FAIL');
   assert.notEqual(result.rollback_gate.verified,true);
   const finding=result.findings.find(f=>f.code==='DUPLICATE_NODE_ADDRESS');
   assert.equal(finding.f5_reference.message_id,'0107176c');
   assert.match(finding.remediation,/Reuse the existing node/);
  }
  const corrected=await verify(mode,batch('192.0.2.82'));
  assert.equal(corrected.status,'PASS');
  assert.equal(corrected.rollback_gate.verified,true);
  assert.equal(corrected.generated_rollback.matches_baseline,true);
 }
});
test('every fixed lab prefix uses the same rollback as the attended VE exercise',async()=>{
 assert.equal(lab.fixtureSHA256,createHash('sha256').update(JSON.stringify([forward,reverse])).digest('hex'));
 assert.equal(lab.runs.length,2);
 for(const run of lab.runs){
  assert.equal(run.result,'OBSERVED');
  assert.equal(run.duplicate,'0107176c');
  assert.equal(run.productionApproved,false);
  assert.deepEqual(run.steps,['CORRECTED','FORWARD','COMBINED','APPLIED','INVERSE','RESTORED']);
 }
 for(let count=1;count<=forward.length;count++){
  const r=await verify(7,forward.slice(0,count).join('\n'));
  assert.equal(r.status,'PASS');
  assert.equal(r.rollback_gate.verified,true);
  assert.equal(r.generated_rollback.script,reverse.slice(-count).join('\n')+'\n');
 }
});
