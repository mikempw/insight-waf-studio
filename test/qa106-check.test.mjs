import test from 'node:test';
import assert from 'node:assert/strict';
import {validate106} from './qa106-check.mjs';
import {requiredBatches} from './scope106.mjs';

// Synthetic shape tests only. No VM contact and no new deployment evidence.
function synthetic(){
 const batches=requiredBatches();
 const rows=[];
 for(const platform of ['win32','linux','docker'])for(const modules of ['asm,ltm','apm,ltm']){
  const batch=(group,index=0)=>{
   const {digest}=batches.find(b=>b.platform===platform&&b.modules===modules&&b.group===group&&b.index===index);
   const history=['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED'];
   if(group==='service'&&index<2)history.splice(3,0,'COVERED','RETAINED');
   const samples=Array(4).fill(group==='interface'?'MANAGEMENT':'A'.repeat(16));
   if(group==='priority')samples[2]='B'.repeat(16);
   return {group,index,digest,replayRejected:true,history,samples};
  };
  const base={platform,modules,version:'17.5.1.6',build:'0.0.25',result:'OBSERVED',status:'OBSERVED',
   cleanup:true,productionApproved:false};
  rows.push({...base,wave:'core',batches:[batch('service'),batch('service',1),batch('service',2)]});
  rows.push({...base,wave:'edges',batches:[batch('interface'),batch('ssl'),batch('network'),batch('priority')]});
 }
 return rows;
}

test('stage 1 requires both waves for both profiles on each package',()=>{
 const results=synthetic();
 assert.equal(results.flatMap(r=>r.batches).length,42);
 assert.equal(validate106(results),true);
 assert.equal(validate106(results.reverse()),true);
 for(const value of [null,{},[],results.slice(1),[...results,results[0]],Array(12)])
  assert.equal(validate106(value),false);
 for(const [i,row] of results.entries()){
  const duplicate=results.with(i,results[(i+2)%results.length]);
  assert.equal(validate106(duplicate),false);
  for(const field of Object.keys(row)){
   const missing={...row};
   delete missing[field];
   assert.equal(validate106(results.with(i,missing)),false,field);
  }
 }
});

test('stage 1 refuses changed proposals, incomplete stack transitions and wrong traffic',()=>{
 for(const mutate of [
  (a,b,rows)=>{rows[0].platform='darwin'},(a,b,rows)=>{rows[1].modules='ltm'},
  (a,b,rows)=>{rows[0].build='0.0.26'},(a,b,rows)=>{rows[1].status='SYNTHETIC'},
  (a,b,rows)=>{rows[0].cleanup=false},(a,b,rows)=>{rows[1].productionApproved=true},
  a=>a.reverse(),a=>a.pop(),a=>{a[2]=a[0]},a=>{a[0].index=1},
  a=>{a[0].digest=a[1].digest},a=>{a[0].replayRejected=false},
  a=>a[0].history.splice(3,2),a=>a[1].history.reverse(),a=>a[2].history.pop(),
  (a,b)=>b[1].samples.pop(),(a,b)=>{b[2].samples[1]='A'.repeat(15)},
  (a,b)=>{b[0].samples[0]='A'.repeat(16)},(a,b)=>{b[3].samples[2]='A'.repeat(16)},
  (a,b)=>{b[3].samples[3]='B'.repeat(16)},(a,b)=>{b[3].extra=true}
 ]){
  const runs=synthetic();
  mutate(runs[0].batches,runs[1].batches,runs);
  assert.equal(validate106(runs),false,mutate.toString());
 }
});
