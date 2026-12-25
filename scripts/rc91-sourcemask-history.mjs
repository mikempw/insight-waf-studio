import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {affinityIndex} from './rc91-affinity-index.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {sourcemoreExamples} from '../public/rc91-sourcemore-examples.mjs';
import {editInspector} from './rc91-edit-replay.mjs';

// The archive only gives counters by source, with no IP-to-row mapping.
// Try every injection into the four remaining usable addresses of the
// earlier /29 after excluding the self IP and VIP. No IP is attributed
// to an observed client. This tests the stable single-member hypothesis.
function* assignments(values,n){
 if(!n){ yield [];return; }
 for(const value of values)
  for(const tail of assignments(values.filter(x=>x!==value),n-1))yield [value,...tail];
}
export function compareCounts(sample,groups){
 assert.equal(groups.length,4);
 assert.ok(groups.every(g=>typeof g==='string'&&g.length>0));
 assert.ok([2,4].includes(sample.sources.length));
 const result={arrangements:0,consistent:0,distinctGroups:new Set(groups).size};
 const origins=sample.sources.map(([a,b])=>{
  assert.ok([a,b].every(n=>Number.isSafeInteger(n)&&n>=0)&&a+b===12);
  return a&&b?null:a?'a':'b';
 });
 for(const order of assignments([0,1,2,3],origins.length)){
  result.arrangements++;
  const selected=new Map();
  if(origins.every((origin,i)=>{
   const group=groups[order[i]];
   if(!origin||selected.has(group)&&selected.get(group)!==origin)return false;
   selected.set(group,origin);
   return true;
  }))result.consistent++;
 }
 return result;
}
export async function compareSourceHistory(native=false){
 const {index}=affinityIndex(readFileSync('test/rc91-ve-affinity.json','utf8'));
 const {source,fast}=index.history;
 for(const row of [source,fast])assert.equal(index.rows[row.forwardSha256][2],'A');
 const {inspect}=editInspector(native,'merge'),base=modeledBaseline('asm,ltm');
 const comparisons={};
 for(const prefix of [32,31,30,29]){
  const row=sourcemoreExamples().find(r=>r.id==='http-more-prefix'+prefix);
  const groups=[];
  for(const suffix of [2,4,5,6]){
   const client={source:'198.18.77.'+suffix,destination:'198.51.100.101',port:80,protocol:'tcp',hostname:'shop.example.invalid',uri:'/shop'};
   const tx=await inspect(base,row.text,undefined,JSON.stringify(client));
   const group=tx.flow.after.source_group;
   assert.equal(group.status,'GROUPED');
   assert.equal(group.prefix,prefix);
   assert.ok(!group.native_verified&&!group.traffic_verified&&!group.persistence_verified);
   groups.push(group.network);
  }
  comparisons[prefix]={first:compareCounts(source.initial,groups),repeat:compareCounts(source.sample,groups),fastControl:compareCounts(fast.sample,groups)};
 }
 return {comparisons,sourceRequests:source.sample.requests+source.initial.requests,controlRequests:fast.sample.requests,
  repeatRecords:source.sample.records,appliedProfileKnown:false,customMaskTrafficVerified:false,deploymentEnabled:false};
}
if(import.meta.main)console.log(JSON.stringify(await compareSourceHistory(process.argv.includes('--native')),null,2));
