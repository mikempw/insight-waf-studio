// Before and after comparisons over one frozen catalog. Device observations
// are evidence for these exact inputs, never input to the prediction workers.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {selectCases} from '../test/ve-corpus.mjs';
import {supportedParts,predict,profiles,comparePart,readObservation} from './rc91-matrix.mjs';
import {start,compareForecasts} from './rc91-review-baseline.mjs';

const hash=text=>createHash('sha256').update(text).digest('hex');
const categories={A:'accepted',R:'refused',W:'warnings'};
function tally(unique,side){
 const counts={accepted:0,refused:0,warnings:0};
 for(const item of unique.values())if(item[side].includes('R'))counts[categories[item.outcome]]++;
 return {...counts,total:counts.accepted+counts.refused+counts.warnings};
}

export async function reviewAudit(native=false){
 const current=await predict(supportedParts,native);
 assert.deepEqual(current.profiles,profiles);
 const unique=new Map(),changes=[],byPart={};
 let observations=0,resolvedObservations=0;
 for(const [i,active] of current.results.entries()){
  const before=start.results[i],part=active.part;
  const entries=selectCases('rc88-full-asm-'+part);
  const record=await readObservation(part);
  const transitions=compareForecasts(before,active,record);
  for(const plan of [before,active]){
   const {unknown,disagreements,strictConflicts}=comparePart(plan,record);
   assert.deepEqual([unknown,disagreements,strictConflicts],[[],[],[]]);
  }
  for(const [j,{sha256}] of entries.entries()){
   const item={outcome:active.rows[0].forecast[j],before:before.rows.map(r=>r.strict[j]),after:active.rows.map(r=>r.strict[j])};
   assert.equal(active.rows[1].forecast[j],item.outcome);
   if(unique.has(sha256))assert.deepEqual(item,unique.get(sha256));
   else unique.set(sha256,item);
   observations+=profiles.length;
  }
  if(transitions.length)byPart[part]=transitions.length;
  for(const [index,side] of transitions){
   changes.push([part,index,side,entries[index].sha256,record.reports[side][index]]);
   resolvedObservations++;
  }
 }
 const before=tally(unique,'before'),after=tally(unique,'after');
 const definitive={blocked:0,passed:0};
 for(const {outcome,after:statuses} of unique.values()){
  if(outcome==='R'){
   assert.deepEqual(statuses,['F','F']);
   definitive.blocked++;
  }else if(outcome==='W'){
   assert.deepEqual(statuses,['R','R']);
  }else{
   assert.equal(outcome,'A');
   assert.ok(statuses.every(s=>s==='P'||s==='R'));
   if(statuses.every(s=>s==='P'))definitive.passed++;
  }
 }
 assert.equal(definitive.blocked+definitive.passed+after.total,unique.size);
 assert.equal(observations,17882);
 assert.equal(unique.size,8880);
 assert.deepEqual(before,{accepted:2490,refused:2474,warnings:26,total:4990});
 return {revision:start.revision,groups:current.results.length,observations,unique:unique.size,before,after,definitive,
  resolved:before.total-after.total,resolvedObservations,byPart,resultDigest:hash(JSON.stringify(current.results)),changeDigest:hash(JSON.stringify(changes)),
  freshDeviceChecks:0,liveRecoveryVerified:false,deploymentEnabled:false};
}
if(import.meta.main)console.log(JSON.stringify(await reviewAudit(process.argv.includes('--native')),null,2));
