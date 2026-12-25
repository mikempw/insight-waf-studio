// Before and after comparisons over one frozen catalog. Device observations
// are evidence for these exact inputs, never input to the prediction workers.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {editInspector} from './rc91-edit-replay.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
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

// Triage only the fixed archive after paired acceptance and strict replay.
// A queue names the first thing to investigate, never a rule for user input.
const queues=[
 ['credential',/@EPHEMERAL@/,'Resolve the protected directory binding and verify authentication.'],
 ['logout',/customization-group \/Common\/path91_absent\b/,'Supply the referenced logout group and verify the access policy graph.'],
 ['certificate',/cert \/Common\/edge91_absent\.crt\b/,'Confirm the TLS certificate binding on the target.'],
 ['encoding',/encoding nosuchcharset\b/,'Verify policy encoding and inspect the effective WAF policy.'],
 ['dns',/^gtm /m,'Verify DNS provisioning, object references and readback.'],
 ['firewall',/^security firewall /m,'Check AFM rule and policy visibility and attachment.'],
 ['fraud',/^security anti-fraud /m,'Check fraud profile visibility and removal.'],
 ['analytics',/^ltm profile analytics /m,'Check AVR profile visibility and removal.'],
 ['translation',/^ltm lsn-pool /m,'Verify CGNAT visibility, address ownership and removal.'],
 ['subscriber',/^pem policy /m,'Check PEM policy visibility and removal.'],
 ['access',/^apm /m,'Verify APM or URL filtering dependencies on each inventory.'],
 ['security',/^security (dos|log) /m,'Verify profile visibility and removal separately from creation.'],
 ['waf',/^asm policy /m,'Check ASM availability, policy readback and enforcement.'],
 ['prior',/^sys (ntp|url-db download)/m,'Supply original persisted fields and verify their restoration.']
];

const firstUse='Verify the prior entry and recovery of generated state. Resetting defaults may leave a stanza.';
export function assignReview(text,first){
 const matches=queues.filter(([,pattern])=>pattern.test(text)).map(([name])=>name);
 if(first)matches.unshift('firstUse');
 assert.ok(matches.length,'Unclassified accepted review');
 return matches;
}

function reviewWork(native){
 const summary={},rows=[];
 const {inspect}=editInspector(native,'merge');
 const bases=profiles.map(modeledBaseline);
 assert.deepEqual(profiles,['asm,ltm','apm,ltm']);
 return {
  async record(part,index,entry,statuses){
   const {sha256,text}=entry;
   assert.equal(hash(text),sha256);
   const sides=statuses.flatMap((s,i)=>s==='R'?[i]:[]);
   assert.ok(sides.length);
   let first=false;
   // Never turn the protected placeholder into a credential or a device request.
   if(!text.includes('@EPHEMERAL@')){
    for(const side of sides){
     const tx=await inspect(bases[side],text);
     assert.equal(tx.status,'REVIEW');
     assert.equal(tx.rollback_gate.verified,false);
     if(tx.findings.some(f=>f.code==='FIRST_USE_RESIDUE'))first=true;
    }
   }
   const topics=assignReview(text,first),name=topics[0];
   const action=name==='firstUse'?firstUse:queues.find(([key])=>key===name)[2];
   const group=summary[name]??={inputs:0,both:0,asmLtmOnly:0,apmLtmOnly:0,action};
   group.inputs++;
   group[sides.length===2?'both':sides[0]===0?'asmLtmOnly':'apmLtmOnly']++;
   rows.push({part,index,sha256,profiles:sides.map(i=>profiles[i]),topics});
  },
  finish(total,details){
   assert.equal(rows.length,total);
   assert.equal(new Set(rows.map(r=>r.sha256)).size,total);
   return {summary,digest:hash(JSON.stringify(rows)),...(details?{rows}:{})};
  }
 };
}

export async function reviewAudit(native=false,details=false){
 const work=reviewWork(native);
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
   else{
    unique.set(sha256,item);
    if(item.outcome==='A'&&item.after.includes('R')){
     assert.deepEqual(record.reports.map(rows=>rows[j]),[[0,'ACCEPTED'],[0,'ACCEPTED']]);
     await work.record(part,j,entries[j],item.after);
    }
   }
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
 return {acceptedReviews:work.finish(after.accepted,details),revision:start.revision,groups:current.results.length,observations,unique:unique.size,before,after,definitive,
  resolved:before.total-after.total,resolvedObservations,byPart,resultDigest:hash(JSON.stringify(current.results)),changeDigest:hash(JSON.stringify(changes)),
  freshDeviceChecks:0,liveRecoveryVerified:false,deploymentEnabled:false};
}
if(import.meta.main)console.log(JSON.stringify(await reviewAudit(process.argv.includes('--native'),process.argv.includes('--details')),null,2));
