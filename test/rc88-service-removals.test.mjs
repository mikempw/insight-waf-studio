import assert from 'node:assert/strict';
import test from 'node:test';
import {serviceRemovalAudit,compareRemoval} from '../scripts/rc88-service-removals.mjs';
import {inverseAudit} from '../scripts/rc88-review-inverse.mjs';
import {fixtures} from './rc46-lab.mjs';
import records from './rc46-recovery.json' with {type:'json'};

const report=await serviceRemovalAudit();

test('RC46 live removals correspond to the original 47 held services, with no transcript or strict promotion',()=>{
 assert.equal(report.status,'HOLD');
 assert.deepEqual([report.exactProfileRemovals,report.orderedDeletes,report.possiblePublicationCleanup],[47,228,18]);
 assert.equal(report.cases.filter(c=>c.modules==='asm,gtm,ltm').length,16);
 assert.equal(report.cases.filter(c=>c.modules==='asm,ltm').length,31);
 for(const key of ['freshDeviceEvidence','serviceVerified','rollbackVerified','deploymentEnabled'])assert.equal(report[key],false);
 const groups={};
 for(const r of report.cases){
  assert.equal(r.method,'live');
  assert.ok(r.orderMatched&&!r.transcriptAvailable&&!r.rollbackVerified&&!r.serviceVerified);
  assert.equal(r.strict,'REVIEW');
  const asm=r.deletedObjectFindings.some(f=>f.startsWith('ASM_'));
  assert.equal(r.asmReconciliation,asm?'POSSIBLE_NOT_RECORDED':'NOT_APPLICABLE');
  const group=asm?'asm':r.deletedObjectFindings[0].split('_')[0];
  groups[group]=(groups[group]??0)+1;
 }
 assert.deepEqual(groups,{MONITOR:2,POOL:9,RATE:18,asm:18});
 assert.doesNotMatch(JSON.stringify(report),/delete ltm|\/Common\/|192\.0\.2\.|@EPHEMERAL@/);
});

test('count alone cannot substitute for matching fixture, profile, digest, deletion order and staged status',async()=>{
 const fixture=(await fixtures())[report.cases[0].fixture];
 const {id,undo}=fixture;
 const exact=records.filter(([k])=>k===id);
 const trace=undo.map((command,i)=>({action:'delete',object:command.slice(7),status:'STAGED',step:i+1,line:i+1}));
 const compare=(input,rows,steps)=>compareRemoval(id,input,rows,steps);
 assert.equal(compare(fixture,exact,trace).orderMatched,true);
 for(const wrong of [[],[...exact,...exact],[[id,'transaction',undo.length]],[[id,'live',undo.length+1]],
  [[id.replace('asm,ltm','asm,gtm,ltm'),'live',undo.length]]]){
  assert.throws(()=>compare(fixture,wrong,trace));
 }
 for(const patch of [{modules:'ltm'},{text:fixture.text+'\n'},{undo:undo.toReversed()}])
  assert.throws(()=>compare({...fixture,...patch},exact,trace));
 for(const edit of [t=>t.pop(),t=>t[0].status='FAILED',t=>t[1].object=t[0].object,
  t=>t[0].action='modify',t=>[t[0].object,t[1].object]=[t[1].object,t[0].object]]){
  const copy=structuredClone(trace);
  edit(copy);
  assert.throws(()=>compare(fixture,exact,copy));
 }
});

test('the original command bytes also match the Linux CLI and WASM interruption audit',{
 skip:process.platform!=='linux'||process.arch!=='x64'?'Bundled CLI requires Linux x86_64':false
},async()=>{
 const paired=await inverseAudit();
 for(const r of report.cases){
  const proof=paired.cases[r.case-1];
  assert.equal(proof.outcome,'MODELED_INVERSE');
  assert.deepEqual([proof.modules,proof.baseline,proof.proposal,proof.inverse,proof.omissions],
   [r.modules,r.baselineSha256,r.proposalSha256,r.inverseSha256,r.objects]);
 }
});
