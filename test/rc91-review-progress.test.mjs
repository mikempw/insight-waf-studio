import test from 'node:test';
import assert from 'node:assert/strict';
import {pairedHold} from '../public/rc91-held.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {selectCases} from './ve-corpus.mjs';
import {moduleAudit,moduleCsv,mapCandidates} from '../scripts/rc91-provision-audit.mjs';
import {crossCheck,readbackGaps,declaredFamilies,reviewCsv} from '../scripts/rc91-review-readback.mjs';
import {reviewAudit,assignReview} from '../scripts/rc91-review-progress.mjs';
import {start,readReceipt,compareForecasts} from '../scripts/rc91-review-baseline.mjs';


test('triage preserves overlap and stops on an unknown review',()=>{
 const kinds={'gtm pool a':'HIDDEN','gtm wideip a':'UNKNOWN'};
 assert.deepEqual(readbackGaps('gtm pool aaaa /Common/v6 { }\ngtm wideip a /Common/a { }',
  ['asm,ltm'],[{modules:'asm,ltm',namespaces:kinds},{modules:'apm,ltm',namespaces:kinds}]),
  [{modules:'asm,ltm',hidden:[],unknown:['gtm wideip a']}]);
 assert.deepEqual(assignReview('gtm pool a /Common/example { }\nsecurity firewall policy /Common/test { }\n',true),
  ['firstUse','dns','firewall']);
 assert.deepEqual(assignReview('apm aaa ldap /Common/qa { password @EPHEMERAL@ }',false),['credential','access']);
 assert.throws(()=>assignReview('ltm pool /Common/unclassified { }',false),assert.AssertionError);
});

test('RC.91 review progress requires the same paired rejection receipts',()=>{
 const before=start.results.find(row=>row.part==='controls');
 const current=structuredClone(before);
 for(const row of current.rows)row.strict='F'+row.strict.slice(1);
 assert.deepEqual(compareForecasts(before,current),[[0,0],[0,1]]);
 for(const side of [0,1]){
  for(const outcome of [[0,'ACCEPTED'],[1,'SYNTAX_ERROR'],[0,'WARNING'],null]){
   const receipt=readReceipt('controls');
   receipt.reports[side][0]=outcome;
   assert.throws(()=>compareForecasts(before,current,receipt),assert.AssertionError);
  }
  for(const [key,value] of [['strict','P'],['forecast','A']]){
   const invalid=structuredClone(current);
   invalid.rows[side][key]=value+invalid.rows[side][key].slice(1);
   assert.throws(()=>compareForecasts(before,invalid),assert.AssertionError);
  }
 }
 assert.throws(()=>readReceipt('absent'),assert.AssertionError);
 assert.throws(()=>compareForecasts(before,{...current,inputs:'different'}),assert.AssertionError);
});

test('RC.91 replay requires paired evidence for both accepted and refused changes on the frozen inputs',async()=>{
 const report=await reviewAudit(false,true);
 const {summary,digest,rows}=report.acceptedReviews;
 assert.equal(digest,'f405d07302bb1ec4d780de39646f3c0956750a3531db3537af0d7b0930c8c399');
 assert.equal(rows.length,1973);
 const observation=await crossCheck(report,true);
 assert.deepEqual(observation.summary,{bothHidden:1371,asmOnlyHidden:296,apmOnlyHidden:0,
  noHiddenDeclaration:306,monitorWarnings:19,accessWarnings:7});
 assert.equal(observation.reviewed,1999);
 assert.equal(observation.freshDeviceChecks,0);
 assert.ok(!('pairedVisibility' in observation));
 assert.equal(observation.deploymentEnabled,false);
 assert.equal(observation.rollbackVerified,false);
 assert.doesNotMatch(JSON.stringify(observation),/\/Common\/|@EPHEMERAL@|password|private.?key/i);
 const expanded=await crossCheck(report,true,true);
 assert.equal(expanded.namedFamilies,55);
 assert.equal(expanded.priorSettings,4);
 assert.deepEqual(expanded.rows.map(r=>r.sha256),observation.rows.map(r=>r.sha256));
 assert.equal(expanded.committedTrials,0);
 assert.deepEqual(expanded.summary,{bothHidden:1548,asmOnlyHidden:185,apmOnlyHidden:196,
  noHiddenDeclaration:44,monitorWarnings:19,accessWarnings:7,unknownDeclaration:0});
 assert.deepEqual(expanded.pairedVisibility,{bothHidden:1549,asmOnlyHidden:191,apmOnlyHidden:196,
  unknownDeclaration:0,noHiddenDeclaration:63});
 assert.equal(Object.values(expanded.pairedVisibility).reduce((a,b)=>a+b,0),expanded.reviewed);
 const readable=expanded.rows.filter(r=>r.bothProfiles.every(g=>!g.hidden.length&&!g.unknown.length));
 assert.equal(readable.length,expanded.pairedVisibility.noHiddenDeclaration);
 assert.equal(readable.filter(r=>r.outcome==='MONITOR_WARNING').length,19);
 assert.ok(!readable.some(r=>r.outcome==='APM_LOG_WARNING'));
 assert.ok(expanded.rows.every(row=>row.bothProfiles.every(side=>side.unknown.length===0)));
 assert.equal(expanded.unresolvedDrift,true);
 assert.equal(expanded.rollbackVerified,false);
 assert.equal(expanded.deploymentEnabled,false);
 const visible=expanded.rows.filter(r=>r.outcome==='ACCEPTED'&&r.gaps.every(g=>!g.hidden.length));
 assert.equal(visible.length,44);
 assert.equal(visible.filter(r=>r.priorSettings.length).length,43);
 assert.deepEqual(visible.filter(r=>!r.priorSettings.length).map(r=>r.declared),[['ltm profile client-ssl']]);
 const simulation=await moduleAudit(expanded);
 assert.equal(simulation.modeledBoth,1322);
 assert.deepEqual(simulation.devices.map(d=>d.modeled),[
  {PASS:1516,REVIEW:482,CREDENTIAL_REQUIRED:1},{PASS:1413,REVIEW:585,CREDENTIAL_REQUIRED:1}
 ]);
 assert.equal(simulation.combinations.length,131);
 assert.equal(simulation.combinations.reduce((a,b)=>a+b.inputs,0),1999);
 assert.equal(simulation.combinations.reduce((a,b)=>a+b.modeledBoth,0),1322);
 assert.ok(simulation.combinations.every(g=>g.modeledBothWithCleanModuleChecks<=g.modeledBoth));
 assert.equal(simulation.rows.filter(row=>row.followups.length===6).length,6);
 assert.equal(simulation.combinations.reduce((a,b)=>a+b.modeledBothWithCleanModuleChecks,0),1316);
 assert.equal(simulation.closed,0);
 assert.equal(simulation.rollbackVerified,false);
 assert.equal(simulation.deploymentEnabled,false);
 assert.ok(simulation.rows.every(row=>row.sides.every(s=>Boolean(s.inverse)===(s.status==='PASS'))));
 let shown=0,declined=0;
 const corpus=new Map();
 for(const [n,{part,index,gaps}] of expanded.rows.entries()){
  if(!corpus.has(part))corpus.set(part,selectCases('rc88-full-asm-'+part));
  const change=corpus.get(part)[index].text;
  for(const {modules} of gaps){
   const pair=await pairedHold({modules,change,base:modeledBaseline(modules),version:'17.5.1.6',build:'0.0.25'});
   if(!pair)continue;
   shown++;
   const {group,provisioning}=simulation.rows[n].sides[modules==='asm,ltm'?0:1];
   assert.deepEqual(pair.provisioning,group?{group,decision:provisioning}:null);
   if(pair.provisioning?.decision==='01071008:3'){
    declined++;
    assert.equal(modules,'apm,ltm');
    const peer=simulation.rows[n].sides[0];
    assert.equal(peer.group,group.split('+').filter(m=>m!=='asm').join('+'));
    assert.equal(peer.provisioning,'VALIDATED_DISCARDED');
   }
  }
 }
 assert.deepEqual([shown,declined],[3559,6]);
 const overlay=moduleCsv(report,expanded,simulation);
 assert.equal(overlay.trimEnd().split('\r\n').length,2000);
 assert.doesNotMatch(overlay,/\/Common\/|@EPHEMERAL@|password|private.?key/i);
 const missing=structuredClone(expanded);
 missing.rows[0].bothProfiles[0].hidden.push('unrecognized');
 assert.throws(()=>mapCandidates(missing));
 const current=await crossCheck(report,true,true,true);
 assert.deepEqual(current.rows,expanded.rows);
 assert.deepEqual(current.pairedVisibility,expanded.pairedVisibility);
 assert.ok(current.observedAt>expanded.observedAt);
 assert.deepEqual(current.restart,{diskGiB:114,configGiB:6,checkpoint:'DRIFT',capacityValidated:false,transactions:0});
 assert.equal(current.rollbackVerified,false);
 assert.equal(current.deploymentEnabled,false);
 const {observations,annotate,maintenanceCsv}=await import('../scripts/rc91-maintenance-review.mjs');
 const recent=observations();
 const annotated=annotate(current,simulation,recent);
 assert.deepEqual(annotated.totals,{unchanged:1973,changed:0,noRequest:26,declined:6,unconfirmed:0});
 assert.equal(annotated.rows.filter(s=>s.includes('01071008:3')).length,6);
 const updated=maintenanceCsv(report,current,simulation,recent);
 assert.equal(updated.trimEnd().split('\r\n').length,2000);
 assert.equal(updated.match(/"114","DRIFT","Unverified","Not submitted"/g).length,1999);
 assert.doesNotMatch(updated,/\/Common\/|@EPHEMERAL@|password|private.?key|\$M\$/i);
 const {recordedRun,compareHeld,exportHeld}=await import('../scripts/rc91-held-results.mjs');
 const repeat=recordedRun();
 const {observed,matched,totals}=compareHeld(current,repeat);
 assert.equal(matched,1999);
 assert.deepEqual(totals,{ACCEPTED:1973,MONITOR_WARNING:19,APM_LOG_WARNING:7});
 const verified=exportHeld(updated,observed);
 assert.equal(verified.match(/"Literal file"/g).length,1998);
 assert.equal(verified.match(/"Generated value in template"/g).length,1);
 const records=verified.trimEnd().split('\r\n').slice(1);
 assert.equal(records.length,current.rows.length);
 for(const [i,{part,index,sha256,outcome}] of current.rows.entries()){
  // Synthetic profile columns can also say REVIEW. Bind the strict
  // verdict to the input and the two recorded outcomes on this row.
  assert.ok(records[i].startsWith(`"${part}","${index}","${sha256}","${outcome}","REVIEW",`));
  assert.ok(records[i].endsWith(`,"${outcome}","${outcome}","Matched"`));
 }
 assert.equal(verified.match(/"Unverified","114"/g).length,1999);
 assert.throws(()=>compareHeld({...current,rows:current.rows.toReversed()},repeat));
 assert.throws(()=>compareHeld({...current,rows:current.rows.map((r,i)=>i?r:{...r,sha256:'f'.repeat(64)})},repeat));
 const changedOutcome=structuredClone(repeat);
 changedOutcome.repeat.streams[1]='M'+changedOutcome.repeat.streams[1].slice(1);
 assert.equal(compareHeld(current,changedOutcome).matched,1998);
 const switched=structuredClone(simulation);
 switched.rows[0].sides[0].group='not-a-candidate';
 assert.throws(()=>annotate(current,switched,recent));
 const drift=structuredClone(recent);
 drift.postprovision.reports[1].rows[0][0]='unrecognized';
 assert.throws(()=>annotate(current,simulation,drift));
 const attended=reviewCsv(current,report);
 assert.equal(attended.match(/Both rejected combined create and remove validation \(01020036:3\)/g).length,19);
 assert.equal(attended.match(/default log setting attached/g).length,7);
 assert.match(attended,/Change interval 5, timeout 4 to interval 5, timeout 16/);
 assert.match(attended,/to inherit timing\./);
 assert.match(attended,/to interval 8, timeout 25/);
 assert.equal(current.rows.filter(r=>r.nextCheck).length,26);
 assert.equal(attended.trimEnd().split('\r\n').length,2000);
 assert.equal(attended.match(/"114","DRIFT","Unverified","Not submitted"/g).length,1999);
 await assert.rejects(crossCheck(report,true,false,true));
 const csv=reviewCsv(expanded,report);
 assert.equal(csv.trimEnd().split('\r\n').length,2000);
 assert.doesNotMatch(csv,/\/Common\/|@EPHEMERAL@|password|private.?key/i);
 assert.throws(()=>reviewCsv({...expanded,rows:[{...expanded.rows[0],part:'=1'}],reviewed:1},report));
 assert.throws(()=>declaredFamilies('unexpected declaration /Common/x { }'));
 const altered=structuredClone(report);
 altered.acceptedReviews.rows[0].sha256='0'.repeat(64);
 await assert.rejects(crossCheck(altered),assert.AssertionError);
 assert.equal(rows.filter(r=>r.topics.length>1).length,957);
 assert.deepEqual(Object.fromEntries(Object.entries(summary).map(([name,g])=>{
  assert.equal(g.inputs,g.both+g.asmLtmOnly+g.apmLtmOnly);
  assert.ok(g.action);
  return [name,[g.both,g.asmLtmOnly,g.apmLtmOnly]];
 })),{dns:[595,0,0],firewall:[398,0,0],analytics:[95,0,0],translation:[83,0,0],
  subscriber:[70,0,0],fraud:[109,0,0],firstUse:[156,0,0],security:[0,0,51],
  access:[108,173,0],credential:[1,0,0],logout:[3,0,0],prior:[4,0,0],
  certificate:[1,0,0],encoding:[1,0,0],waf:[0,0,125]});
 assert.equal(rows.filter(r=>r.profiles.length===2).length,1624);
 for(const row of rows){
  assert.deepEqual(Object.keys(row),['part','index','sha256','profiles','topics']);
  assert.match(row.sha256,/^[a-f0-9]{64}$/);
  assert.ok(row.topics.every(k=>Object.hasOwn(summary,k)));
 }
 assert.doesNotMatch(JSON.stringify(rows),/\/Common\/|@EPHEMERAL@|password|private.?key/i);
 assert.deepEqual([report.groups,report.unique,report.observations],[96,8880,17882]);
 assert.deepEqual(report.before,{accepted:2490,refused:2474,warnings:26,total:4990});
 assert.deepEqual(report.after,{accepted:1973,refused:0,warnings:26,total:1999});
 assert.deepEqual(report.definitive,{blocked:4141,passed:2740});
 assert.deepEqual([report.resolved,report.resolvedObservations],[2991,6308]);
 assert.equal(report.resultDigest,'26d81c785a4511c42e526bb769ba76558dfc3e74f766021c7dcb3e87a7fd07ea');
 assert.equal(report.changeDigest,'eef2cfc3510b5f04af231ae1c731b2b815560fa28c5e8414b89f13495c087a2e');
 assert.deepEqual([report.freshDeviceChecks,report.liveRecoveryVerified,report.deploymentEnabled],[0,false,false]);
});
