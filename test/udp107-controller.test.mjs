// Synthetic controller checks. The enabled path uses only the checked-in
// appliance evidence. No fixture or caller can substitute a receipt.
import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {DatabaseSync} from 'node:sqlite';
import {hash} from '../lib/live-verify.mjs';
import {pairedUdp107,udp107 as selection,ve107Form,ve107Command} from '../public/ve-scope107.mjs';
import {udp107} from '../lib/udp107-inventory.mjs';
import {udpRow107,udpMissing,qualifiedUdp,udpTrialScope} from '../lib/udp107-qualification.mjs';
import {udpLifecycleFixture} from './udp107-lifecycle.mjs';
import {matchesUdpReceipts} from './udp107-receipt.mjs';
import {listenerVectors} from './listener107-survey.mjs';
import {compileProposal,qualifyTransaction,inverseLines} from '../lib/verified-plan.mjs';
import {requireExtendedQualification} from '../lib/extended-qualification.mjs';
import {callPlan,readback} from '../lib/plan-mcp.mjs';
import {planJournal} from '../lib/plan-journal.mjs';
import {pairedRows,pairedState} from '../lib/paired107.mjs';
import {pairedUdpGroup107,pairedFiles107,pairedAttachmentGroup107,pairedGroups107} from '../scripts/paired-groups107.mjs';

const {change,undo}=udp107;
const marker=(held,profile='gtm,ltm')=>'STUDIO107 udp '+profile+' '+(held?'PRESENT':'ABSENT')+' COMPLETE\n';
const actor=hash('synthetic actor'),target=hash('synthetic target');
const proposal={kind:'wizard-v1',format:2,actor,target,change,undo};
function controller(){
 const db=new DatabaseSync(':memory:'),journal=planJournal(db);
 const host={db,target,actor,confirm:async()=>{},get guest(){assert.fail('unexpected transport')},
  probe:()=>assert.fail('unexpected probe')};
 return {db,journal,host};
}
test('only the exact UDP proposal may use the isolated VLAN scope',()=>{
 assert.deepEqual(selection,{change,undo});
 assert.equal(udpTrialScope,udpLifecycleFixture());
 const wizard=listenerVectors().find(v=>v.id==='wizard');
 assert.deepEqual(wizard.commands,[udp107.vlan+' tag 71',change]);
 assert.deepEqual(wizard.undo,[undo,udp107.unvlan]);
 const rows=compileProposal(change);
 assert.deepEqual(rows,[udpRow107]);
 assert.deepEqual(inverseLines(rows,undo),[undo]);
 for(const other of [undo+'\n'+udp107.unvlan,udp107.unvlan,undo+'\n',undo.replace('udp','tcp')])
  assert.throws(()=>inverseLines(rows,other));
 for(const other of [change.replace('192.0.2.53','192.0.2.54'),change.replace('ip-protocol udp','ip-protocol tcp'),
  change.replace('/Common/studio_client','/Common/other'),change.replace('port 53','port 5353'),
  change+'\n'+change,change+'\n'+undo,wizard.commands.join('\n'),listenerVectors().at(-1).commands.join('\n')]){
  assert.equal(pairedRows(other.split('\n')),null);
  assert.throws(()=>compileProposal(other));
 }
 for(const present of [true,false]){
  assert.equal(pairedState(rows,marker(present),present),true);
  for(const wrong of ['ltm','gtm','gtm,lc,ltm','ltm,gtm','apm,ltm','asm,gtm,ltm'])
   assert.throws(()=>pairedState(rows,marker(present,wrong),present));
 }
 assert.doesNotThrow(()=>readback(rows,marker(true),undo));
 assert.throws(()=>readback(rows,marker(false),undo));
 assert.throws(()=>qualifiedUdp([{...rows[0],value:'/Common/other'}],[undo]));
 assert.throws(()=>qualifiedUdp(rows,[undo,udp107.unvlan]));
});

test('the isolated UDP group never borrows the prior command, file or attachment qualification',async()=>{
 assert.equal(pairedGroups107().verified,true);
 assert.equal(pairedFiles107().verified,true);
 assert.equal(pairedAttachmentGroup107().verified,true);
 const group=pairedUdpGroup107();
 const rows=compileProposal(change);
 if(pairedUdp107){
  const record=JSON.parse(readFileSync(new URL('../evidence/udp-107-live.json',import.meta.url)));
  assert.equal(matchesUdpReceipts(record),true);
  assert.ok(record.trials.every(row=>row.result.missingDnsProfile===udpMissing&&row.result.scope===udpTrialScope));
  assert.equal(group.status,'VERIFIED');
  assert.equal(group.rowCount,1);
  assert.equal(requireExtendedQualification(rows),true);
  const plan=await qualifyTransaction(marker(false),change);
  assert.equal(plan.undo,undo);
  assert.equal(plan.udpScope,udpTrialScope);
  assert.equal(plan.decision,'REVIEW');
  assert.equal(ve107Command(change),ve107Form('gtm','DNS listener'));
  return;
 }
 assert.equal(group.status,'DISABLED');
 assert.equal(group.rowCount,0);
 assert.equal(ve107Form('gtm','DNS listener'),null);
 assert.throws(()=>qualifiedUdp(rows,[undo]),/UDP_UNQUALIFIED/);
 assert.throws(()=>requireExtendedQualification(rows),/EXTENDED_UNQUALIFIED/);
 await assert.rejects(qualifyTransaction(marker(false),change),/UDP_UNQUALIFIED/);
 const {db,journal,host}=controller();
 try{
  await assert.rejects(callPlan('review',{change},host),/UDP_UNQUALIFIED/);
  const receipt=journal.issue(proposal);
  await assert.rejects(callPlan('deploy',{receipt},host),/UDP_UNQUALIFIED/);
  assert.equal(journal.read(receipt).stage,'REVIEWED');
 }finally{db.close()}
});

test('stale plans and stacking cannot authorize changes around a retained UDP listener',async()=>{
 const other={...proposal,change:'create gtm datacenter /Common/other description Example'};
 for(const [active,next] of [[proposal,other],[other,proposal],[proposal,proposal]]){
  const {db,journal,host}=controller();
  try{
   const receipt=journal.issue(active);
   journal.move(receipt,'REVIEWED','DISPATCHING');
   journal.move(receipt,'DISPATCHING','RETAINED');
   assert.throws(()=>journal.issue(next),/PENDING/);
   if(active===proposal)await assert.rejects(callPlan('rollback',{receipt},host),/UDP_SCOPE/);
   assert.equal(journal.read(receipt).stage,'RETAINED');
  }finally{db.close()}
 }
});
