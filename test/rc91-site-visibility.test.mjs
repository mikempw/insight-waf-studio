// Appliance records cover only forward validation on the two original
// inventories. Both supplemental module sets and rollback tests are synthetic.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';
import {structuralCandidate} from '../public/rc91-structural-inverse.mjs';

const profiles=['asm,ltm','apm,ltm'];
const inventories=['afm,asm,gtm,ltm','afm,apm,asm,gtm,ltm'];
const sha=text=>createHash('sha256').update(text).digest('hex');
const native=process.platform==='linux'&&process.arch==='x64';
const version='17.5.1.6',build='0.0.25';
const missingRefs={
 edge:[72,73],
 private:[],
 bindings:[2,3,4,6,7,9,11,13,18,19,20,24,25,26,30,31,32]
};

async function services(){
 await prepareFull();
 const rows=[],counts={};
 for(const [part,unresolved] of Object.entries(missingRefs)){
  const receipt=readReceipt(part),list=selectCases('rc88-full-asm-'+part);
  assert.deepEqual(list,selectCases('rc88-full-apm-'+part));
  assert.deepEqual([receipt.part,receipt.version,receipt.build,receipt.status],[part,version,build,'HOLD']);
  assert.deepEqual(receipt.profiles.map(p=>p.modules),profiles);
  assert.deepEqual([receipt.validationOnly,receipt.unchanged,receipt.rollbackVerified,receipt.deploymentEnabled],
   [true,true,false,false]);
  assert.equal(receipt.inputs,sha(JSON.stringify(list.map(c=>sha(c.text)))));
  const held=[];
  counts[part]=0;
  for(const [i,{text:change,sha256:proposalSha256}] of list.entries()){
   const pair=receipt.reports.map(r=>r[i]);
   if(!pair.some(([,result])=>result==='ACCEPTED'))continue;
   const id=part+' #'+i;
   assert.deepEqual(pair,[[0,'ACCEPTED'],[0,'ACCEPTED']],id);
   assert.equal(sha(change),proposalSha256);
   const policies=[...change.matchAll(/^security firewall policy (\S+) /gm)].map(m=>m[1]);
   assert.equal(policies.length,1,id);
   const attachments=[...change.matchAll(/ fw-(?:enforced|staged)-policy (\S+)/g)].map(m=>m[1]);
   assert.ok([1,3].includes(attachments.length),id);
   const missing=attachments.some(name=>name!==policies[0]);
   if(missing)held.push(i);
   else counts[part]++;
   for(const modules of inventories){
    const baselineSha256=sha(modeledBaseline(modules));
    assert.equal(matrixLookup({version,build,modules,baselineSha256,proposalSha256}),null,id);
   }
   rows.push({id,change,proposalSha256,missing,shared:attachments.length===3});
  }
  assert.deepEqual(held,unresolved,part);
 }
 assert.deepEqual(counts,{edge:36,private:27,bindings:5});
 assert.equal(new Set(rows.map(c=>c.proposalSha256)).size,87);
 return rows;
}
const rows=await services();

test('174 archived acceptances retain both original profile holds and the exact dependency findings',async()=>{
 const {inspect}=editInspector(native,'merge');
 for(const {id,change,proposalSha256,missing} of rows)for(const modules of profiles){
  const original=modeledBaseline(modules);
  const ref=matrixLookup({version,build,modules,baselineSha256:sha(original),proposalSha256});
  assert.ok(ref?.exact&&!ref.template&&!ref.rollback&&!ref.eligible,id);
  assert.deepEqual([ref.native,ref.strict],['ACCEPTED','REVIEW'],id);
  const tx=await inspect(original,change);
  assert.deepEqual([tx.status,tx.forward_status,tx.rollback_gate.verified,
   tx.generated_rollback.script,tx.change_report.decision],['REVIEW','REVIEW',false,undefined,'BLOCK'],id);
  const expected=['AFM_ATTACHMENT_REVIEW','DNS_DEPENDENCY','DNS_SCOPE','DNS_SITE_COVERAGE','OPAQUE','ROLLBACK_REQUIRED'];
  if(missing)expected.push('AFM_POLICY_REFERENCE');
  assert.deepEqual([...new Set(tx.findings.map(f=>f.code))].sort(),expected.sort(),id);
  assert.deepEqual([...new Set(ref.warnings)].sort(),expected,id);
 }
});

test('19 accepted files still reference an absent firewall policy on both supplemental inventories',async()=>{
 const {inspect}=editInspector(native,'merge');
 const modules=profiles[0],original=modeledBaseline(modules);
 for(const {id,change,missing} of rows){
  if(!missing)continue;
  const tx=await inspect(original,change);
  const undo=await structuralCandidate({base:original,change,modules,tx});
  assert.ok(undo,id);
  for(const inventory of inventories)for(const supplied of [undefined,undo]){
   const base=modeledBaseline(inventory);
   const held=await inspect(base,change,supplied);
   assert.deepEqual([held.status,held.forward_status,held.rollback_gate.verified,
    held.generated_rollback.script,held.change_report.decision],['REVIEW','REVIEW',false,undefined,'BLOCK'],id);
   assert.ok(held.findings.some(f=>f.code==='AFM_POLICY_REFERENCE'),id);
   assert.equal(await boundMergeRecovery(held,base,change),false,id);
   if(supplied)assert.equal(held.manual_rollback.matches_baseline,true,id);
  }
 }
});

function hazards(tx,id,change){
 assert.deepEqual([tx.status,tx.forward_status,tx.native_verified,tx.rollback_gate.verified,
  tx.coverage.gap_count,tx.change_report.decision],['PASS','PASS',false,true,0,'BLOCK'],id);
 for(const code of ['AFM_ATTACHMENT_REVIEW','DNS_FIREWALL_SITE']){
  const factors=tx.change_report.factors.filter(f=>f.code===code);
  assert.deepEqual(factors.map(f=>f.points),[80],id+' '+code);
  assert.ok(factors[0].reason.trim(),id);
 }
 const reason=code=>tx.change_report.factors.find(f=>f.code===code).reason;
 const afm=reason('AFM_ATTACHMENT_REVIEW'),dns=reason('DNS_FIREWALL_SITE');
 assert.equal(/staged/i.test(afm),change.includes(' fw-staged-policy '),id);
 if(change.includes('ports { 443-53 }'))assert.match(afm,/revers/i,id);
 if(change.includes('0.0.0.0\/0'))assert.match(afm,/every IPv4|all IPv4/i,id);
 if(change.includes('status disabled'))assert.match(afm,/disabled/i,id);
 if(!change.includes('/Common/clientssl '))assert.match(dns,/TLS/i,id);
 else if(change.includes(':8443 ip-protocol'))assert.match(dns,/8443.*443/,id);
 else if(change.includes(':5353 ip-protocol'))assert.match(dns,/5353.*53/,id);
 else if(change.includes('203.0.113.54:53'))assert.match(dns,/different.*address/i,id);
 else assert.match(dns,/failover.*WAF/i,id);
}

// These pinned services declare one named object per line. Full paths in
// their bodies refer to other objects directly, or to a node:port or
// server:service. Check each consumer independently, including shared use.
function dependencies(change,lines){
 const direct=[];
 const declarations=change.trimEnd().split('\n');
 assert.equal(declarations.length,16);
 for(const line of declarations){
  const begin=line.indexOf(' {');
  assert.ok(begin>0);
  const consumer='delete '+line.slice(0,begin);
  assert.ok(lines.includes(consumer),consumer);
  const words=line.slice(begin+2).split(/\s+/).map(s=>s.split(':')[0]);
  for(const command of lines){
   if(words.includes(command.split(' ').at(-1)))direct.push([consumer,command]);
  }
 }
 return direct;
}

for(const supplement of inventories)test(supplement+' · 68 complete services restore the synthetic inventory and keep both traffic hazards',
 {timeout:native?900000:120000},async()=>{
 const base=modeledBaseline(supplement);
 const otherBase=modeledBaseline(inventories.find(modules=>modules!==supplement));
 const {inspect}=editInspector(native,'merge');
 let omissions=0,mistargeted=0,early=0,prerequisites=0;
 for(const {id,change,missing,shared} of rows){
  if(missing)continue;
  const tx=await inspect(base,change);
  hazards(tx,id,change);
  assert.ok(await boundMergeRecovery(tx,base,change),id);
  assert.equal(await boundMergeRecovery(tx,otherBase,change),false,id);
  assert.ok(tx.changes.every(c=>c.action==='create'),id);
  const undo=tx.generated_rollback.script,lines=undo.trimEnd().split('\n');
  assert.deepEqual(lines.toSorted(),tx.changes.map(c=>'delete '+c.object).sort(),id);
  assert.doesNotMatch(undo,/sys provision/);
  const full=await inspect(base,change,undo);
  hazards(full,id,change);
  assert.deepEqual([full.rollback_gate.source,full.manual_rollback.matches_baseline,
   full.manual_rollback.residual_objects],['supplied',true,[]],id);
  assert.deepEqual(full.change_report.factors,tx.change_report.factors,id);

  async function held(other){
   assert.notEqual(other,base,id);
   assert.equal(await boundMergeRecovery(tx,other,change),false,id);
   const result=await inspect(other,change,undo);
   assert.notEqual(result.status,'PASS',id);
   assert.deepEqual([result.rollback_gate.verified,result.change_report.decision],[false,'BLOCK'],id);
  }
  for(const module of ['afm','asm','gtm','ltm']){
   await held(modeledBaseline(supplement.split(',').filter(m=>m!==module).join(',')));
   await held(base.replace('sys provision '+module+' { level nominal }','sys provision '+module+' { level none }'));
   prerequisites+=2;
  }
  // An optional APM marker is accepted only as retained nominal inventory.
  if(supplement.includes('apm')){
   await held(base.replace('sys provision apm { level nominal }','sys provision apm { level none }'));
  }
  await held(base+change.match(/^security firewall policy .*$/m)[0]+'\n');

  async function blocked(commands,why){
   const bad=await inspect(base,change,commands.join('\n'));
   assert.deepEqual([bad.status,bad.manual_rollback.status,bad.manual_rollback.matches_baseline,
    bad.rollback_gate.verified,bad.change_report.decision],['FAIL','FAIL',false,false,'BLOCK'],id+' '+why);
   return bad;
  }
  for(const [i,line] of lines.entries()){
   const omitted=await blocked(lines.toSpliced(i,1),'omitted '+line);
   assert.ok(omitted.manual_rollback.residual_objects.includes(line.slice(7)),id);
   omissions++;
   await blocked(lines.with(i,line+'_missing'),'wrong target '+line);
   mistargeted++;
  }
  const edges=dependencies(change,lines);
  assert.equal(edges.length,shared?16:14,id);
  for(const [consumer,dependency] of edges){
   const to=lines.indexOf(consumer),from=lines.indexOf(dependency);
   assert.ok(from>to,id+' '+dependency+' before '+consumer);
   await blocked(lines.toSpliced(from,1).toSpliced(to,0,dependency),'early '+dependency+' before '+consumer);
   early++;
  }
 }
 assert.deepEqual({omissions,mistargeted,early,prerequisites},{omissions:1088,mistargeted:1088,early:1008,prerequisites:544});
});
