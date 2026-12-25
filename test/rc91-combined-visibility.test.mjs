// Paired receipts cover the forward proposals only on the original two
// inventories. The supplemental inventories and all inverses are offline.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
const version='17.5.1.6',build='0.0.25';
const native=process.platform==='linux'&&process.arch==='x64';
const profiles=['asm,ltm','apm,ltm'];
const stackRows=[12,14,20,22,28,30,44,46,52,54,60,62];
const selected={
 stacks:stackRows,transport:stackRows,constraints:[10],
 contexts:[42,47,49,54,70,75,77,82,98,103,105,110,154,159,161,166,182,187,189,194,210,215,217,222],
 explicit:[4,6,8,10,12,14,20,22,24,26,28,30]
};

async function catalog(){
 await prepareFull();
 const cases=[],counts={};
 for(const [part,indices] of Object.entries(selected)){
  const list=selectCases('rc88-full-asm-'+part),r=readReceipt(part);
  assert.deepEqual(list,selectCases('rc88-full-apm-'+part));
  assert.deepEqual([r.part,r.version,r.build,r.status],[part,version,build,'HOLD']);
  assert.deepEqual(r.profiles.map(p=>p.modules),profiles);
  assert.deepEqual([r.validationOnly,r.unchanged,r.rollbackVerified,r.deploymentEnabled],[true,true,false,false]);
  assert.equal(r.inputs,sha(JSON.stringify(list.map(c=>sha(c.text)))));
  for(const i of indices){
   const {text:change,sha256}=list[i],id=part+' #'+i;
   assert.equal(sha(change),sha256,id);
   assert.deepEqual(r.reports.map(side=>side[i]),[[0,'ACCEPTED'],[0,'ACCEPTED']],id);
   assert.match(change,/^apm policy access-policy \S+ \{ type access-policy \}$/m);
   const afm=/^security firewall policy /m.test(change),gtm=/^gtm wideip a /m.test(change);
   assert.ok(afm||gtm);
   assert.equal(afm,change.includes(' fw-enforced-policy '));
   assert.equal(gtm,/^gtm pool a /m.test(change));
   const waf=change.includes('/Common/websecurity ');
   if(!waf)assert.doesNotMatch(change,/^asm policy /m);
   const modules=[...(afm?['afm']:[]),'apm','asm',...(gtm?['gtm']:[]),'ltm'].join(',');
   counts[modules]=(counts[modules]??0)+1;
   cases.push({id,change,afm,gtm,waf,modules,proposalSha256:sha256});
  }
 }
 assert.equal(new Set(cases.map(c=>c.proposalSha256)).size,61);
 assert.equal(cases.filter(c=>c.waf).length,43);
 assert.equal(cases.filter(c=>/^asm policy /m.test(c.change)).length,31);
 assert.deepEqual(counts,{'afm,apm,asm,ltm':20,'apm,asm,gtm,ltm':20,'afm,apm,asm,gtm,ltm':21});
 return cases;
}
const cases=await catalog();

test('all 122 accepted appliance observations keep their original strict and rollback holds',async()=>{
 const {inspect}=editInspector(native,'merge');
 for(const {id,change,proposalSha256,afm,gtm} of cases)for(const modules of profiles){
  const base=modeledBaseline(modules);
  const ref=matrixLookup({version,build,modules,baselineSha256:sha(base),proposalSha256});
  assert.ok(ref?.exact&&!ref.template&&!ref.eligible&&!ref.rollback,id);
  assert.deepEqual([ref.native,ref.strict],['ACCEPTED','REVIEW'],id);
  const tx=await inspect(base,change);
  assert.deepEqual([tx.status,tx.forward_status,tx.rollback_gate.verified,
   tx.change_report.decision,tx.generated_rollback.script],['REVIEW','REVIEW',false,'BLOCK',undefined],id);
  const codes=['ACCESS_PROFILE_REVIEW','ROLLBACK_REQUIRED'];
  if(modules==='asm,ltm')codes.push('APM_BASELINE');
  if(modules==='asm,ltm'||afm)codes.push('OPAQUE');
  if(afm)codes.push('AFM_ATTACHMENT_REVIEW');
  if(gtm)codes.push('DNS_SCOPE');
  assert.deepEqual([...new Set(tx.findings.map(f=>f.code))].sort(),codes.sort(),id);
  assert.deepEqual([...new Set(ref.warnings)].sort(),codes,id);
 }
});

function operationalHold(tx,id,afm,gtm){
 assert.deepEqual([tx.status,tx.forward_status,tx.rollback_gate.verified,tx.native_verified,
  tx.change_report.decision,tx.coverage.gap_count],['PASS','PASS',true,false,'BLOCK',0],id);
 for(const reason of ['ACCESS_PROFILE_REVIEW','ACCESS_DEPENDENCIES']){
  assert.deepEqual(tx.change_report.factors.filter(f=>f.code===reason).map(f=>f.points),[80],id+' '+reason);
 }
 const risk=code=>tx.change_report.factors.find(f=>f.code===code).reason;
 assert.match(risk('ACCESS_PROFILE_REVIEW'),/no configured decision path/i,id);
 const dependencies=risk('ACCESS_DEPENDENCIES');
 assert.equal(/firewall/i.test(dependencies),afm,id);
 assert.equal(/DNS/i.test(dependencies),gtm,id);
}

const dependencies=[
 ['ltm virtual','apm profile access'],['apm profile access','apm policy access-policy'],
 ['ltm virtual','security firewall policy'],['gtm wideip a','gtm pool a'],
 ['ltm virtual','ltm policy'],['ltm policy','asm policy'],
 ['ltm virtual','net vlan'],['ltm virtual','ltm profile server-ssl'],
 ['ltm virtual','ltm pool'],['ltm pool','ltm node']
];

// Twelve of the 43 Web Security listeners have no explicit ASM policy.
// They still require ASM in this separate model.
for(const includeAsm of [true,false])test(
 includeAsm?'61 services on three synthetic inventories restore objects with both service blocks':
 'only the 18 services without Web Security restore without ASM, retaining both service blocks',
 {timeout:native?600000:60000},async()=>{
 const {inspect}=editInspector(native,'merge');
 let passed=0,omissions=0,mistargeted=0,early=0,missing=0;
 for(const {id,modules:complete,change,proposalSha256,afm,gtm,waf} of cases){
  const modules=includeAsm?complete:complete.replace('asm,','');
  const base=modeledBaseline(modules);
  assert.equal(matrixLookup({version,build,modules,baselineSha256:sha(base),proposalSha256}),null,id);
  const tx=await inspect(base,change);
  if(!includeAsm&&waf){
   assert.notEqual(tx.status,'PASS',id);
   assert.deepEqual([tx.rollback_gate.verified,tx.change_report.decision],[false,'BLOCK'],id);
   continue;
  }
  passed++;
  operationalHold(tx,id,afm,gtm);
  assert.ok(await boundMergeRecovery(tx,base,change),id);
  assert.ok(tx.changes.every(c=>c.action==='create'),id);
  const undo=tx.generated_rollback.script,lines=undo.trimEnd().split('\n');
  assert.deepEqual(lines.toSorted(),tx.changes.map(c=>'delete '+c.object).sort(),id);
  assert.doesNotMatch(undo,/sys provision/);
  const supplied=await inspect(base,change,undo);
  operationalHold(supplied,id,afm,gtm);
  assert.deepEqual([supplied.rollback_gate.source,supplied.manual_rollback.matches_baseline,
   supplied.manual_rollback.residual_objects],['supplied',true,[]],id);
  assert.deepEqual(supplied.change_report.factors,tx.change_report.factors,id);
  async function unsupported(other){
   assert.notEqual(other,base);
   assert.equal(await boundMergeRecovery(tx,other,change),false,id);
   const held=await inspect(other,change,undo);
   assert.notEqual(held.status,'PASS',id);
   assert.deepEqual([held.rollback_gate.verified,held.change_report.decision],[false,'BLOCK'],id);
  }
  const policy=change.match(/^apm policy access-policy .*$/m)[0];
  await unsupported(base+policy+'\n');
  for(const absent of [...(afm?['afm']:[]),...(gtm?['gtm']:[])]){
   await unsupported(modeledBaseline(modules.split(',').filter(m=>m!==absent).join(',')));
   await unsupported(base.replace('sys provision '+absent+' { level nominal }',
    'sys provision '+absent+' { level none }'));
   missing++;
  }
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
  for(const [consumer,dependency] of dependencies){
   const index=kind=>lines.findIndex(line=>line.startsWith('delete '+kind+' '));
   const from=index(dependency);
   if(from===-1)continue;
   assert.ok(index(consumer)>=0&&index(consumer)<from,id+' '+dependency);
   await blocked([lines[from],...lines.toSpliced(from,1)],'early '+dependency);
   early++;
  }
 }
 assert.deepEqual({passed,omissions,mistargeted,early,missing},includeAsm?
  {passed:61,omissions:643,mistargeted:643,early:480,missing:82}:
  {passed:18,omissions:171,mistargeted:171,early:123,missing:24});
});
