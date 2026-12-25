// The VE receipts cover the original proposals only. The explicit nominal
// inventory and its reduced drafts below are independent offline exercises.
import test from 'node:test';
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {prepareFull,selectCases} from './ve-corpus.mjs';
import {coverageParts} from './rc91-triple-coverage.mjs';
import {readReceipt} from '../scripts/rc91-review-baseline.mjs';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';
import {nominalOmission} from '../public/rc91-component.mjs';
import {boundMergeRecovery} from '../public/rollback-evidence.mjs';

const sha=text=>createHash('sha256').update(text).digest('hex');
const provision='sys provision sslo { level nominal }\n';
const profiles=['asm,ltm','apm,ltm'];
const native=process.platform==='linux'&&process.arch==='x64';
const version='17.5.1.6',build='0.0.25';
// Pin the ordered reduced proposals, inverse bytes, decisions and risk codes
// that already passed without SSLO on worker 80e43416. A retained nominal
// stanza must not permit a different inverse or remove an operational hold.
const reducedPins={
 'asm,ltm':'f56c6d6bdd7122167a199d2eb92a5ea61bf02edfcfa5b54b8cd0ccf72a87a188',
 'apm,ltm':'e5a86983f71070419e589e2d9e59eca8d060944326bcf0caf922e7deb5d2ecc0'
};

async function inputs(){
 await prepareFull();
 const rows=[];
 for(const part of [5,'pairs','triples',...coverageParts]){
  const receipt=readReceipt(part),list=selectCases('rc88-full-asm-'+part);
  assert.deepEqual([receipt.part,receipt.version,receipt.build,receipt.status],[part,version,build,'HOLD']);
  assert.deepEqual(receipt.profiles.map(p=>p.modules),profiles);
  assert.deepEqual([receipt.validationOnly,receipt.unchanged,receipt.rollbackVerified,receipt.deploymentEnabled],
   [true,true,false,false]);
  assert.equal(receipt.inputs,sha(JSON.stringify(list.map(c=>sha(c.text)))));
  for(const [i,{text,sha256}] of list.entries()){
   if(!text.includes(provision)||!receipt.reports.some(r=>r[i][1]==='ACCEPTED'))continue;
   assert.deepEqual(receipt.reports.map(r=>r[i]),[[0,'ACCEPTED'],[0,'ACCEPTED']]);
   assert.equal(sha(text),sha256);
   assert.equal(text.split(provision).length,2);
   const reduced=text.replace(provision,'');
   assert.doesNotMatch(reduced,/provision|sslo/i);
   const line=text.slice(0,text.indexOf(provision)).split('\n').length;
   rows.push({part,i,text,sha256,reduced,line});
  }
 }
 assert.equal(new Set(rows.map(r=>r.sha256)).size,154);
 assert.equal(rows.length,154);
 assert.equal(rows.filter(r=>r.part==='pairs').length,17);
 assert.equal(rows.filter(r=>r.part!==5&&r.part!=='pairs').length,136);
 assert.deepEqual(rows.filter(r=>!r.reduced).map(r=>[r.part,r.i]),[[5,152]]);
 return rows;
}
const rows=await inputs();

// A valid inverse for the smaller change must leave the original held.
// Re-run the actual generated command(s) and a broken version separately.
async function replay(inspect,base,row,nominal,counts,proofs){
 const {reduced,text}=row;
 const tx=await inspect(base,reduced);
 assert.equal(await nominalOmission(base,reduced,tx),null);
 assert.ok(tx.changes.length&&tx.changes.every(c=>c.action==='create'));
 assert.equal(tx.status,tx.forward_status);
 if(tx.status==='REVIEW'){
  counts.review++;
  assert.equal(tx.change_report.decision,'BLOCK');
  assert.equal(tx.rollback_gate.verified,false);
  assert.equal(tx.generated_rollback.script,undefined);
  assert.ok(tx.findings.some(f=>f.code==='ROLLBACK_REQUIRED'));
  return;
 }
 assert.equal(tx.status,'PASS');
 assert.ok(await boundMergeRecovery(tx,base,reduced));
 assert.equal(await boundMergeRecovery(tx,base,text),false);
 const other=nominal?base.slice(0,-provision.length):base+provision;
 assert.equal(await boundMergeRecovery(tx,other,reduced),false);
 counts.modeled++;
 const risk=tx.change_report.decision;
 if(risk==='BLOCK')counts.blocked++;
 else assert.equal(risk,'READY_FOR_REVIEW');
 const undo=tx.generated_rollback.script,lines=undo.trimEnd().split('\n');
 proofs.push([sha(reduced),sha(undo),risk,tx.change_report.factors.map(f=>f.code)]);
 assert.doesNotMatch(undo,/sslo|provision/i);
 assert.deepEqual(lines.toSorted(),tx.changes.map(c=>'delete '+c.object).sort());
 const full=await inspect(base,reduced,undo);
 assert.deepEqual([full.status,full.rollback_gate.source,full.rollback_gate.verified,
  full.manual_rollback.matches_baseline,full.manual_rollback.residual_objects],['PASS','supplied',true,true,[]]);
 assert.equal(full.change_report.decision,risk);
 assert.deepEqual(full.change_report.factors,tx.change_report.factors);
 const bad=lines.length===1?lines[0]+'_missing\n':lines.slice(1).join('\n')+'\n';
 const broken=await inspect(base,reduced,bad);
 assert.deepEqual([broken.status,broken.rollback_gate.verified,broken.manual_rollback.matches_baseline,
  broken.change_report.decision],['FAIL',false,false,'BLOCK']);
 const combined=await inspect(base,text,undo);
 assert.deepEqual([combined.status,combined.rollback_gate.verified,combined.manual_rollback.matches_baseline,
  combined.change_report.decision],[nominal?'REVIEW':'FAIL',false,nominal,'BLOCK']);
 assert.equal(await nominalOmission(base,text,combined),null);
}

for(const modules of profiles){
 test(modules+' · 154 accepted proposals distinguish first use from a redundant nominal setting',
  // Linux runs roughly a thousand native process comparisons per profile.
  // Allow extra startup time on Windows-mounted WSL checkouts.
  {timeout:native?300000:30000},async()=>{
  const {inspect}=editInspector(native,'merge'),original=modeledBaseline(modules);
  const totals=[];
  for(const nominal of [false,true]){
   const base=nominal?original+provision:original;
   const counts={offers:0,modeled:0,blocked:0,review:0},proofs=[];
   for(const row of rows){
    const {text,sha256,reduced,line}=row;
    const receipt=matrixLookup({version,build,modules,baselineSha256:sha(base),proposalSha256:sha256});
    if(nominal)assert.equal(receipt,null);
    else{
     assert.ok(receipt.exact&&!receipt.template&&!receipt.eligible&&!receipt.rollback);
     assert.deepEqual([receipt.native,receipt.strict],['ACCEPTED','REVIEW']);
    }
    if(reduced){
     const smaller=matrixLookup({version,build,modules,baselineSha256:sha(base),proposalSha256:sha(reduced)});
     // No original receipt covers the supplemental inventory. The single
     // ASM-first pair also differs byte-for-byte from its recorded LTM-first pair.
     if(nominal||row.part==='triples'&&row.i===72)assert.equal(smaller,null);
     else assert.ok(smaller?.exact&&!smaller.eligible&&smaller.native==='ACCEPTED');
    }
    const tx=await inspect(base,text);
    assert.equal(tx.status,'REVIEW');
    assert.equal(tx.forward_status,'REVIEW');
    assert.equal(tx.rollback_gate.verified,false);
    assert.equal(tx.findings.some(f=>f.code==='FIRST_USE_RESIDUE'),!nominal);
    assert.deepEqual(tx.changes.filter(c=>c.object==='sys provision sslo').map(c=>[c.action,c.line]),
     [[nominal?'unchanged':'create',line]]);
    const noChange=nominal&&!reduced;
    assert.equal(tx.rollback_gate.status,noChange?'NO_CHANGE':'BLOCKED');
    assert.equal(tx.change_report.decision,noChange?'REVIEW':'BLOCK');
    const draft=await nominalOmission(base,text,tx);
    if(nominal&&reduced){
     assert.deepEqual(tx.sslo_omission,{line,end_line:line,proposal_sha256:sha(reduced)});
     // In particular, asm+ltm+sslo must keep ASM before LTM even though
     // the separate recorded two-family example declares the listener first.
     assert.deepEqual(draft,{text:reduced,proposalSha256:sha(reduced)});
     counts.offers++;
    }else assert.equal(draft,null);
    if(reduced)await replay(inspect,base,row,nominal,counts,proofs);
   }
   assert.equal(sha(JSON.stringify(proofs)),reducedPins[modules]);
   totals.push(counts);
  }
  assert.deepEqual(totals,modules==='asm,ltm'?[
   {offers:0,modeled:55,blocked:10,review:98},
   {offers:153,modeled:55,blocked:10,review:98}
  ]:[
   {offers:0,modeled:53,blocked:32,review:100},
   {offers:153,modeled:53,blocked:32,review:100}
  ]);
 });
}

test('the nominal omission requires the exact baseline, proposal and parser finding',async()=>{
 const {inspect}=editInspector(native,'merge');
 const {text,reduced}=rows.find(r=>r.part==='pairs'&&r.text.startsWith('ltm pool '));
 const original=modeledBaseline('asm,ltm'),base=original+provision;
 const tx=await inspect(base,text);
 assert.equal((await nominalOmission(base,text,tx)).text,reduced);
 for(const altered of [original,base+'\n',base.replace('nominal }\n', 'none }\n')])
  assert.equal(await nominalOmission(altered,text,tx),null);
 for(const proposal of [reduced,provision,text+'\n',provision+text,text.replace('nominal','none')])
  assert.equal(await nominalOmission(base,proposal,tx),null);
 for(const mutate of [
  t=>delete t.sslo_omission,t=>t.sslo_omission.line++,t=>t.sslo_omission.end_line--,
  t=>t.sslo_omission.line=0,t=>t.sslo_omission.end_line=3.5,
  t=>t.sslo_omission.end_line=Number.MAX_SAFE_INTEGER,
  t=>t.sslo_omission.proposal_sha256=sha(text),t=>t.change_report.sha256.baseline=sha(original),
  t=>t.change_report.sha256.proposal=sha(reduced),t=>t.target_version='17.5.1.5',
  t=>t.strict=false,t=>t.status='FAIL',t=>t.mode='transaction',t=>t.native_verified=true,t=>t.applied=true,
  t=>t.change_report.sha256.network=sha(original),t=>t.change_report.sha256.rollback=sha(reduced),
  t=>t.change_report.rollback.gate.verified=true,t=>t.rollback_gate.source='supplied',
  t=>t.findings.push({code:'FIRST_USE_RESIDUE',level:'REVIEW'}),
  t=>t.findings=t.findings.filter(f=>f.code!=='ROLLBACK_REQUIRED'),
  t=>t.change_report.decision='READY_FOR_REVIEW',t=>t.rollback_gate.verified=true,
  t=>t.changes.find(c=>c.object==='sys provision sslo').action='create',
  t=>t.changes.find(c=>c.action==='create').action='update'
 ]){
  const corrupt=structuredClone(tx);
  mutate(corrupt);
  assert.equal(await nominalOmission(base,text,corrupt),null,String(mutate));
 }
 // Even with nominal SSLO, a preexisting companion, a different prior level
 // or a failed proposal cannot authorize a reduced draft.
 for(const [baseline,change] of [
  [base+reduced,text],[base+text.split('\n')[0]+'\n',text],
  [base+'ltm virtual /Common/rc91_web { destination /Common/198.51.100.32:443 }\n',text],
  [original+provision.replace('nominal','none'),text],
  [base,text+'sys provision ltm { level nominal }\n'],
  [base,text+'sys provision gtm { level nominal }\n'],
  [base,text.trimEnd()+' # retain comment\n'],
  [base,text.replace(':443 ',':65536 ')]
 ]){
  const rejected=await inspect(baseline,change);
  if(change.includes(':65536 '))assert.equal(rejected.status,'FAIL');
  assert.equal(await nominalOmission(baseline,change,rejected),null);
 }
});

test('parser-selected whole lines preserve surrounding bytes and declaration order',async()=>{
 const {inspect}=editInspector(native,'merge'),base=modeledBaseline('asm,ltm')+provision;
 const {reduced}=rows.find(r=>r.part==='pairs'&&r.text.startsWith('ltm pool '));
 const [pool,listener]=reduced.trimEnd().split('\n');
 const multiline='sys provision sslo {\r\n  level nominal\r\n}\r\n';
 for(const [before,stanza,after,line,end_line] of [
  [pool+'\r\n',multiline,listener+'\r\n',2,4],
  ['',multiline,reduced,1,3],
  [reduced,provision.trimEnd(),'',3,3]
 ]){
  const change=before+stanza+after,text=before+after;
  const tx=await inspect(base,change);
  assert.deepEqual(tx.sslo_omission,{line,end_line,proposal_sha256:sha(text)});
  assert.deepEqual(await nominalOmission(base,change,tx),{text,proposalSha256:sha(text)});
  assert.equal(tx.rollback_gate.verified,false);
 }
});

test('nominal SSLO does not extend isolated inverses to arbitrary inventories',async()=>{
 const {inspect}=editInspector(native,'merge');
 for(const modules of profiles){
  const base=modeledBaseline(modules)+provision;
  // Application service, device group, admin partition, and (on APM) URL filter.
  for(const i of modules==='asm,ltm'?[81,82,83]:[81,82,83,35]){
   const {reduced}=rows.find(row=>row.part==='pairs'&&row.i===i);
   for(const other of [
    base.replace('lab.example.invalid','different.example.invalid'),
    base.replace(provision,provision.replace('nominal','none')),
    base.replace('sys provision ltm { level nominal }\n',''),
    base+'ltm pool /Common/other { }\n'
   ]){
    const tx=await inspect(other,reduced);
    assert.deepEqual([tx.status,tx.rollback_gate.verified,tx.change_report.decision],
     ['REVIEW',false,'BLOCK']);
   }
  }
 }
});
