// Both appliance receipts concern the forward merge. The three-module
// inventory, generated inverse and adversarial undo checks are local only.
import test from 'node:test';
import assert from 'node:assert/strict';
import {existsSync,readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {editInspector} from '../scripts/rc91-edit-replay.mjs';
import {profiles,readObservation} from '../scripts/rc91-matrix.mjs';
import {matrixLookup} from '../public/rc88-full-lookup.mjs';
import {modeledBaseline} from '../public/merge-generator.mjs';
import {snatCases} from './rc91-snat-cases.mjs';
import {persistenceCases} from './rc91-persistence-cases.mjs';
import {holdoutCases} from './rc91-holdout-cases.mjs';
import {novelCases} from './rc91-novel-cases.mjs';
import {repairsCases} from './rc91-repairs-cases.mjs';

const hash=s=>createHash('sha256').update(s).digest('hex');
const native=process.platform==='linux'&&process.arch==='x64'&&existsSync('offline/bin/linux-x86_64/bigip-offline');
const {inspect,target:version}=editInspector(native,'merge');
const synthetic='apm,asm,ltm',base=modeledBaseline(synthetic);
const fixtures=[
 // Per hazard, the corresponding access-only case supplies an independent scope control.
 ['snat',snatCases,'0b37cd4bb91ad668493d63ec10b31f7e2d978bcdf314ae3b3440bf0abf128c4d',[
  [98,80,'SNAT'],[99,81,'SNAT_MODE_REVIEW'],[100,82,'SNAT_MODE_REVIEW'],
  [102,84,'SNAT_DUPLICATE_REVIEW'],[104,86,'SNAT_FAMILY'],[105,87,'SNAT_FAMILY']]],
 ['persistence',persistenceCases,'6d08e46058dc55e3d14d6e95fb5d714eb7c189ab915a352d09a11ba1adcd688c',[
  [102,84,'PERSIST_DEFAULT'],[105,87,'PERSIST_DUPLICATE_COOKIE']]],
 ['holdout',holdoutCases,'27bcfda0905ee5ccbcabaf943f6d6ca29fafbf8abfb979cd301096580588c05d',[
  [65,53,'SNAT'],[66,54,'SNAT_MODE_REVIEW'],[67,55,'SNAT_MODE_REVIEW'],
  [69,57,'SNAT_FAMILY'],[70,58,'SNAT_FAMILY']]],
 ['novel',novelCases,'e9e9f452ad6cfee040e779454a40d14ef32144146507c84d2f739bdb594c4ebe',[
  [68,56,'SNAT_DUPLICATE_REVIEW'],[70,58,'SNAT_FAMILY']]],
 ['repairs',repairsCases,'bc0b7618ecc78b28f7123cf24ce081c414f1662570e62913cfbd2997371adb03',[]]
];

function blocked(tx,tag){
 assert.notEqual(tx.status,'PASS',tag);
 assert.equal(tx.rollback_gate.verified,false,tag);
 assert.equal(tx.change_report.decision,'BLOCK',tag);
}
function restored(tx,codes,tag){
 assert.equal(tx.status,'PASS',tag);
 assert.equal(tx.rollback_gate.verified,true,tag);
 assert.equal(tx.generated_rollback.matches_baseline,true,tag);
 assert.equal(tx.generated_rollback.native_verified,false,tag);
 assert.equal(tx.change_report.decision,'BLOCK',tag);
 const hazards=tx.change_report.factors.filter(f=>f.points>=80);
 assert.deepEqual(hazards.map(f=>[f.code,f.points]).sort(),codes.map(c=>[c,80]).sort(),tag);
 for(const {code,reason} of hazards){
  assert.ok(reason?.trim(),tag);
  if(code==='ACCESS_PROFILE_REVIEW'){
   assert.match(reason,/no configured decision path/,tag);
   assert.match(reason,/authentication/,tag);
   assert.match(reason,/WAF/,tag);
  }
 }
}

async function removal(tx,change,code,tag){
 const script=tx.generated_rollback.script,lines=script.trimEnd().split('\n');
 assert.equal(lines.length,code.startsWith('PERSIST_')?8:9,tag);
 assert.equal(tx.generated_rollback.command_count,lines.length,tag);
 assert.equal(tx.change_report.sha256.rollback,hash(script),tag);
 assert.deepEqual(lines.toSorted(),change.trimEnd().split('\n').map(line=>'delete '+line.split(' {')[0]).sort(),tag);
 assert.match(lines[0],/^delete ltm virtual /,tag);
 for(const [parent,child] of [['apm profile access','apm policy access-policy'],['ltm policy','asm policy'],['ltm pool','ltm node']]){
  const upper=lines.findIndex(l=>l.startsWith('delete '+parent+' '));
  const lower=lines.findIndex(l=>l.startsWith('delete '+child+' '));
  assert.ok(upper>0&&lower>upper,tag);
 }
 const replay=await inspect(base,change,script);
 restored(replay,['ACCESS_PROFILE_REVIEW',code],tag);
 assert.equal(replay.rollback_gate.source,'supplied',tag);
 assert.equal(replay.manual_rollback.matches_baseline,true,tag);
 assert.deepEqual(replay.manual_rollback.residual_objects,[],tag);
 assert.deepEqual(replay.manual_rollback.steps.map(step=>[step.status,step.object]),
  lines.map(line=>['STAGED',line.slice(7)]),tag);
 for(const modules of profiles)blocked(await inspect(modeledBaseline(modules),change,script),tag);
 for(const [i,line] of lines.entries()){
  const wrong=line.replace(/\/Common\/[^ ]+$/,'/Common/wrong_target');
  assert.notEqual(wrong,line,tag);
  for(const replacement of [[],[wrong]]){
   const undo=lines.toSpliced(i,1,...replacement).join('\n')+'\n';
   const bad=await inspect(base,change,undo);
   blocked(bad,tag);
   assert.equal(bad.status,'FAIL',tag+' '+line);
   assert.equal(bad.manual_rollback.matches_baseline,false,tag);
   assert.ok(bad.manual_rollback.residual_objects.includes(line.slice(7)),tag+' '+line);
   assert.ok(bad.findings.some(f=>f.code==='ROLLBACK_INCOMPLETE'),tag);
   if(replacement.length)assert.equal(bad.manual_rollback.steps[i].status,'FAILED',tag);
  }
 }
 return lines.length;
}

test('empty access plus WAF retains each SNAT or persistence hazard through synthetic removal',async t=>{
 assert.deepEqual(profiles,['asm,ltm','apm,ltm']);
 const totals={hazards:0,neighbors:0,rejected:0,commands:0};
 for(const [part,generate,digest,expected] of fixtures){
  const rows=generate(),record=await readObservation(part);
  const raw=readFileSync('test/rc91-ve-matrix-'+part+'.json','utf8').replaceAll('\r\n','\n');
  assert.equal(hash(raw),digest,part);
  assert.equal(record.inputs,hash(JSON.stringify(rows.map(c=>hash(c.text)))),part);
  assert.deepEqual(record.profiles.map(p=>p.modules),profiles);
  assert.deepEqual([record.validationOnly,record.unchanged,record.rollbackVerified,record.deploymentEnabled],[true,true,false,false]);
  const seen=[];
  for(const {text:change,index,module:tag} of rows){
   if(!change.includes('asm policy ')||!change.includes('apm profile access '))continue;
   assert.match(change,/^apm policy access-policy \S+ \{ type access-policy \}$/m,tag);
   const observation=record.reports[0][index];
   assert.deepEqual(record.reports[1][index],observation,tag);
   const accepted=observation[1]==='ACCEPTED';
   const query=modules=>({modules,version,build:record.build,proposalSha256:hash(change),
    baselineSha256:hash(modeledBaseline(modules))});
   for(const modules of profiles){
    const original=await inspect(modeledBaseline(modules),change);
    blocked(original,tag);
    assert.equal(original.status,accepted?'REVIEW':'FAIL',tag);
    const ref=matrixLookup(query(modules));
    assert.deepEqual([ref?.native,ref?.strict,ref?.exact,ref?.eligible],
     [observation[1],original.status,true,false],tag);
   }
   assert.equal(matrixLookup(query(synthetic)),null,tag);
   const tx=await inspect(base,change);
   if(!accepted){
    assert.equal(observation[1],'MCPD_REJECTED',tag);
    blocked(tx,tag);
    totals.rejected++;
    continue;
   }
   const hazard=expected.find(([i])=>i===index);
   if(!hazard){
    restored(tx,['ACCESS_PROFILE_REVIEW'],tag);
    totals.neighbors++;
    continue;
   }
   const [,peer,code]=hazard;
   restored(tx,['ACCESS_PROFILE_REVIEW',code],tag);
   seen.push(index);
   totals.hazards++;
   totals.commands+=await removal(tx,change,code,tag);

   // APM-only models keep their original, separate scope and sole hazard.
   const other=rows[peer].text;
   assert.match(other,/^apm profile access /m);
   assert.doesNotMatch(other,/^asm policy /m);
   for(const report of record.reports)assert.deepEqual(report[peer],[0,'ACCEPTED'],tag);
   restored(await inspect(modeledBaseline('apm,ltm'),other),[code],tag);
   const unchanged=await inspect(base,other);
   blocked(unchanged,tag);
   assert.equal(unchanged.status,'REVIEW',tag);
  }
  assert.deepEqual(seen,expected.map(([index])=>index),part);
 }
 assert.deepEqual(totals,{hazards:15,neighbors:31,rejected:23,commands:133});
 t.diagnostic((native?'Native and WASM':'WASM')+' checked 133 omissions and 133 mistargets');
});
