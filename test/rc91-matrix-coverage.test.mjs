import test from 'node:test';
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {spawnSync} from 'node:child_process';
import {parts,profiles} from '../scripts/rc91-matrix.mjs';
import {matrixCoverage} from '../scripts/rc91-matrix-coverage.mjs';

const matrix=await matrixCoverage();
const observed=part=>!matrix.pendingParts.includes(part);
const number=(table,p,key)=>Object.values(table).reduce((n,row)=>n+row[p][key],0);

test('only present, validated RC.91 receipts count toward the paired merge matrix',()=>{
 assert.equal(matrix.plannedDeclarations,2101);
 assert.equal(matrix.validationOnly,true);
 for(const field of ['rollbackVerified','deploymentEnabled','runtimeVerified'])assert.equal(matrix[field],false);
 assert.deepEqual(matrix.profiles,['asm,ltm','apm,ltm']);
 assert.ok(matrix.pendingParts.every(part=>parts.includes(part)));
 const statuses={ACCEPTED:'accepted',MCPD_REJECTED:'mcpdRejected',INPUT_REJECTED:'inputRejected',
  SYNTAX_REJECTED:'syntaxRejected',APM_LOG_WARNING:'warnings',MONITOR_WARNING:'warnings',INCONCLUSIVE:'inconclusive'};
 for(const [i,p] of profiles.entries()){
  const all=matrix.totals[p];
  const counts={};
  for(const part of parts){
   const slot=matrix.partitions[part];
   assert.equal(slot.planned,part==='transport'?112:part==='variants'?100:part==='followup'?128:part==='constraints'?38:part==='stacks'?64:Number.isInteger(part)?(part===6?189:194):153);
   if(!observed(part)){
    assert.equal(slot.observed,0);
    assert.equal(slot.finished,null);
    continue;
   }
   const receipt=JSON.parse(readFileSync('test/rc91-ve-matrix-'+part+'.json'));
   assert.equal(receipt.finished,slot.finished);
   assert.equal(receipt.profiles[i].modules,p);
   assert.equal(receipt.reports[i].length,slot.observed);
   for(const [,status] of receipt.reports[i]){
    const category=statuses[status];
    assert.ok(category);
    counts[category]=(counts[category]??0)+1;
   }
  }
  for(const key of new Set(Object.values(statuses)))assert.equal(all[key],counts[key]??0);
  assert.equal(all.observed,matrix.observedDeclarations);
  assert.equal(all.observed,Object.values(counts).reduce((a,b)=>a+b,0));
  assert.equal(all.planned,all.observed+all.pending);
  for(const key of Object.keys(all)){
   assert.equal(number(matrix.byStage,p,key),all[key]);
   assert.equal(number(matrix.byCombination,p,key),all[key]);
  }
  assert.ok(all.missingProvisionFlags<=all.observed);
  assert.equal(matrix.byObjectFamily.AFM[p].missingProvisionFlags,matrix.byObjectFamily.AFM[p].observed);
  assert.equal(matrix.byObjectFamily.LTM[p].missingProvisionFlags,0);
  assert.equal(matrix.byObjectFamily.ASM[p].missingProvisionFlags,i===1?matrix.byObjectFamily.ASM[p].observed:0);
 }
 assert.doesNotMatch(JSON.stringify(matrix),/\/Common\/|@EPHEMERAL@|[a-f0-9]{64}/);
});

test('transport changes only the protocol on each service and listener pair',()=>{
 for(const profile of profiles){
  const stages=matrix.byStage;
  for(const [label,count] of [['linkedServiceTcp',32],['linkedServiceUdp',32],['listenerTcp',24],['listenerUdp',24]]){
   assert.equal(stages[label][profile].planned,count);
   assert.equal(stages[label][profile].observed,observed('transport')?count:0);
  }
  if(observed('transport')){
   assert.equal(stages.linkedServiceTcp[profile].accepted,32);
   assert.equal(stages.linkedServiceUdp[profile].mcpdRejected,32);
   assert.equal(stages.listenerTcp[profile].accepted+stages.listenerUdp[profile].accepted,18);
   assert.equal(stages.listenerTcp[profile].mcpdRejected+stages.listenerUdp[profile].mcpdRejected,30);
  }
 }
});

test('pair coverage keeps 21 extra TLS controls distinct from direct pair mutations',()=>{
 assert.equal(matrix.pairSets.planned,153);
 assert.equal(matrix.pairSets.bothStagesObserved,observed('pairs')&&observed('controls')?153:0);
 const names=Object.keys(matrix.pairDimensions);
 assert.equal(names.length,18);
 const unique=new Set();
 for(const [key,row] of Object.entries(matrix.pairDetails)){
  const dimensions=key.split('+');
  assert.equal(dimensions.length,2);
  assert.notEqual(dimensions[0],dimensions[1]);
  assert.ok(dimensions.every(d=>names.includes(d)));
  unique.add(dimensions.sort().join('+'));
  const control=row.pairControl??row.thirdObjectControl;
  assert.ok(!!row.pairControl!==!!row.thirdObjectControl);
  if(row.thirdObjectControl)assert.equal(control.altered,'extra-tls');
  else assert.ok(dimensions.includes(control.altered));
  for(const p of profiles){
   assert.equal(row.pairReference.outcomes[p].status!=='PENDING',observed('pairs'));
   assert.equal(control.outcomes[p].status!=='PENDING',observed('controls'));
  }
 }
 assert.equal(unique.size,153);
 for(const p of profiles){
  assert.equal(matrix.byStage.pairReference[p].planned,153);
  assert.equal(matrix.byStage.pairControl[p].planned,132);
  assert.equal(matrix.byStage.thirdObjectControl[p].planned,21);
  assert.equal(matrix.pairControls['extra-tls'][p].planned,21);
  assert.equal(number(matrix.pairControls,p,'observed'),observed('controls')?153:0);
  assert.deepEqual(matrix.pairDetails['ltm+apm'].pairReference.outcomes[p].missingFlags,['swg']);
  // Modeled deletion of a detached filter establishes neither SWG nor
  // URLDB provisioning. Even a paired acceptance retains both missing flags.
  assert.equal(matrix.byObjectFamily.SWG[p].missingProvisionFlags,matrix.byObjectFamily.SWG[p].observed);
  const filter=matrix.pairDetails['apm+url-db'].pairReference.outcomes[p];
  assert.deepEqual(filter.missingFlags,['swg','urldb']);
  if(observed('pairs'))assert.equal(filter.status,'ACCEPTED');
  for(const name of names)assert.equal(matrix.pairDimensions[name][p].planned,34);
 }
});

test('linked services span five optional dimensions with one broken link per mask',()=>{
 assert.equal(matrix.stackSets.planned,32);
 assert.equal(matrix.stackSets.bothStagesObserved,observed('stacks')?32:0);
 const optional=['asm','apm','afm','gtm','net'];
 for(let mask=0;mask<32;mask++){
  const dimensions=['ltm','tls',...optional.filter((_,i)=>mask&(1<<i))];
  const {linkedReference,brokenLink}=matrix.stackDetails[dimensions.join('+')];
  assert.ok(brokenLink.broken==='pool'||dimensions.includes(brokenLink.broken));
  for(const profile of profiles){
   for(const row of [linkedReference,brokenLink]){
    assert.equal(row.outcomes[profile].status!=='PENDING',observed('stacks'));
    if(mask&4)assert.ok(row.outcomes[profile].missingFlags.includes('afm'));
   }
  }
 }
 for(const p of profiles){
  for(const name of optional)assert.equal(matrix.linkedDimensions[name][p].planned,32);
  for(const name of ['ltm','tls'])assert.equal(matrix.linkedDimensions[name][p].planned,64);
  assert.equal(matrix.brokenReferences.pool[p].planned,17);
  for(const key of ['asm','apm','afm'])assert.equal(matrix.brokenReferences[key][p].planned,5);
 }
});

test('the CLI reports missing parts as pending and exits nonzero for incomplete coverage',()=>{
 const proc=spawnSync(process.execPath,['scripts/rc91-matrix-coverage.mjs'],{encoding:'utf8',timeout:90000,maxBuffer:2097152});
 const report=JSON.parse(proc.stdout);
 assert.equal(proc.status,report.status==='OBSERVED'?0:1);
 assert.equal(report.status==='PENDING',report.pendingParts.length>0);
 assert.equal(report.pairDetails,undefined);
 assert.equal(report.stackDetails,undefined);
 if(report.status==='OBSERVED')assert.equal(report.observedDeclarations,report.plannedDeclarations);
});
