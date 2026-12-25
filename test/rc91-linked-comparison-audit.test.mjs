import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import test from 'node:test';
import {linkedComparisonAudit} from '../scripts/rc91-linked-comparison-audit.mjs';
import {verifyProvisioningDelta} from '../scripts/rc91-asm-provisioning-audit.mjs';

test('linked comparisons require two recorded acceptances and keep all original refusals blocked',async()=>{
 const {summary,csv}=await linkedComparisonAudit();
 assert.deepEqual(summary,{
  proposals:691,observations:1382,alternatives:388,diagnosticDifferences:29,
  refusals:{MCPD_REJECTED:1076,SYNTAX_REJECTED:212,INPUT_REJECTED:94},
  statuses:{PASS:1083,REVIEW:299},
  risks:{REVIEW:834,BLOCK:496,READY_FOR_REVIEW:52},
  inverses:579,steps:2759,
  digest:'4d5869cad887dde03190a2868a58042bdf373a5d3de4ba5d6f93e1d7a103f7b9',
  committedRecovery:false,deploymentEnabled:false
 });
 assert.deepEqual(await verifyProvisioningDelta(csv,'ea8f73bcbc31b823dc22d538ad4dd1f053791e216bdcfa5ec31a6ee1be4b9353'),
  {REVIEW:140,READY_FOR_REVIEW:3});
 assert.equal(createHash('sha256').update(csv).digest('hex'),summary.digest);
 const [header,...lines]=csv.trimEnd().split('\n');
 assert.equal(header.split(',').length,19);
 assert.equal(lines.length,summary.observations);
 assert.doesNotMatch(csv,/\/Common|password|credential|[{}"@;]/i);
 const seen=new Map(),targets=new Set(),proofs=new Map();
 for(const line of lines){
  const row=line.split(',');
  assert.equal(row.length,19);
  for(const i of [0,10])assert.match(row[i],/^[a-z0-9]+$/);
  for(const i of [1,11,17])assert.match(row[i],/^\d+$/);
  for(const i of [2,3,7,12,13,18])assert.match(row[i],/^[a-f0-9]{64}$/);
  assert.notEqual(row[3],row[13]);
  assert.ok(Object.hasOwn(summary.refusals,row[4]));
  if(row[4]==='MCPD_REJECTED')assert.match(row[5],/^[a-f0-9]{8}$/);
  else assert.equal(row[5],'');
  assert.deepEqual(row.slice(8,10),['FAIL','BLOCK']);
  if(row[14]==='REVIEW')assert.deepEqual(row.slice(15,18),['BLOCK','','0']);
  else{
   assert.equal(row[14],'PASS');
   assert.ok(Object.hasOwn(summary.risks,row[15]));
   assert.match(row[16],/^[a-f0-9]{64}$/);
   assert.ok(Number(row[17])>0);
   const id=row[6]+'/'+row[13],proof=row.slice(15,18);
   if(proofs.has(id))assert.deepEqual(proofs.get(id),proof);
   proofs.set(id,proof);
  }
  targets.add(row[13]);
  const group=seen.get(row[3])??[];
  group.push(row);
  seen.set(row[3],group);
 }
 assert.equal(seen.size,summary.proposals);
 assert.equal(targets.size,summary.alternatives);
 assert.equal(proofs.size,summary.inverses);
 assert.equal([...proofs.values()].reduce((n,proof)=>n+Number(proof[2]),0),summary.steps);
 for(const rows of seen.values()){
  assert.deepEqual(rows.map(r=>r[6]),['asm+ltm','apm+ltm']);
  const [a,b]=rows;
  assert.notEqual(a[7],b[7]);
  assert.deepEqual(a.slice(0,5),b.slice(0,5));
  assert.deepEqual(a.slice(10,14),b.slice(10,14));
  assert.equal(a[18],b[18]);
 }
});
