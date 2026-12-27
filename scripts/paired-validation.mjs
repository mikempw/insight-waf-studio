// Audit immutable verify-merge observations separately from live deployment.
// Regenerate both native and browser predictions before consulting the receipt.
import {readFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {predict,profiles,comparePart} from './rc91-matrix.mjs';
import {matrixScope} from '../test/attended-matrix.mjs';

const digest=r=>createHash('sha256').update(JSON.stringify(r)).digest('hex');
const hex=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const count=(items,predicate)=>items.filter(predicate).length;
export function checkPair(forecast,receipt,reference){
 const {part,inputs}=forecast;
 assert.ok(matrixScope('matrix-'+part)&&hex(inputs));
 for(const r of [receipt,reference]){
  assert.equal(r.part,part);
  assert.equal(r.inputs,inputs);
  assert.equal(r.version,'17.5.1.6');
  assert.equal(r.build,'0.0.25');
  assert.equal(r.result,'OBSERVED');
  assert.equal(r.validationOnly,true);
  assert.equal(r.unchanged,true);
  assert.equal(r.deploymentEnabled,false);
 }
 assert.equal(receipt.mode,'verify-merge');
 assert.equal(receipt.status,'MATCH');
 assert.equal(receipt.rollbackVerified,false);
 assert.ok(hex(receipt.evidence)&&receipt.evidence!==reference.evidence);
 assert.deepEqual(receipt.profiles,profiles);
 assert.ok(Number.isSafeInteger(receipt.started)&&Number.isSafeInteger(receipt.finished)&&
  receipt.started>reference.finished&&receipt.started<receipt.finished&&receipt.finished<=Date.now());
 assert.deepEqual(receipt.mismatches,[]);
 assert.equal(receipt.summaries.length,2);
 const comparison=comparePart(forecast,reference);
 for(const items of [comparison.unknown,comparison.disagreements,comparison.strictConflicts])assert.deepEqual(items,[]);
 return receipt.summaries.map(({modules,observations,counts,digest:actual},i)=>{
  const rows=reference.reports[i];
  assert.equal(modules,profiles[i]);
  assert.equal(actual,digest(rows));
  assert.ok(observations>0&&observations===rows.length);
  const expected={};
  for(const [,status] of rows)expected[status]=(expected[status]??0)+1;
  assert.deepEqual(counts,expected);
  const strict=[...forecast.rows[i].strict];
  assert.ok(strict.every(x=>['P','F','R'].includes(x)));
  const accepted=count(rows,r=>r[1]==='ACCEPTED');
  return {modules,observations,accepted,rejected:observations-accepted,
   strictPass:count(strict,x=>x==='P'),strictFail:count(strict,x=>x==='F'),strictReview:count(strict,x=>x==='R'),
   acceptedWithoutStrictPass:count(rows,(r,j)=>r[1]==='ACCEPTED'&&strict[j]!=='P')};
 });
}
export async function auditReceipts(parts,source,native=true){
 assert.ok(parts.length>0&&parts.length===new Set(parts).size&&parts.every(p=>matrixScope('matrix-'+p)));
 const {strict,worker,results}=await predict(parts,native);
 const report={strict,worker,native,validationOnly:true,deploymentEnabled:false,parts:{}};
 for(const forecast of results){
  const {part}=forecast;
  const firewall=part==='fwattached'||part==='fwother';
  const filename=firewall?'rc91-ve-firewall-repeat':'rc91-ve-matrix-'+part;
  const ref=JSON.parse(readFileSync(new URL('../test/'+filename+'.json',import.meta.url)));
  report.parts[part]=checkPair(forecast,source(part),firewall?ref[part]:ref);
 }
 return report;
}
if(process.argv[1]&&pathToFileURL(process.argv[1]).href===import.meta.url){
 const parts=process.argv.slice(2);
 const report=await auditReceipts(parts,part=>JSON.parse(readFileSync('evidence/paired-'+part+'.json')));
 console.log(JSON.stringify(report,null,2));
}
