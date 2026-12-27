// Recompute offline answers before consulting the new receipts. Preserve
// repeated appliance observations for comparison but deduplicate the totals.
import {readFileSync} from 'node:fs';
import {pathToFileURL} from 'node:url';
import assert from 'node:assert/strict';
import {predict,profiles} from './rc91-matrix.mjs';
import {checkPair} from './paired-validation.mjs';
import {selectCases} from '../test/ve-corpus.mjs';
const suites=['waf','guards','dnswaf','firewall','fwattached','access','sites','queries','failover','fwother'];
const read=file=>JSON.parse(readFileSync(new URL('../'+file+'.json',import.meta.url)));

export async function qualifyMatrix(native=true){
 const {strict,worker,results}=await predict(suites,native);
 const observed=new Set(),cases=new Map(),parts={};
 let last=0,checks=0;
 for(const forecast of results){
  const {part}=forecast;
  const receipt=read('evidence/paired-'+part);
  const reference=['fwattached','fwother'].includes(part)?read('test/rc91-ve-firewall-repeat')[part]:
   read('test/rc91-ve-matrix-'+part);
  parts[part]=checkPair(forecast,receipt,reference);
  assert.ok(receipt.started>last&&!observed.has(receipt.evidence));
  last=receipt.finished;
  observed.add(receipt.evidence);
  const rows=selectCases('rc88-full-asm-'+part);
  assert.equal(rows.length,parts[part][0].observations);
  checks+=rows.length;
  for(const [j,{sha256}] of rows.entries()){
   const entry=profiles.map((_,i)=>({status:reference.reports[i][j],strict:forecast.rows[i].strict[j]}));
   if(cases.has(sha256))assert.deepEqual(entry,cases.get(sha256),'Different outcome for a repeated input');
   cases.set(sha256,entry);
  }
 }
 const outcomes=profiles.map((modules,i)=>{
  const counts={};
  for(const entry of cases.values()){
   const [,outcome]=entry[i].status;
   counts[outcome]=(counts[outcome]??0)+1;
  }
  return {modules,counts};
 });
 const unique=profiles.map((modules,i)=>{
  const rows=[...cases.values()].map(row=>row[i]);
  const counts={};
  for(const {status:[,outcome],strict:judgment} of rows){
   const name=outcome==='ACCEPTED'?'accepted':'rejected';
   const status={P:'Pass',F:'Fail',R:'Review'}[judgment];
   const key=name+status;
   counts[key]=(counts[key]||0)+1;
  }
  assert.ok(!counts.rejectedPass);
  return {modules,...counts};
 });
 return {strict,worker,native,mode:'verify-merge',deploymentEnabled:false,rollbackVerified:false,
  checksPerVE:checks,distinctPerVE:cases.size,repeatsPerVE:checks-cases.size,unique,outcomes,parts};
}
if(process.argv[1]&&pathToFileURL(process.argv[1]).href===import.meta.url)
 console.log(JSON.stringify(await qualifyMatrix(),null,2));
