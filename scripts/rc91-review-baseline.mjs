// Legacy plan bytes and all source receipts remain immutable. A revised
// rule may only turn REVIEW into FAIL on confirmed paired refusals.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
function pinned(name,digest){
 const text=readFileSync(new URL('../test/'+name+'.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(createHash('sha256').update(text).digest('hex'),digest,name);
 return JSON.parse(text);
}
function freeze(value){
 if(value && typeof value==='object'){
  for(const child of Object.values(value))freeze(child);
  Object.freeze(value);
 }
 return value;
}
export const start=freeze(pinned('rc91-review-start','e0328aa3a2a34ac051e8acb37f133115039d7986b113e03336b0ce228804fe6f'));
// Offline checks only. The runtime and both prediction engines never load this table.
export const refusalCodes=freeze(pinned('rc91-refusal-codes','1bf0b8c2d0309cf8fb9caeb58c142520da667485b6e9720103825cc7b9175f95'));
export function readReceipt(part){
 assert.ok(Object.hasOwn(start.receiptPins,part));
 return pinned('rc91-ve-matrix-'+part,start.receiptPins[part]);
}
export function compareForecasts(old,current,record){
 const {part}=old;
 const receipt=readReceipt(part);
 if(record===undefined)record=receipt;
 else assert.deepEqual(record,receipt);
 assert.deepEqual(old,start.results.find(r=>r.part===part));
 assert.equal(record.part,part);
 assert.equal(record.inputs,old.inputs);
 assert.deepEqual(record.profiles.map(x=>x.modules),start.profiles);
 assert.deepEqual([record.unchanged,record.validationOnly,record.deploymentEnabled],[true,true,false]);
 assert.equal(current.part,part);
 assert.equal(current.inputs,old.inputs);
 assert.equal(current.rows.length,2);
 const changed=[];
 for(const [p,row] of current.rows.entries()){
  const prior=old.rows[p];
  assert.equal(row.forecast,prior.forecast);
  assert.equal(row.strict.length,prior.strict.length);
  assert.equal(record.reports[p].length,row.strict.length);
  if(row.strict===prior.strict){assert.deepEqual(row,prior);continue}
  for(const [i,status] of [...row.strict].entries()){
   if(status===prior.strict[i])continue;
   assert.deepEqual([prior.strict[i],status,row.forecast[i]],['R','F','R'],part+' #'+i);
   for(const reports of record.reports){
    const [exit,result]=reports[i];
    assert.equal(exit,1);
    if(result==='SYNTAX_REJECTED'||result==='INPUT_REJECTED'){
     assert.equal(reports[i].length,2);
     assert.ok(record.reports.every(peer=>peer[i][1]===result));
    }else assert.equal(result,'MCPD_REJECTED');
   }
   changed.push([i,p]);
  }
 }
 return changed;
}
