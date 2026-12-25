// Legacy plan bytes and all source receipts remain immutable. A revised
// rule may block a paired refusal or verify a reviewed, replayed inverse.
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
// Test-only proposal, inverse and profile mask. Runtime verdicts never
// consult these hashes. Require literal acceptance on both original VEs.
export const acceptedUndo=freeze(pinned('rc91-accepted-undo','5b4402b3689428bec5bbb5551c7555eec7d4bb1e165a0862dca20e72e5903ebd'));
// The same partition declaration appears twice in the archive. Both records
// must match the same proposal digest and inverse before counting it once.
export function inverseProof(part,i){
 if(part==='state'&&i===26)return acceptedUndo[5][125];
 // Both links observations repeat exact stack proposals. checkAccepted
 // compares each repeat to its own paired receipt and both hashes.
 if(part==='links'&&(i===10||i===124))return acceptedUndo.stacks[i===10?4:36];
 return acceptedUndo[part]?.[i];
}
export function checkAccepted(part,i,p,tx){
 const [proposal,inverse,mask]=inverseProof(part,i)??[];
 assert.ok([0,1].includes(p)&&(mask&(1<<p))!==0,part+' #'+i+' profile '+p);
 const initial=start.results.find(row=>row.part===part).rows[p];
 assert.equal(initial.strict[i],'R');
 assert.equal(initial.forecast[i],'A');
 const record=readReceipt(part);
 for(const peer of record.reports)assert.deepEqual(peer[i],[0,'ACCEPTED']);
 assert.equal(tx.change_report.sha256.proposal,proposal);
 assert.equal(tx.strict,true);
 assert.deepEqual([tx.status,tx.forward_status,tx.native_verified,tx.findings.length],['PASS','PASS',false,0]);
 assert.equal(tx.rollback_gate.verified,true);
 const undo=tx.generated_rollback;
 assert.deepEqual([undo.status,undo.matches_baseline,undo.native_verified],['PASS',true,false]);
 assert.equal(createHash('sha256').update(undo.script).digest('hex'),inverse);
}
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
   if(status==='P'){
    assert.deepEqual([prior.strict[i],row.forecast[i]],['R','A']);
    assert.ok(inverseProof(part,i)?.[2]&(1<<p),part+' #'+i);
    for(const peer of record.reports)assert.deepEqual(peer[i],[0,'ACCEPTED']);
    changed.push([i,p]);
    continue;
   }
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
