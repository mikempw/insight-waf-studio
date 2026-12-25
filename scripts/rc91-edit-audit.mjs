import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {editIndex,restoreIndex} from './rc91-protocol-index.mjs';
import {predictEdits} from './rc91-edit-replay.mjs';
import {pairedEdit} from '../public/rc91-tmsh.mjs';
import {editVectors} from '../public/rc91-edit-vectors.mjs';
import {restoreVectors} from '../public/rc91-restore-vectors.mjs';

const hash=x=>createHash('sha256').update(x).digest('hex');
const read=file=>readFileSync(file,'utf8').replaceAll('\r\n','\n');
export async function editAudit(native=false){
 const totals={};
 for(const [name,getCases,makeIndex,pin] of [
  ['edit',editVectors,editIndex,'ec33c42dda829ff47bdb25143d33f1d24ccb15c308488211de36984e4f45e786'],
  ['restore',restoreVectors,restoreIndex,'2e33ffec4bdcce11ab063327a10d901e16cafb60312a5435b153f2e769d2d999']
 ]){
  const set=getCases(),current=await predictEdits(native,name==='restore');
  const raw=read('test/rc91-'+name+'-plan.json');
  assert.equal(hash(raw),pin);
  const original=JSON.parse(raw);
  assert.deepEqual({...original,worker:current.worker,rows:current.rows},current);
  assert.equal(original.rows.length,set.length);
  const {module}=makeIndex(read('test/rc91-ve-'+name+'.json'));
  assert.equal(module,read('public/rc91-'+name+'-data.mjs'));
  const counts={accepted:0,rejected:0,initialUnknown:0,initialMismatch:0,initialFalsePass:0,correct:0,held:0,restored:0,blocked:0,acceptedWrong:0};
  for(const [i,{id,commands}] of set.entries()){
   const proposal=commands.join('\n');
   const ref=await pairedEdit(proposal);
   assert.ok(ref&&ref.edit&&ref.validationOnly&&ref.unchanged&&!ref.deploymentEnabled&&!ref.rollbackVerified&&!ref.eligible,id);
   assert.equal(ref.id,id);
   const a=original.rows[i],b=current.rows[i];
   for(const row of [a,b]){
    assert.equal(row.id,id);
    assert.equal(row.proposal,hash(proposal));
   }
   assert.ok(['A','R'].includes(ref.bucket));
   const accepted=ref.bucket==='A';
   const expected=accepted?'ACCEPTANCE_POSSIBLE':'REJECTION_RISK';
   if(!accepted&&a.batch.status==='PASS')counts.initialFalsePass++;
   if(a.batch.forecast==='UNKNOWN')counts.initialUnknown++;
   else if(a.batch.forecast!==expected)counts.initialMismatch++;
   if(accepted)counts.accepted++;
   else{
    counts.rejected++;
    assert.equal((await pairedEdit(ref.alternative)).bucket,'A',id);
   }
   if(b.batch.status==='PASS')assert.ok(accepted,id);
   if(b.batch.status==='FAIL')assert.ok(!accepted,id);
   if(b.batch.status==='REVIEW')counts.held++;
   if(b.batch.forecast===expected||(accepted&&id.endsWith('-restored')&&b.batch.forecast==='RESTORED_ONLY'))counts.correct++;
   else assert.fail(id+' '+b.batch.forecast+' versus '+ref.outcome);
   if(b.edit)assert.equal(b.edit.status,b.batch.status,id);
   if(b.inverse){
    const wrong=id.endsWith('-wrong');
    assert.equal(b.inverse.verified,!wrong,id);
    if(wrong){counts.blocked++;if(accepted)counts.acceptedWrong++}
    else counts.restored++;
   }
  }
  totals[name]=counts;
 }
 return {perProfile:totals,validationOnly:true,trafficVerified:false,committedRecovery:false,deploymentEnabled:false};
}
if(import.meta.main)console.log(await editAudit(process.argv.includes('--native')));
