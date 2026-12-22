// Local, read-only lookup of reviewed synthetic fixtures. Never takes device input.
import {DatabaseSync} from 'node:sqlite';
import {refresh} from './rc30-coverage.mjs';
import assert from 'node:assert/strict';

export async function corrections(){
 const db=new DatabaseSync(':memory:');
 const inputs=new Map();
 try{
  await refresh(db,null,(id,text)=>inputs.set(id,text));
  const result=new Map();
  const rows=db.prepare(`SELECT batch,ordinal,status,case_id,m.kind,m.reason,m.control,m.evidence,
     a.control second,a.evidence other
    FROM observations JOIN remedies m USING(batch,ordinal) LEFT JOIN alternatives a USING(batch,ordinal)
    WHERE status GLOB '*_REJECTED' ORDER BY batch,ordinal`).all();
  for(const row of rows){
   const [version,build,modules]=row.case_id.split('/');
   const alternatives=[];
   for(const [id,reference] of [[row.control,row.evidence],[row.second,row.other]]){
    if(!reference)continue;
    if(!id){
     assert.ok(['LIVE_ONLY','DISCARDED'].includes(row.kind));
     alternatives.push({reference,mode:row.kind});
     continue;
    }
    assert.deepEqual(id.split('/').slice(0,3),[version,build,modules]);
    const text=inputs.get(id);
    assert.ok(text&&text!==inputs.get(row.case_id));
    assert.ok(db.prepare("SELECT 1 FROM observations WHERE case_id=? AND status='ACCEPTED'").get(id));
    // A placeholder was replaced on the appliance only. Never supply a value.
    const template=text.includes('@EPHEMERAL@');
    alternatives.push({reference,mode:template?'TEMPLATE':'VERIFY_MERGE',text});
   }
   assert.ok(alternatives.length);
   result.set(row.batch+' #'+row.ordinal,{version,build,modules,status:row.status,reason:row.reason,alternatives});
  }
  return result;
 }finally{db.close()}
}
if(import.meta.main){
 const [, ,batch,index]=process.argv;
 const row=(await corrections()).get(batch+' #'+index);
 if(!row){
  console.error('Specify a rejected capture batch and zero-based ordinal, e.g. node test/rc43-correction.mjs ve-enabled 19');
  process.exitCode=1;
 }else console.log(JSON.stringify(row,null,2));
}
