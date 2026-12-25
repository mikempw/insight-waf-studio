// Freeze the staged predictions separately from simulated edits and
// supplied inverses. This script has no device access.
import {createHash} from 'node:crypto';
import {writeFileSync} from 'node:fs';
import {editInspector} from './rc91-edit-replay.mjs';
import {priorityVectors,priorityBaseline} from '../public/rc91-priority-vectors.mjs';
import {availabilityVectors} from '../public/rc91-availability-vectors.mjs';
import {labBase,tmshForecast} from '../public/rc91-tmsh.mjs';

const sha=s=>createHash('sha256').update(s).digest('hex');
export async function priorityPredictions(native=false,availability=false){
 const {worker,inspect,target}=editInspector(native),rows=[];
 async function result(base,commands){
  const text=commands.join('\n');
  const tx=await inspect(base,text);
  const forecast=await tmshForecast(tx,base,text,inspect);
  return {status:tx.status,forecast,codes:[...new Set(tx.findings.map(f=>f.code))]};
 }
 for(const {id,commands} of availability?availabilityVectors():priorityVectors()){
  const base=priorityBaseline(commands);
  const batch=await result(labBase,commands);
  const edit=commands.length>8?await result(base,commands.slice(8)):null;
  let inverse=null;
  if(/-(inverse|wrong)$/.test(id)){
   const tx=await inspect(base,commands[8],commands[9]+'\n');
   inverse={status:tx.status,verified:tx.rollback_gate.verified,codes:[...new Set(tx.findings.map(f=>f.code))]};
  }
  rows.push({id,proposal:sha(commands.join('\n')),inventory:sha(base),batch,edit,inverse});
 }
 return {worker,target,baseline:sha(labBase),rows};
}
if(import.meta.main){
 const availability=process.argv.includes('--availability');
 const plan=await priorityPredictions(process.argv.includes('--native'),availability);
 if(process.argv.includes('--freeze'))writeFileSync(availability?'test/rc91-availability-plan.json':'test/rc91-priorityedit-plan.json',JSON.stringify(plan,null,2)+'\n',{flag:'wx'});
 for(const {id,batch,edit,inverse} of plan.rows)
  console.log(id,batch.status,batch.forecast,edit?.status??'-',inverse?.status??'-');
}
