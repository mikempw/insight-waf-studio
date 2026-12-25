import {cookieBatches} from '../test/rc91-cookie-batches.mjs';
import {labBase,tmshForecast} from '../public/rc91-tmsh.mjs';
import {editInspector} from './rc91-edit-replay.mjs';
import {createHash} from 'node:crypto';
const sha=s=>createHash('sha256').update(s).digest('hex');
export async function forecastCookieBatches(native=false){
 const {inspect}=editInspector(native);
 const vectors=cookieBatches(),rows=[];
 for(const {id,commands} of vectors){
  const change=commands.join('\n');
  const tx=await inspect(labBase,change);
  const prediction=await tmshForecast(tx,labBase,change,inspect);
  rows.push({id,proposal:sha(change),status:tx.status,findings:tx.findings.map(r=>r.code),prediction});
 }
 return {vectorDigest:sha(JSON.stringify(vectors)),baseline:sha(labBase),rows};
}
if(import.meta.main)console.log(JSON.stringify(await forecastCookieBatches(process.argv.includes('--native')),null,2));
