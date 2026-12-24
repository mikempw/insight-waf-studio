// Consistency check the frozen predictions, paired reports and controller holds.
// Only an attended session can make a fresh observation.
import assert from 'node:assert/strict';
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {checkRecorded} from './rc88-predict.mjs';
import {parts,compare} from './rc88-native-evidence.mjs';
import {fullForecast} from '../test/rc88-full-trial.mjs';

const load=name=>JSON.parse(readFileSync('test/rc88-'+name+'.json'));
const engine=createHash('sha256').update(readFileSync('offline/bin/linux-x86_64/bigip-offline')).digest('hex');
export async function validate(count=parts.length){
 assert.ok(Number.isInteger(count)&&count>0&&count<=parts.length);
 const plan=load('native-forecast'),seen=new Set(),diagnostics=[];
 let previous=load('inverse-live-4').finished;
 assert.deepEqual(plan.results.map(x=>x.part),parts);
 for(const part of parts.slice(0,count)){
  const record=load('native-live-'+part);
  const prior=load(typeof part==='number'?'repeat-live-'+part:part+'-live');
  checkRecorded(record,engine,await fullForecast(part));
  assert.ok(record.started>previous&&record.finished<=Date.now());
  assert.ok(!seen.has(record.evidence)&&record.evidence!==prior.evidence);
  seen.add(record.evidence);
  previous=record.finished;
  for(const [i,rows] of record.reports.entries()){
   for(const [j,row] of rows.entries()){
    const before=prior.reports[i][j];
    assert.deepEqual(row.slice(0,2),before.slice(0,2));
    assert.notEqual(row[1],'INCONCLUSIVE');
    if(row[2]!==before[2]){
     assert.equal(row[1],'MCPD_REJECTED');
     diagnostics.push({part,i,j,before:before[2],now:row[2]});
    }
   }
  }
 }
 const result=compare({...plan,results:plan.results.slice(0,count)},true);
 assert.deepEqual(result.differences,[]);
 assert.deepEqual(result.unknown,[]);
 return {count,checks:Object.values(result.tally).reduce((a,b)=>a+b,0),
  tally:result.tally,diagnostics,finished:new Date(previous).toISOString()};
}
if(import.meta.main)console.log(JSON.stringify(await validate(process.argv[2]?Number(process.argv[2]):undefined)));
