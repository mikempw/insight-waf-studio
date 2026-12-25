// Score the immutable first forecasts separately from the current engine.
// The campaigns contain different endpoint tuples for known service templates.
import {comparePart,profiles,readObservation,predict} from './rc91-matrix.mjs';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import assert from 'node:assert/strict';
import {selectCases} from '../test/ve-corpus.mjs';

const pins={
 novel:'7e24239cc7102781a6bf9a823c36a0ef4f6da470aeacba2beccbbc356b31d96a',
 holdout:'509a2f32c1296f920543fee0f3e8da88063b8af35bb739a71e85752003e8e04c',
 repairs:'fbf5685739dc8d21f647755e747aca2fec1fff53f6a23433a85e128af3339cd1'
};
function score(prediction,observation){
 const {unknown,disagreements,strictConflicts,counts}=comparePart(prediction,observation);
 const total=observation.reports.flat().length;
 const accepted=counts.ACCEPTED??0;
 let verified=0,review=0,falseFailures=0;
 for(const [p,rows] of observation.reports.entries()){
  for(const [i,[,outcome]] of rows.entries()){
   if(outcome!=='ACCEPTED')continue;
   const status=prediction.rows[p].strict[i];
   if(status==='P')verified++;
   else if(status==='R')review++;
   else if(status==='F')falseFailures++;
   else assert.fail('Invalid strict status');
  }
 }
 return {total,accepted,rejected:total-accepted,correct:total-unknown.length-disagreements.length,
  unknown:unknown.length,disagreements:disagreements.length,falsePasses:strictConflicts.length,
  falseFailures,verified,review};
}

export async function variationAudit(native=false){
 const parts=Object.keys(pins),report={},seen=new Set(),rejections=new Set();
 const current=await predict(parts,native);
 let previous=0;
 for(const [index,part] of parts.entries()){
  const text=readFileSync('test/rc91-'+part+'-plan.json','utf8').replaceAll('\r\n','\n');
  assert.equal(createHash('sha256').update(text).digest('hex'),pins[part]);
  const saved=JSON.parse(text);
  assert.deepEqual(saved.profiles,profiles);
  assert.equal(saved.results.length,1);
  const observation=await readObservation(part);
  assert.ok(observation.started>previous);
  previous=observation.finished;
  const first=score(saved.results[0],observation),now=score(current.results[index],observation);
  assert.equal(now.correct,now.total);
  assert.equal(now.falsePasses+now.falseFailures,0);
  assert.ok(!observation.reports.flat().some(([,r])=>!['ACCEPTED','MCPD_REJECTED','SYNTAX_REJECTED','INPUT_REJECTED'].includes(r)));
  for(const {index:i,sha256,module} of selectCases('rc88-full-asm-'+part)){
   assert.ok(!seen.has(sha256));
   seen.add(sha256);
   const id=module.split('/')[1];
   const accepted=observation.reports.map(rows=>rows[i][1]==='ACCEPTED');
   assert.equal(accepted[0],accepted[1]);
   if(part==='repairs'){
    assert.ok(id.endsWith('-repair')&&accepted[0]&&rejections.delete(id.slice(0,-7)));
   }else if(!accepted[0])rejections.add(id);
  }
  report[part]={first,now};
 }
 assert.equal(rejections.size,0);
 return {profiles,distinct:seen.size,report,validationOnly:true,trafficVerified:false,committedRecovery:false,deploymentEnabled:false};
}
if(import.meta.main) console.log(JSON.stringify(await variationAudit(process.argv.includes('--native')),null,2));
