// Offline join only. A resource request is neither a configuration test
// nor a committed change. Never pass this report to a deployment adapter.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {verifyMaintenance} from '../test/rc91-maintenance.mjs';
import {reviewAudit} from './rc91-review-progress.mjs';
import {crossCheck,diskReadback} from './rc91-review-readback.mjs';
import {moduleAudit,moduleCsv,profiles,candidates} from './rc91-provision-audit.mjs';

const digest=data=>createHash('sha256').update(data).digest('hex');
export function sslObservations(){
 const raw=readFileSync(new URL('../test/rc91-ve-maintenance-ssl.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(digest(raw),'b85357ee00d61dea8d39f107e5c45dad8d72ee40b088d8825040750515517107');
 const {base,omission,repeats}=JSON.parse(raw);
 const disk=diskReadback();
 assert.deepEqual(base.checkpoint,disk.checkpoint);
 assert.deepEqual(base.profiles,disk.profiles);
 assert.ok(base.maintenance.capturedAt>disk.finished);
 verifyMaintenance(base,'postcompare');
 const {sha256:negativeHash,...negativeDelta}=omission;
 const negative={...base,...negativeDelta};
 assert.equal(digest(JSON.stringify(negative)),negativeHash);
 const noSetting=negative.maintenance;
 assert.deepEqual(noSetting,{...base.maintenance,sslBinding:'REJECTED 01070313:3'});
 assert.equal(negative.purpose,'postssl');
 assert.ok(negative.started>base.finished&&negative.finished>negative.started);
 const {sha256,...delta}=repeats.postssl;
 const paired={...base,...delta};
 assert.equal(digest(JSON.stringify(paired)),sha256);
 verifyMaintenance(paired,'postssl');
 assert.ok(paired.started>negative.finished);
 assert.deepEqual(paired.maintenance,{...base.maintenance,sslBinding:'VALIDATED_DISCARDED',
  savedAndRunning:['VALIDATED_DISCARDED','VALIDATED_DISCARDED']});
 return {base,negative,paired};
}
export function observations(){
 const {base,paired}=sslObservations();
 const raw=readFileSync(new URL('../test/rc91-ve-maintenance.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(digest(raw),'3e438d5108b937c8795dccea4bcad2195858ee3117a9aebaf60d4629b42db71d');
 const repeats=JSON.parse(raw);
 let end=paired.finished;
 const result={};
 for(const mode of ['postcapacity','postprovision']){
  const {sha256,...delta}=repeats[mode];
  const sample={...base,...delta};
  assert.equal(digest(JSON.stringify(sample)),sha256);
  verifyMaintenance(sample,mode);
  assert.deepEqual(sample.checkpoint,base.checkpoint);
  assert.deepEqual(sample.profiles,base.profiles);
  assert.equal(sample.maintenance.capturedAt,base.maintenance.capturedAt);
  assert.ok(sample.started>end);
  end=sample.finished;
  result[mode]=sample;
 }
 return result;
}

export function annotate(report,simulation,results){
 const {postcapacity,postprovision}=results;
 verifyMaintenance(postcapacity,'postcapacity');
 verifyMaintenance(postprovision,'postprovision');
 assert.equal(simulation.rows.length,1999);
 assert.equal(report.rows.length,1999);
 const maps=postprovision.reports.map(({rows,modules},i)=>{
  assert.equal(modules,profiles[i]);
  const nominal=new Map(rows.filter(([,level])=>level==='nominal').map(([id,,outcome])=>[id,outcome]));
  assert.equal(nominal.size,92);
  for(const [id,mode,outcome] of postcapacity.reports[i].rows)
   if(mode==='nominal')assert.equal(nominal.get(id),outcome);
  return nominal;
 });
 const totals={unchanged:0,changed:0,noRequest:0,declined:0,unconfirmed:0};
 const rows=simulation.rows.map((row,n)=>{
  assert.equal(row.sha256,report.rows[n].sha256);
  assert.equal(row.sides.length,profiles.length);
  const decisions=row.sides.map(({group},i)=>{
   assert.equal(group,candidates(report.rows[n],i).join('+'));
   if(!group)return 'NO_REQUEST';
   assert.ok(maps[i].has(group));
   return maps[i].get(group);
  });
  if(decisions.every(d=>d==='NO_REQUEST'))totals.noRequest++;
  else if(decisions.every((d,i)=>d===row.sides[i].provisioning))totals.unchanged++;
  else totals.changed++;
  if(decisions.some(d=>d.startsWith('01')))totals.declined++;
  if(decisions.includes('UNCONFIRMED'))totals.unconfirmed++;
  return decisions;
 });
 assert.equal(totals.noRequest+totals.changed+totals.unchanged,1999);
 return {totals,rows};
}
export function maintenanceCsv(audit,report,simulation,results){
 const {rows}=annotate(report,simulation,results);
 const lines=moduleCsv(audit,report,simulation).trimEnd().split('\r\n');
 const extras=[['ASM + LTM dry run after maintenance','APM + LTM dry run after maintenance'],...rows];
 return lines.map((line,i)=>line+','+extras[i].map(s=>'"'+s+'"').join(',')).join('\r\n')+'\r\n';
}
if(import.meta.main){
 const native=process.argv.includes('--native');
 const audit=await reviewAudit(native,true);
 const report=await crossCheck(audit,true,true,true);
 const simulation=await moduleAudit(report,native);
 const results=observations();
 if(process.argv.includes('--csv'))process.stdout.write(maintenanceCsv(audit,report,simulation,results));
 else console.log(JSON.stringify({status:'HOLD',source:'recorded',reviews:report.reviewed,
  visibility:report.pairedVisibility,resourceRequests:annotate(report,simulation,results).totals,
  proposalRetests:0,rollbackVerified:false,deploymentEnabled:false},null,2));
}
