// Compare after prediction. These observations never feed the verification engines.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {verifyMaintenance} from '../test/rc91-maintenance.mjs';
import positions from '../test/rc91-held-positions.json' with {type:'json'};
import {observations,sslObservations,maintenanceCsv} from './rc91-maintenance-review.mjs';
import {reviewAudit} from './rc91-review-progress.mjs';
import {crossCheck} from './rc91-review-readback.mjs';
import {moduleAudit} from './rc91-provision-audit.mjs';
const digest=data=>createHash('sha256').update(data).digest('hex');
const states={A:'ACCEPTED',M:'MONITOR_WARNING',L:'APM_LOG_WARNING'};

export function recordedRun(){
 const raw=readFileSync(new URL('../test/rc91-ve-held-repeat.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(digest(raw),'a4517103587812045214b00a1867ff3df93b341fb5da5c876e1ac1c91032e47c');
 const {base}=sslObservations();
 const {sha256,purpose,started,finished,repeat}=JSON.parse(raw);
 const sample={...base,purpose,started,finished,repeat};
 assert.equal(digest(JSON.stringify(sample)),sha256);
 assert.ok(started>observations().postprovision.finished);
 return verifyMaintenance(sample,'postheld');
}
export function compareHeld(report,sample){
 verifyMaintenance(sample,'postheld');
 const {rows}=report;
 assert.equal(report.rollbackVerified,false);
 assert.equal(report.deploymentEnabled,false);
 const ids=positions.flatMap(([part,indexes])=>indexes.map(index=>[part,index]));
 assert.deepEqual(rows.map(row=>[String(row.part),row.index]),ids);
 assert.equal(digest(rows.map(row=>row.sha256).join('')),sample.repeat.inputs);
 const totals={ACCEPTED:0,MONITOR_WARNING:0,APM_LOG_WARNING:0};
 let matched=0;
 const observed=rows.map(({part,index,outcome},i)=>{
  assert.ok(Object.hasOwn(totals,outcome));
  totals[outcome]++;
  const pair=sample.repeat.streams.map(s=>states[s[i]]);
  const same=pair.every(x=>x===outcome);
  if(same)matched++;
  return [String(part)==='0'&&index===2?'Generated value in template':'Literal file',...pair,same?'Matched':'Investigate'];
 });
 return {observed,matched,totals};
}
export function exportHeld(earlier,observed){
 const lines=earlier.trimEnd().split('\r\n');
 const extras=[['Input kind','ASM + LTM MCPD repeat','APM + LTM MCPD repeat','Compared with original'],...observed];
 assert.equal(lines.length,2000);
 assert.equal(lines.length,extras.length);
 // Label the historical inspection so it cannot be mistaken for the later run.
 lines[0]=lines[0].replace('"Paired checkpoint"','"Pre-maintenance checkpoint comparison"')
  .replace('"Post-restart proposal"','"Initial post-restart inspection only"');
 return lines.map((s,i)=>s+','+extras[i].map(x=>'"'+x+'"').join(',')).join('\r\n')+'\r\n';
}
if(import.meta.main){
 const native=process.argv.includes('--native');
 const audit=await reviewAudit(native,true);
 const report=await crossCheck(audit,true,true,true);
 const simulation=await moduleAudit(report,native);
 const sample=recordedRun();
 const {observed,matched,totals}=compareHeld(report,sample);
 if(process.argv.includes('--csv'))process.stdout.write(exportHeld(maintenanceCsv(audit,report,simulation,observations()),observed));
 else console.log(JSON.stringify({status:'HOLD',mode:'recorded verify-merge',started:sample.started,finished:sample.finished,
  proposals:observed.length,pairedMatches:matched,differences:observed.length-matched,original:totals,
  checkpoint:sample.maintenance.comparison,strictReviews:report.reviewed,quarantines:sample.quarantines,
  rollbackVerified:false,deploymentEnabled:false},null,2));
 if(matched!==observed.length)process.exitCode=1;
}
