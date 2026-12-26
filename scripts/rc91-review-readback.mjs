// Offline cross-check only. Never feed the recorded result into the
// prediction engine or use a readable namespace as proof of rollback.
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {reviewAudit} from './rc91-review-progress.mjs';
import {start,readReceipt} from './rc91-review-baseline.mjs';
import {selectCases,prepareFull} from '../test/ve-corpus.mjs';
import {validateListing} from '../test/rc88-settings.mjs';

const hash=data=>createHash('sha256').update(data).digest('hex');
const profiles=['asm,ltm','apm,ltm'];
export function observedRecovery(){
 const raw=readFileSync(new URL('../test/rc91-saved-recovery.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(hash(raw),'be750532a54c3be8054eb46635b2c522204cdc00b4f9c1718fde5cdbee59f89c');
 const r=JSON.parse(raw);
 assert.equal(r.purpose,'saved-recovery');
 assert.equal(r.status,'HOLD');
 assert.equal(r.unresolvedDrift,true);
 assert.equal(r.archiveStateMatched,null);
 assert.equal(r.historicalBaselineMatched,false);
 assert.equal(r.scopedBaselineMatched,true);
 assert.equal(r.byteRestoreChecked,true);
 assert.equal(r.unchanged,true);
 assert.equal(r.validationOnly,true);
 assert.equal(r.quarantines,2);
 for(const key of ['exclusiveWriterProven','rollbackVerified','serviceRecoveryVerified','reentryAuthorized','deploymentEnabled'])
  assert.equal(r[key],false);
 assert.deepEqual(r.profiles.map(p=>p.drift),['RAW_MATCH','UNEXPLAINED_DRIFT']);
 r.profiles.forEach(({drift,saved,...listing},i)=>{
  assert.deepEqual(saved,{files:[true,true],matched:true});
  assert.equal(validateListing(listing,profiles[i]),true);
 });
 return r;
}

export function readbackGaps(text,sides,observations){
 // Count literal declarations only. References, service behavior and
 // dependencies outside these list queries need separate investigation.
 const lines=text.split('\n');
 return observations.filter(p=>sides.includes(p.modules)).map(({modules,namespaces})=>{
  const declarations=Object.keys(namespaces).filter(key=>lines.some(line=>line.startsWith(key+' ')));
  return {modules,hidden:declarations.filter(key=>namespaces[key]==='HIDDEN'),
   unknown:declarations.filter(key=>namespaces[key]==='UNKNOWN')};
 });
}

export async function crossCheck(audit,details=false){
 await prepareFull();
 const r=observedRecovery(),entries=new Map(),rows=[];
 const summary={bothHidden:0,asmOnlyHidden:0,apmOnlyHidden:0,noHiddenDeclaration:0,monitorWarnings:0,accessWarnings:0};
 for(const {part} of start.results){
  const group=selectCases('rc88-full-asm-'+part);
  const record=readReceipt(part);
  assert.equal(hash(JSON.stringify(group.map(c=>c.sha256))),record.inputs);
  entries.set(part,{group,reports:record.reports});
 }
 const add=(part,index,sha256,sides,outcome)=>{
  const {group,reports}=entries.get(part);
  const {text}=group[index];
  assert.equal(hash(text),sha256);
  for(const report of reports)assert.deepEqual(report[index],[0,outcome]);
  const gaps=readbackGaps(text,sides,r.profiles);
  if(outcome==='ACCEPTED'){
   const blocked=gaps.filter(p=>p.hidden.length);
   summary[blocked.length===2?'bothHidden':!blocked.length?'noHiddenDeclaration':
    blocked[0].modules===profiles[0]?'asmOnlyHidden':'apmOnlyHidden']++;
  }else if(outcome==='MONITOR_WARNING')summary.monitorWarnings++;
  else{assert.equal(outcome,'APM_LOG_WARNING');summary.accessWarnings++}
  rows.push({part,index,sha256,outcome,gaps});
 };
 for(const {part,index,sha256,profiles:sides} of audit.acceptedReviews.rows)add(part,index,sha256,sides,'ACCEPTED');
 for(const [part,{group,reports}] of entries)
  reports[0].forEach(([,outcome],i)=>{
   if(outcome.endsWith('_WARNING'))add(part,i,group[i].sha256,profiles,outcome);
  });
 assert.equal(rows.length,audit.after.total);
 assert.equal(new Set(rows.map(o=>o.sha256)).size,rows.length);
 return {status:'HOLD',source:'recorded',observedAt:r.finished,reviewed:rows.length,summary,
  freshDeviceChecks:0,rollbackVerified:false,deploymentEnabled:false,...(details?{rows}:{})};
}
if(import.meta.main){
 const report=await crossCheck(await reviewAudit(process.argv.includes('--native'),true),process.argv.includes('--details'));
 console.log(JSON.stringify(report,null,2));
}
