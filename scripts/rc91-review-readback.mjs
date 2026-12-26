// Offline cross-check only. Never feed the recorded result into the
// prediction engine or use a readable namespace as proof of rollback.
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import assert from 'node:assert/strict';
import {reviewAudit} from './rc91-review-progress.mjs';
import {start,readReceipt} from './rc91-review-baseline.mjs';
import {selectCases,prepareFull} from '../test/ve-corpus.mjs';
import {verifyDiskListing,verifyReviewListing} from '../test/rc91-local-admission.mjs';
import {monitorInputs} from '../test/rc91-monitor-vectors.mjs';
import {reviewFamilies} from '../test/rc88-readback.mjs';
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

const singletons=['sys ntp','sys provision sslo','analytics global-settings','sys url-db download-schedule urldb'];
const families=[...reviewFamilies,...singletons];
export function declaredFamilies(text){
 const declared=new Set();
 for(const line of text.split('\n')){
  if(!/^[a-z]/.test(line))continue;
  const found=families.filter(k=>line.startsWith(k+' '));
  assert.equal(found.length,1,'Unmapped or ambiguous declaration');
  declared.add(found[0]);
 }
 assert.ok(declared.size);
 return [...declared].sort();
}

function observedListings(){
 const receipts=[
  ['listing','445667147c9c5e2ea51160717c60e6183115b30283bf300d12079d1561b1186e'],
  ['repeat','147071c0dc2ece73ee74b93ee96f786641232be08cdfcecdd23de0e64e82699e'],
  ['tcp','7ddfbf5e8f8b930b5c90abdc16605c11d9e7a17f922c4a848053bf6a0a1f463d'],
  ['final','7e0ffe10a1e08bd9f2628134d8abd19875b96d95b673aab16c738ff871cce362']
 ];
 let previous;
 for(const [name,pin] of receipts){
  const raw=readFileSync(new URL('../test/rc91-ve-review-'+name+'.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
  assert.equal(hash(raw),pin);
  const current=verifyReviewListing(JSON.parse(raw));
  if(previous){
   assert.ok(current.started>previous.finished);
   for(const key of ['profiles','checkpoint'])assert.deepEqual(current[key],previous[key]);
   for(const [i,row] of previous.listings.entries()){
    for(const [key,prior] of Object.entries(row.namespaces)){
     const value=current.listings[i].namespaces[key];
     assert.ok(value===prior||prior==='UNKNOWN'&&value==='READABLE','Conflicting family observation');
    }
   }
  }
  previous=current;
 }
 return previous;
}

// Only the object and setting visibility comes from the post-restart listing.
// Configuration decisions remain tied to the original proposal receipts.
export function diskReadback(){
 const raw=readFileSync(new URL('../test/rc91-ve-disk-readback.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(hash(raw),'9813021106b334ae228f3f7b09b4c96b29909a7c8b867eebf50e2df82743ae4f');
 const next=verifyDiskListing(JSON.parse(raw));
 const previous=observedListings();
 assert.ok(next.started>previous.finished);
 assert.equal(next.checkpoint.capturedAt,previous.checkpoint.capturedAt);
 assert.deepEqual(next.profiles,previous.profiles);
 return next;
}
// Attach advice only to a byte-identical warning. Never return declaration
// text, object identifiers or holdout inputs in an offline review report.
async function warningAdvice(entries){
 const fixes=new Map();
 const raw=readFileSync(new URL('../test/rc91-ve-monitorfix.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 assert.equal(hash(raw),'8494664770dd112b274703bf4160fb0e08e044a6c6e79e0ae60c85cad51cdcfb');
 const trial=JSON.parse(raw);
 assert.deepEqual(trial.profiles,profiles);
 assert.ok(trial.validationOnly&&trial.unchanged&&!trial.rollbackVerified&&!trial.deploymentEnabled);
 const pairs=await monitorInputs();
 const timing=line=>(line.match(/(?:interval|timeout) \d+/g)??[]).join(', ')||'inherit timing';
 for(const [i,{change,corrected}] of pairs.entries()){
  const id='m'+String.fromCharCode(97+i)+'-corrected';
  for(const report of trial.reports){
   assert.deepEqual(report[2*i],[id,'ACCEPTED',null]);
   assert.deepEqual(report[2*i+1],[id+'-remove','MCPD_REJECTED','01020036:3']);
  }
  // monitorInputs verifies the only edit is timing on this one line.
  const a=change.split('\n'),b=corrected.split('\n'),k=a.findIndex((line,j)=>line!==b[j]);
  fixes.set(hash(change),'Monitor on line '+(k+1)+'. Change '+timing(a[k])+' to '+timing(b[k])+
   '. Both VEs accepted the revised input. Both rejected combined create and remove validation (01020036:3). Verify separate rollback.');
 }
 for(const [part,{group,reports}] of entries){
  for(const [index,[,kind]] of reports[0].entries()){
   if(kind!=='APM_LOG_WARNING')continue;
   assert.ok(part===5||part==='accessprobe');
   const next=part===5&&index===70?entries.get(4):entries.get(part);
   const j=part===5?(index===70?0:index-12):index-19;
   const before=group[index].text,after=next.group[j].text;
   assert.equal(hash(after),next.group[j].sha256);
   assert.notEqual(after,before);
   assert.equal(after.replace(' log-settings { /Common/default-log-setting }',''),before);
   for(const report of next.reports)assert.deepEqual(report[j],[0,'ACCEPTED']);
   fixes.set(hash(before),'Both VEs accepted this input with the default log setting attached. Verify the logging destination and rollback.');
  }
 }
 assert.equal(fixes.size,26);
 return fixes;
}

function visibilityBucket(gaps){
 const blocked=gaps.filter(p=>p.hidden.length);
 if(blocked.length===2)return 'bothHidden';
 if(blocked.length)return blocked[0].modules===profiles[0]?'asmOnlyHidden':'apmOnlyHidden';
 return gaps.some(g=>g.unknown.length)?'unknownDeclaration':'noHiddenDeclaration';
}

export async function crossCheck(audit,details=false,paired=false,afterResize=false){
 assert.ok(!afterResize||paired);
 await prepareFull();
 const r=afterResize?diskReadback():paired?observedListings():observedRecovery(),entries=new Map(),rows=[];
 const inventory=new Set();
 const summary={bothHidden:0,asmOnlyHidden:0,apmOnlyHidden:0,noHiddenDeclaration:0,monitorWarnings:0,accessWarnings:0};
 for(const {part} of start.results){
  const group=selectCases('rc88-full-asm-'+part);
  const record=readReceipt(part);
  assert.equal(hash(JSON.stringify(group.map(c=>c.sha256))),record.inputs);
  entries.set(part,{group,reports:record.reports});
 }
 const advice=paired?await warningAdvice(entries):null;
 if(paired)summary.unknownDeclaration=0;
 // Count each proposal once across both VEs, including warnings. The older
 // summary partitions accepted proposals by the sides still under review.
 const pairedVisibility={bothHidden:0,asmOnlyHidden:0,apmOnlyHidden:0,unknownDeclaration:0,noHiddenDeclaration:0};
 const add=(part,index,sha256,sides,outcome)=>{
  const {group,reports}=entries.get(part);
  const {text}=group[index];
  assert.equal(hash(text),sha256);
  for(const report of reports)assert.deepEqual(report[index],[0,outcome]);
  const observations=paired?r.listings:r.profiles;
  const gaps=readbackGaps(text,sides,observations);
  const extra={};
  if(paired){
   const declared=declaredFamilies(text);
   for(const family of declared)inventory.add(family);
   if(outcome!=='ACCEPTED'){
    assert.ok(advice.has(sha256));
    extra.nextCheck=advice.get(sha256);
   }
   extra.declared=declared;
   extra.bothProfiles=readbackGaps(text,profiles,observations);
   pairedVisibility[visibilityBucket(extra.bothProfiles)]++;
   extra.priorSettings=declared.filter(k=>singletons.includes(k));
  }
  if(outcome==='ACCEPTED'){
   const bucket=visibilityBucket(gaps);
   summary[!paired&&bucket==='unknownDeclaration'?'noHiddenDeclaration':bucket]++;
  }else if(outcome==='MONITOR_WARNING')summary.monitorWarnings++;
  else{assert.equal(outcome,'APM_LOG_WARNING');summary.accessWarnings++}
  rows.push({part,index,sha256,outcome,gaps,...extra});
 };
 for(const {part,index,sha256,profiles:sides} of audit.acceptedReviews.rows)add(part,index,sha256,sides,'ACCEPTED');
 for(const [part,{group,reports}] of entries)
  reports[0].forEach(([,outcome],i)=>{
   if(outcome.endsWith('_WARNING'))add(part,i,group[i].sha256,profiles,outcome);
  });
 assert.equal(rows.length,audit.after.total);
 assert.equal(new Set(rows.map(o=>o.sha256)).size,rows.length);
 if(paired)assert.deepEqual([...inventory].sort(),families.toSorted());
 return {status:'HOLD',source:'recorded',observedAt:r.finished,reviewed:rows.length,summary,
  ...(paired?{pairedVisibility,namedFamilies:reviewFamilies.length,priorSettings:singletons.length,
   reviewedProfiles:profiles,committedTrials:0,unresolvedDrift:r.unresolvedDrift}:{}),
  ...(afterResize?{restart:{diskGiB:r.disks[1].sizeMiB/1024,configGiB:r.disks[1].configKiB/1048576,
    checkpoint:r.checkpoint.comparison,capacityValidated:r.capacityValidated,transactions:r.transactions}}:{}),
  freshDeviceChecks:0,rollbackVerified:false,deploymentEnabled:false,...(details?{rows}:{})};
}
// Only frozen identifiers, observation labels and remediation text enter the
// export. Do not include configuration text, customer names or device data.
export function reviewCsv(report,audit){
 assert.equal(report.namedFamilies,55);
 assert.equal(report.rows.length,report.reviewed);
 const topics=new Map(audit.acceptedReviews.rows.map(r=>[r.sha256,r.topics]));
 const columns=['Part','Index','Proposal SHA256','Recorded MCPD','Strict result','Profiles needing review',
  'Named or singleton declarations','ASM + LTM hidden','ASM + LTM unknown','APM + LTM hidden','APM + LTM unknown',
  'Prior fields required','Next checks','Committed rollback'];
 if(report.restart)columns.push('APM + LTM disk GiB','Paired checkpoint','Post-restart capacity','Post-restart proposal');
 const lines=[columns];
 for(const row of report.rows){
  const {part,index,sha256,outcome,gaps,declared,bothProfiles,priorSettings}=row;
  assert.deepEqual(bothProfiles.map(r=>r.modules),profiles);
  const action=outcome!=='ACCEPTED'?row.nextCheck:
   topics.get(sha256).map(t=>audit.acceptedReviews.summary[t]?.action).filter(Boolean).join(' ');
  assert.ok(action);
  lines.push([part,index,sha256,outcome,'REVIEW',gaps.map(g=>g.modules).join(' | '),declared.join(' | '),
   ...bothProfiles.flatMap(g=>[g.hidden.join(' | '),g.unknown.join(' | ')]),priorSettings.join(' | '),action,'Unverified',
    ...(report.restart?[report.restart.diskGiB,report.restart.checkpoint,'Unverified','Not submitted']:[])]);
 }
 return lines.map(line=>line.map(value=>{
  const text=String(value);
  assert.ok(!/^[=+@-]|[\r\n]/.test(text));
  return '"'+text.replaceAll('"','""')+'"';
 }).join(',')).join('\r\n')+'\r\n';
}
if(import.meta.main){
 const csv=process.argv.includes('--csv');
 const audit=await reviewAudit(process.argv.includes('--native'),true);
 const restart=process.argv.includes('--after-resize');
 const report=await crossCheck(audit,csv||process.argv.includes('--details'),csv||restart||process.argv.includes('--paired'),restart);
 if(csv)process.stdout.write(reviewCsv(report,audit));
 else console.log(JSON.stringify(report,null,2));
}
