// Consistency checking for attended observations. A content hash cannot
// authenticate a reviewer, prove exclusive control or release a quarantine.
import assert from 'node:assert/strict';
import {lstatSync,readFileSync,realpathSync,writeFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {join} from 'node:path';
import {validateListing} from '../test/rc88-settings.mjs';
import {checkPrerequisites} from '../test/rc88-access-trial.mjs';
import {accessReference,accessExtrasReference} from '../test/rc88-access.mjs';
import {expectedReviews} from '../test/rc88-review-trial.mjs';
import {singletonReference} from '../test/rc88-singletons.mjs';
import service from '../test/rc63-live.json' with {type:'json'};
import inverse from '../test/rc70-live.json' with {type:'json'};

const held={result:'OBSERVED',status:'HOLD',version:'17.5.1.6',build:'0.0.25',
 validationOnly:true,unchanged:true,quarantines:2,historicalRecoveryVerified:false,
 reentryAuthorized:false,rollbackVerified:false,deploymentEnabled:false};
const profiles=['asm,ltm','apm,ltm'];
function times(r,now){
 const {started,finished,evidence}=r;
 assert.ok(typeof evidence==='string'&&/^[0-9a-f]{64}$/.test(evidence));
 assert.ok([now,started,finished].every(Number.isSafeInteger)&&started>0&&started<finished&&
  finished<=now&&finished-started<=1800000&&now-started<=3600000);
 return {started,finished,evidence};
}

export function project88(pair,settings,now){
 const first=times(pair,now),last=times(settings,now);
 assert.ok(first.finished<last.started&&first.evidence!==last.evidence);
 const approvedProfiles=profiles.map((modules,i)=>{
  const reason=pair.profiles[i].reason;
  assert.ok(['RAW_MATCH','SOFTWARE_UPDATE_STATUS_ONLY'].includes(reason));
  return {modules,reason};
 });
 assert.deepEqual(pair,{...held,...first,purpose:'prospective-validation',profiles:approvedProfiles,
  suites:[service[0].suite,inverse[0].suite],batches:80,negativeControls:4,scopedBaselineMatched:true,
  historicalBaselineMatched:approvedProfiles.every(p=>p.reason==='RAW_MATCH'),
  exclusiveWriterProven:false,serviceRecoveryVerified:false});
 assert.ok(Array.isArray(settings.listings)&&settings.listings.length===2);
 const prerequisites=settings.listings.map((listing,i)=>validateListing(listing,profiles[i]));
 assert.equal(prerequisites[0],true);
 assert.deepEqual(settings,{...held,...last,purpose:'readback-and-discard',
  listings:settings.listings,report:singletonReference()});
 return {...held,purpose:'paired-sandbox-checks',recordedAt:new Date(last.finished).toISOString(),
  batches:pair.batches+settings.report.accepted.length,negativeControls:pair.negativeControls,
  serviceRecoveryVerified:false,exclusiveWriterProven:false,pair,settings};
}

// Require two distinct, ordered observations. Compare scopes and outcomes,
// never infer continuous custody or raw configuration equality between runs.
export function compare88(first,second){
 for(const r of [first,second])assert.deepEqual(r,project88(r.pair,r.settings,r.settings.finished));
 assert.ok(first.settings.finished<second.pair.started);
 assert.equal(new Set([first,second].flatMap(r=>[r.pair.evidence,r.settings.evidence])).size,4);
 assert.deepEqual(first.pair.profiles,second.pair.profiles);
 assert.deepEqual(first.settings.listings,second.settings.listings);
 return {observations:2,batchesPerRun:second.batches,negativeControlsPerRun:second.negativeControls,
  recordedAt:second.recordedAt,validationOnly:true,rollbackVerified:false,reentryAuthorized:false,deploymentEnabled:false};
}

export function projectAccess88(record,now){
 const window=times(record,now);
 checkPrerequisites(record.listing);
 assert.deepEqual(record,{...held,...window,purpose:'access-discard',listing:record.listing,
  reports:[accessReference(),accessExtrasReference()]});
 return {...record,recordedAt:new Date(record.finished).toISOString(),
  negativeControls:record.reports.reduce((n,r)=>n+r.rejected.length,0),
  batches:record.reports.reduce((n,r)=>n+r.accepted.length,0),serviceRecoveryVerified:false,exclusiveWriterProven:false};
}

export function projectReviews88(record,now){
 const window=times(record,now);
 const expected=expectedReviews();
 const reasons=record.profiles.map(p=>p.reason);
 assert.ok(reasons.every(v=>['RAW_MATCH','SOFTWARE_UPDATE_STATUS_ONLY'].includes(v)));
 assert.deepEqual(record,{...held,...window,purpose:'ve-merge',profiles:profiles.map((modules,i)=>({modules,reason:reasons[i]})),
  reports:expected,serviceRecoveryVerified:false,exclusiveWriterProven:false});
 const {reports,...summary}=record;
 return {...summary,recordedAt:new Date(record.finished).toISOString(),
  batches:reports.reduce((sum,r)=>sum+r.rows.length,0),
  suites:reports.map(r=>({modules:r.provisioned.join(','),count:r.rows.length,
   digest:createHash('sha256').update(JSON.stringify(r)).digest('hex')}))};
}
export function collect88(root,now=Date.now(),access=false){
 const secure=st=>assert.ok(st.uid===process.getuid()&&!(st.mode&0o077));
 assert.ok(realpathSync(root)===root&&lstatSync(root).isDirectory());
 secure(lstatSync(root));
 function read(name){
  const path=join(root,name),st=lstatSync(path);
  secure(st);
  // The 95 fixed VE outcomes exceed the two smaller trial formats.
  const limit=name==='reviews.json'?24576:16384;
  assert.ok(st.isFile()&&st.nlink===1&&st.size>0&&st.size<=limit&&st.mtimeMs<=now);
  const raw=readFileSync(path,'utf8'),record=JSON.parse(raw);
  assert.equal(raw,JSON.stringify(record));
  assert.ok(Math.abs(record.finished-st.mtimeMs)<5000);
  return record;
 }
 if(access==='reviews')return projectReviews88(read('reviews.json'),now);
 if(access===true)return projectAccess88(read('access.json'),now);
 assert.equal(access,false);
 return project88(read('result.json'),read('settings.json'),now);
}

if(import.meta.main)try{
 const raw=JSON.stringify(collect88(process.argv[2]),null,2)+'\n';
 writeFileSync(new URL('../test/rc88-live.json',import.meta.url),raw,{flag:'wx'});
 console.log(createHash('sha256').update(raw).digest('hex'));
}catch{
 console.error('Cannot verify or publish this pair of private receipts. Preserve both holds and the original evidence.');
 process.exitCode=1;
}
