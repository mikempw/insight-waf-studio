// Stage 8 covers three ordered lab exercises on two disposable copies.
// A match here does not attest restoration of the original VM disks,
// authorize a live target or qualify arbitrary combinations of the forms.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {extendedOperation} from '../public/extended-operations.mjs';
import {extendedRow,extendedUndo} from './scoped-model106.mjs';
import {compareVirtualStatistics} from './virtual-statistics106.mjs';

const file=new URL('../evidence/module-106-live.json',import.meta.url);
const livePin='48f9b3f66feaca5b6d1d7381ba5f681aa969813473ad56362997e99baa9416fc';
const httpFile=new URL('../evidence/module-106-http.json',import.meta.url);
const httpPin='ebe43cb6f07b3ed0645e2225e337c0ccae426147df794c42345031369d47bd4b';
const packageSource='19f9b0a659880b8d41f6b035b190e9f7bc6f45b2';
const hash=text=>createHash('sha256').update(text).digest('hex');
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const modules='afm,asm,avr,gtm,ltm';
const platforms=['win32','linux','docker'];
const slots=[1,2];
const groups={
 global:[
  ['gtm','Data center','gtm datacenter','gtm'],
  ['gtm','DNS pool','gtm pool a','gtm'],
  ['gtm','Wide IP','gtm wideip a','gtm']
 ],
 firewall:[
  ['afm','Address list','security firewall address-list','afm'],
  ['afm','Rule list','security firewall rule-list','afm'],
  ['afm','Firewall policy','security firewall policy','afm']
 ],
 reports:[
  ['avr','Analytics profile','ltm profile analytics','profiles'],
  ['security','Logging profile','security log profile','profiles']
 ]
};
const waves=Object.keys(groups);
const samples=Array(4).fill('A'.repeat(16));
const shape=row=>[row.module,row.task,row.kind,row.family];
function parse(command){
 if(typeof command!=='string'||!command.length||command.length>512||/[\0\r\n]/.test(command))return null;
 const row=extendedRow(command);
 if(row?.extension!==true||row.create!==true||row.command!==command||row.key!==row.kind+' '+row.object||
    !extendedUndo(row,'delete '+row.key))return null;
 return row;
}

// Recompile all eight fixed samples independently of the QA runner. The
// global and firewall stacks unwind in reverse order. Reports are separate
// create/remove pairs, so neither profile can have a covering receipt.
function expectedBatches(requested){
 const expected={};
 let covered=false;
 for(const wave of waves){
  const group=groups[wave],batches=[];
  for(const [index,identity] of group.entries()){
   const [module,task]=identity;
   const op=extendedOperation(module,task);
   const row=parse(op.compile(op));
   if(!row||!same(shape(row),identity))return null;
   if(same(shape(requested),identity))covered=true;
   const history=['REVIEWED','DISPATCHING','RETAINED'];
   if(wave!=='reports'&&index<2)history.push('COVERED','RETAINED');
   history.push('RESTORING','RESTORED');
   batches.push({group:wave,index,digest:hash(row.command),samples,history,replayRejected:true});
  }
  expected[wave]=batches;
 }
 return covered?expected:null;
}

// Structural matcher for sanitized observations and in-memory negative
// controls. Only requireModuleQualification reads authenticated evidence.
export function matchesModuleTranscript(record,rows){
 try{
  if(!Array.isArray(rows)||rows.length!==1)return false;
  const requested=parse(rows[0].command);
  if(!requested||!same(rows,[requested]))return false;
  const expected=expectedBatches(requested);
  const {source,supervisors,trials}=record;
  if(!expected||source!==packageSource||!Array.isArray(supervisors)||supervisors.length!==2||
     !Array.isArray(trials)||trials.length!==slots.length*platforms.length*waves.length||
     !same(record,{version:'1.06',source,stage:8,supervisors,trials}))return false;
  // The packages stayed fixed. The supervisor changed after seven
  // observations, when the final post-release read was tightened.
  const [{trial:first},{source:revised,trial:second}]=supervisors;
  if(typeof revised!=='string'||!/^[a-f0-9]{40}$/.test(revised)||revised===source||
     !digest(first)||!digest(second)||first===second||
     !same(supervisors,[{source,trial:first,count:7},{source:revised,trial:second,count:11}]))return false;
  const grants=new Set(),observations=new Set();
  let previous=0;
  for(const [index,run] of trials.entries()){
   const {slot,grant,started,finished,result}=run;
   const initial=index<7;
   if(!slots.includes(slot)||!digest(grant)||grant===first||grant===second||grants.has(grant)||
      !Number.isSafeInteger(started)||!Number.isSafeInteger(finished)||started<=previous||finished<=started||
      !same(run,{slot,disposableCopy:true,grant,trial:initial?first:second,started,finished,
       managementRestored:true,baselineMatched:true,result}))return false;
   const {platform,wave}=result;
   if(!platforms.includes(platform)||!waves.includes(wave))return false;
   if(initial!==(slot===1&&(platform!=='docker'||wave==='firewall')))return false;
   const key=slot+'/'+platform+'/'+wave;
   if(observations.has(key)||!same(result,{result:'OBSERVED',status:'OBSERVED',version:'17.5.1.6',build:'0.0.25',
    modules,platform,wave,batches:expected[wave],cleanup:true,productionApproved:false}))return false;
   grants.add(grant);
   observations.add(key);
   previous=finished;
  }
  return observations.size===trials.length;
 }catch{return false}
}

// Link each pair of idle controls to its exact trial in the validated
// transcript. A grant identifies the interval whose boot the collector
// checked at both ends. No boot fingerprint is in the exported evidence.
export function matchesModuleControls(controls,record){
 try{
  const {records}=controls,{trials}=record;
  if(record.source!==packageSource||record.stage!==8||record.version!=='1.06'||
     !Array.isArray(records)||records.length!==slots.length*platforms.length*waves.length||
     !Array.isArray(trials)||trials.length!==records.length||
     !same(controls,{version:'1.06',source:packageSource,idleSeconds:25,deadlineMs:2500,records}))return false;
  const grants=new Set(),observations=new Set();
  for(const [index,row] of records.entries()){
   const {slot,grant,result}=trials[index];
   const {platform,wave}=result;
   const {before,after,samples:pair}=row;
   const key=slot+'/'+platform+'/'+wave;
   if(!slots.includes(slot)||!platforms.includes(platform)||!waves.includes(wave)||result.modules!==modules||
      !digest(grant)||grants.has(grant)||observations.has(key)||
      !same(row,{slot,platform,modules,wave,grant,before,after,samples:{plain:'A'.repeat(16),traced:'A'.repeat(16)}}))return false;
   const stats=compareVirtualStatistics({before,after,samples:pair,beforeEpoch:grant,afterEpoch:grant});
   if(stats.status!=='MATCH'||stats.requestDelta!=='32'||stats.connectionDelta!=='32')return false;
   grants.add(grant);
   observations.add(key);
  }
  return true;
 }catch{return false}
}

export function requireModuleQualification(rows){
 try{
  if(digest(livePin)&&digest(httpPin)){
   const raw=readFileSync(file,'utf8').replaceAll('\r\n','\n');
   const http=readFileSync(httpFile,'utf8').replaceAll('\r\n','\n');
   if(hash(raw)===livePin&&hash(http)===httpPin){
    const record=JSON.parse(raw);
    if(matchesModuleTranscript(record,rows)&&matchesModuleControls(JSON.parse(http),record))return true;
   }
  }
 }catch{/* Missing, unreadable or malformed evidence keeps the hold. */}
 throw Error('MODULE_UNQUALIFIED');
}
