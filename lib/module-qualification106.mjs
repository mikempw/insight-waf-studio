// Stage 8 covers three ordered lab exercises on two disposable copies.
// A match here does not attest restoration of the original VM disks,
// authorize a live target or qualify arbitrary combinations of the forms.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {extendedOperation} from '../public/extended-operations.mjs';
import {extendedRow,extendedUndo} from './scoped-model106.mjs';

const file=new URL('../evidence/module-106-live.json',import.meta.url);
const livePin=null;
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
  const {source,trials}=record;
  if(!expected||typeof source!=='string'||!/^[a-f0-9]{40}$/.test(source)||
     !Array.isArray(trials)||trials.length!==slots.length*platforms.length*waves.length||
     !same(record,{version:'1.06',source,stage:8,trials}))return false;
  const build=trials[0].trial;
  if(!digest(build))return false;
  const grants=new Set(),observations=new Set();
  let previous=0;
  for(const run of trials){
   const {slot,grant,started,finished,result}=run;
   if(!slots.includes(slot)||!digest(grant)||grant===build||grants.has(grant)||
      !Number.isSafeInteger(started)||!Number.isSafeInteger(finished)||started<=previous||finished<=started||
      !same(run,{slot,disposableCopy:true,grant,trial:build,started,finished,
       managementRestored:true,baselineMatched:true,result}))return false;
   const {platform,wave}=result;
   if(!platforms.includes(platform)||!waves.includes(wave))return false;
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

export function requireModuleQualification(rows){
 try{
  if(digest(livePin)){
   const raw=readFileSync(file,'utf8').replaceAll('\r\n','\n');
   if(hash(raw)===livePin&&matchesModuleTranscript(JSON.parse(raw),rows))return true;
  }
 }catch{/* Missing, unreadable or malformed evidence keeps the hold. */}
 throw Error('MODULE_UNQUALIFIED');
}
