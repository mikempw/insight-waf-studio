// Stage 7 is independent of the stage 6 operations. The release must pin
// one complete paired transcript before any of these five forms qualify.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {compareVirtualStatistics} from './virtual-statistics106.mjs';
import {additionalSamples} from '../public/extended-operations.mjs';
import {extendedRow} from './scoped-model106.mjs';

const file=new URL('../evidence/additional-106-live.json',import.meta.url);
const livePin='f0945956ca3dc680b785b8b795739d5719e25bd50b487767163ecf1fa4b2501c';
const source='9490c2efdad05c24ece4ce0848f7038529df39a0';
const hash=value=>createHash('sha256').update(value).digest('hex');
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const shapes=[
 ['sys','DNS resolvers','sys dns'],['urldb','Database settings','sys url-db download-schedule urldb'],
 ['cm','Traffic group','cm traffic-group'],['cm','Device group','cm device-group'],['auth','Partition','auth partition']
];
const platforms=['win32','linux','docker'],profiles=['asm,ltm','apm,ltm'],waves=['names','empty'];
const history=['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED'];
const samples=Array(4).fill('A'.repeat(16));
const signature=({module,task,kind})=>[module,task,kind];

function parse(command){
 if(typeof command!=='string'||command.length>1024||/[\0\r\n]/.test(command))return null;
 const row=extendedRow(command);
 return row?.extension===true&&row.command===command?row:null;
}

// Structural validation is useful for synthetic tests. Only the pinned
// local file can supply evidence to requireAdditionalQualification.
export function matchesAdditionalTranscript(record,rows){
 try{
  if(!Array.isArray(rows)||rows.length!==1||additionalSamples.length!==shapes.length)return false;
  const requested=parse(rows[0].command);
  if(!requested||!same(rows,[requested]))return false;
  const expected={names:[],empty:[]};
  let covered=false;
  for(const [i,command] of additionalSamples.entries()){
   const row=parse(command),group=i<2?'names':'empty';
   if(!row||!same(signature(row),shapes[i])||row.create!==(group==='empty'))return false;
   if(same(signature(requested),shapes[i])&&requested.create===row.create)covered=true;
   expected[group].push({group,index:expected[group].length,digest:hash(command),history,samples,replayRejected:true});
  }
  const {trials}=record;
  if(!covered||!Array.isArray(trials)||trials.length!==platforms.length*profiles.length*waves.length||
     !same(record,{version:'1.06',source,stage:7,trials}))return false;
  const build=trials[0].trial;
  if(!digest(build))return false;
  const grants=new Set(),observations=new Set();
  let previous=0;
  for(const run of trials){
   const {grant,started,finished,result}=run;
   if(!digest(grant)||grants.has(grant)||!Number.isSafeInteger(started)||!Number.isSafeInteger(finished)||
      started<=previous||finished<=started||!same(run,{grant,trial:build,started,finished,
       managementRestored:true,baselineMatched:true,result}))return false;
   const {platform,modules,wave}=result;
   if(!platforms.includes(platform)||!profiles.includes(modules)||!waves.includes(wave))return false;
   const key=platform+'/'+modules+'/'+wave;
   if(observations.has(key)||!same(result,{result:'OBSERVED',status:'OBSERVED',version:'17.5.1.6',build:'0.0.25',
    platform,modules,wave,batches:expected[wave],cleanup:true,productionApproved:false}))return false;
   grants.add(grant);
   observations.add(key);
   previous=finished;
  }
  return observations.size===trials.length;
 }catch{return false}
}

const controlPin='b76bd5cf1b5ee46b2dcd355a0d2c7a3fe64b46bc326506e44b54c4d5bddcaa89';
export function matchesIdleControls(controls,record){
 try{
  const {records}=controls;
  if(!same(controls,{version:'1.06',source,idleSeconds:25,deadlineMs:2500,records})||
     record.source!==source||records.length!==12||record.trials.length!==12)return false;
  return records.every((row,i)=>{
   const {grant,result:{platform,wave,modules}}=record.trials[i];
   const {before,after,samples}=row;
   // Each grant is tied to a single isolated fixture and boot. During
   // collection both boot fingerprints had to match the grant.
   if(!same(row,{grant,platform,wave,modules,before,after,samples})||
      !same(samples,{plain:'A'.repeat(16),traced:'A'.repeat(16)}))return false;
   return compareVirtualStatistics({before,after,samples,beforeEpoch:grant,afterEpoch:grant}).status==='MATCH';
  });
 }catch{return false}
}

export function requireAdditionalQualification(rows){
 try{
  if(digest(livePin)){
   const raw=readFileSync(file,'utf8').replaceAll('\r\n','\n');
   const controls=readFileSync(new URL('../evidence/idle-106-http.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
   if(hash(raw)===livePin&&hash(controls)===controlPin){
    const record=JSON.parse(raw);
    if(matchesAdditionalTranscript(record,rows)&&matchesIdleControls(JSON.parse(controls),record))return true;
   }
  }
 }catch{/* Keep the hold on missing or unreadable evidence. */}
 throw Error('ADDITIONAL_UNQUALIFIED');
}
