// Historical receipt matching only. The disposable ASM/APM/LTM copies
// cannot attest SWG provisioning, filtering, mitigation or a live target.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {protectionRow,protectionUndo} from './protection107.mjs';

const file=new URL('../evidence/protection-107-live.json',import.meta.url);
// The packaged worker and the attended supervisor used the same source.
const livePin='927397fc82669ff9723c6837573ead131deb109d9476a97a26f0005c205ad071';
const source='9822dc0f28212228a311a49ba09a3f90fd2a4e5c';
const supervisor='9822dc0f28212228a311a49ba09a3f90fd2a4e5c';
const hash=text=>createHash('sha256').update(text).digest('hex');
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const platforms=['win32','linux','docker'];
const slots=[1,2];
const wave='protection';

// Fixed literals independent of the survey registry. A later expansion of
// the parser or the public form must not extend this recorded scope.
const fixtures=[
 {module:'swg',task:'URL filter',kind:'apm url-filter',object:'/Common/qa_filter',
  value:'qa',command:'create apm url-filter /Common/qa_filter description qa'},
 {module:'security',task:'Bot defense',kind:'security bot-defense profile',object:'/Common/qa_bot',
  value:'disabled',command:'create security bot-defense profile /Common/qa_bot api-access-strict-mitigation disabled'}
];
const batches=fixtures.map(({command},index)=>({
 group:wave,index,digest:hash(command),samples:Array(4).fill('A'.repeat(16)),replayRejected:true,
 history:['REVIEWED','DISPATCHING','RETAINED','RESTORING','RESTORED']
}));
function exactRow(rows){
 if(!Array.isArray(rows)||rows.length!==1)return false;
 let covered=false;
 for(const fixture of fixtures){
  const key=fixture.kind+' '+fixture.object;
  const row={...fixture,key,create:true,extension:true,family:'protection'};
  if(!same(protectionRow(fixture.command),row)||!protectionUndo(row,'delete '+key))return false;
  if(same(rows,[row]))covered=true;
 }
 return covered;
}

// A structural match is useful for testing. Only the fixed, pinned file
// below can provide evidence. Each trial must restore both operations.
export function matchesProtectionTranscript(record,rows){
 try{
  const {trial,trials}=record;
  if(!exactRow(rows)||!digest(trial)||!Array.isArray(trials)||trials.length!==slots.length*platforms.length||
     !same(record,{version:'1.07',source,supervisor,trial,trials}))return false;
  const grants=new Set(),observations=new Set();
  let previous=0;
  for(const run of trials){
   const {slot,grant,started,finished,result}=run;
   if(!slots.includes(slot)||!digest(grant)||grant===trial||grants.has(grant)||
      !Number.isSafeInteger(started)||!Number.isSafeInteger(finished)||started<=previous||finished<=started||
      !same(run,{slot,disposableCopy:true,grant,trial,started,finished,managementRestored:true,baselineMatched:true,result}))return false;
   const {platform}=result;
   if(!platforms.includes(platform)||!same(result,{result:'OBSERVED',status:'OBSERVED',
    version:'17.5.1.6',build:'0.0.25',modules:'apm,asm,ltm',platform,wave,batches,
    cleanup:true,productionApproved:false}))return false;
   const pair=slot+'/'+platform;
   if(observations.has(pair))return false;
   observations.add(pair);
   grants.add(grant);
   previous=finished;
  }
  return observations.size===slots.length*platforms.length;
 }catch{return false}
}

export function requireProtectionQualification(rows){
 try{
  if(arguments.length===1&&digest(livePin)){
   const raw=readFileSync(file,'utf8').replaceAll('\r\n','\n');
   if(hash(raw)===livePin&&matchesProtectionTranscript(JSON.parse(raw),rows))return true;
  }
 }catch{/* Missing or unreadable receipts cannot establish a match. */}
 throw Error('PROTECTION_UNQUALIFIED');
}
