import {isDeepStrictEqual as same} from 'node:util';

export const qualificationDigest='0058bf6d75ee35b1939d3eedc5edbcf4a4e9a822a2a9fe9fa6e222a20073a27b';
const steps=['qualify','wizard-interface','wizard-control','wizard-dependencies','service-plan','plans'];
export function pairedRuns(record){
 if(!/^[a-f0-9]{40}$/.test(record?.revision)||!ids(record?.trial)||!Array.isArray(record.runs)||
    record.runs.length!==steps.length)return false;
 let last=0;
 const seen=new Set();
 for(const [index,run] of record.runs.entries()){
  if(run?.step!==steps[index]||!ids(run.grantDigest)||seen.has(run.grantDigest)||
     run.managementRestored!==true||run.baselineMatched!==true)return false;
  seen.add(run.grantDigest);
  for(const times of [run.started,run.finished]){
   if(!Array.isArray(times)||times.length!==2||!times.every(Number.isSafeInteger))return false;
  }
  for(const i of [0,1]){
   if(!(last<run.started[i]&&run.started[i]<run.finished[i]))return false;
   last=run.finished[i];
  }
 }
 return true;
}

const tasks={
 service:['Create node','Create pool','Create virtual server','Pool monitor','Node connection limit','Virtual server pool','TLS profile'],
 ssl:['Client SSL profile','Server SSL profile','Certificate reference','Create TLS virtual server'],
 network:['VLAN','Create tagged VLAN','Self IP','Static route','Route domain'],
 interface:['Interface']
};
const profiles=['asm,ltm','apm,ltm'];
const ids=v=>typeof v==='string'&&/^[a-f0-9]{64}$/.test(v);
// Each receipt must be retained once, queried, rejected on replay and
// restored in reverse order. Only a fresh status may close the chain.
export function pairedWizard(record){
 if(!record||!same(Object.keys(record).sort(),Object.keys(tasks).sort()))return false;
 const seen=new Set();
 for(const [group,required] of Object.entries(tasks)){
  const pair=record[group];
  if(!Array.isArray(pair)||pair.length!==2)return false;
  const changes=pair[0]?.proposals;
  if(!Array.isArray(changes)||!changes.every(ids)||!changes.length||changes.length>required.length)return false;
  for(const id of changes){if(seen.has(id))return false;seen.add(id)}
  const events=changes.flatMap(()=>['REVIEWED','RETAINED','RETAINED']).concat(changes.map(()=>'RESTORED'),'AVAILABLE');
  const probes=changes.flatMap(()=>['before','before','after','before']);
  for(const [i,row] of pair.entries()){
   if(row?.result!=='OBSERVED'||row.status!=='OBSERVED'||row.build!=='0.0.25'||row.version!=='17.5.1.6'||
    row.modules!==profiles[i]||row.cleanup!==true||row.replayRejected!==true||row.productionApproved!==false||
    !same(row.events,events)||!same(row.proposals,changes)||!Array.isArray(row.tasks)||!same([...row.tasks].sort(),[...required].sort()))return false;
   if(group==='service'){
    const idle=row.idle;
    if(idle?.status!=='OBSERVED'||idle.productionApproved!==false||idle.modules!==row.modules||
     !same(idle.intervals,[15,20,25,35])||!same(idle.samples,Array(8).fill('A'.repeat(16)))||
     !Array.isArray(idle.elapsedMs)||idle.elapsedMs.length!==4||
     !idle.elapsedMs.every((ms,j)=>Number.isSafeInteger(ms)&&ms>=idle.intervals[j]*1000))return false;
   }
   if(group==='interface'){
    if(!same(row.samples,[])||!same(row.managementChecks,probes))return false;
   }else if(!same(row.samples,probes.map(()=>'A'.repeat(16)))||row.managementChecks!==undefined)return false;
  }
  if(!same(pair[0].tasks,pair[1].tasks))return false;
 }
 return true;
}
