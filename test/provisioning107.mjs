// Row 43. Read-only accounting for the recorded 1.06/1.07 copy trials.
// Run with node test/provisioning107.mjs. No controller or device access.
import {readFileSync} from 'node:fs';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {originals,candidates,alternatives,capacityScope,reducedScope,reducedVectors} from './profile107.mjs';

const pins={
 'carrier-107-live':'5fb4c611d59045ac6a534dc971a3447f4a6282427ce2a007dd1ee05ad3feec57',
 'carrier-107-provision':'a7783bd7ab0ac4968ced68117b8c74cb5433dc2e65d596e3b1ff6f2bc62c5a67',
 'module-106-live':'48f9b3f66feaca5b6d1d7381ba5f681aa969813473ad56362997e99baa9416fc',
 'module-106-restore':'39df399143931e49bbe85c8f6edf87b609864a4329bd11b3a2e8226e1a7f281b',
 'file-107-live':'9bf7856901b24abafdab273c843191ad3c7ea636b06f1d7b7c5d7fd854f37243',
 'ui-107-live':'a0169a4cf2f8e052ad71ce563d8c2794e8ed545f86e43c288f3ba13bd92548cd',
 'capacity-107':'fa5b07a06dcdc4e0679a6a0d77be53647b8eb947d9a812320e606f7d9564d5f4',
 'reduced-107':'5ae9e4e2f3083114386eccb1228bd5a983e40b80e6f3a8255c5b0277b8c0a1a3',
 'license-107':'e7b45b9e2b8ee0f68ce31b326ed4afd8b467938e2bb113cfbc9e67ff3062a646'
};
const hash=source=>createHash('sha256').update(source).digest('hex');
const check=ok=>{if(!ok)throw Error('PROVISIONING_107_EVIDENCE')};

export function provisioningSources(){
 return Object.fromEntries(Object.keys(pins).map(name=>
  [name,readFileSync(new URL('../evidence/'+name+'.json',import.meta.url),'utf8')]));
}

function surveys(report,profiles,scope){
 check(report.scope===scope&&report.managementRestored&&report.baselineMatched&&
  same(report.results.map(r=>r.modules),originals));
 for(const r of report.results)check(r.status==='DISCARDED'&&r.validationOnly&&r.cleanup&&
  same(r.checks.map(c=>c.id),Object.keys(profiles)));
 return Object.values(profiles).map((modules,i)=>({
  modules,checks:report.results.map(r=>{
   const {forward,combined}=r.checks[i];
   check((forward==='CLEAN'&&combined==='CLEAN')||(forward==='REJECTED 01071008:3'&&combined==='SKIPPED'));
   return forward;
  })
 }));
}

export function assessProvisioning107(raw){
 check(arguments.length===1&&raw&&same(Reflect.ownKeys(raw).sort(),Object.keys(pins).sort()));
 const records={};
 for(const [name,pin] of Object.entries(pins)){
  const source=raw[name];
  check(typeof source==='string'&&hash(source.replaceAll('\r\n','\n'))===pin);
  records[name]=JSON.parse(source);
 }
 // Successful object rollbacks prove the profile was in operation. Their
 // baselines were captured after provisioning, not before the module switch.
 const grants=new Set();
 const profiles=[
  ['module-106-live','afm,asm,avr,gtm,ltm'],
  ['ui-107-live','apm,asm,ltm'],
  ['file-107-live',null],
  ['carrier-107-live','cgnat,ltm']
 ].map(([source,modules])=>{
  const {trials}=records[source];
  const slots=originals.map((original,i)=>{
   const rows=trials.filter(row=>row.slot===i+1);
   check(rows.length>0);
   for(const row of rows){
    const r=row.result;
    check(!grants.has(row.grant)&&row.disposableCopy&&row.managementRestored&&row.baselineMatched&&
     r.version==='17.5.1.6'&&r.build==='0.0.25'&&r.modules===(modules??original)&&r.cleanup&&
     r.result==='OBSERVED'&&r.productionApproved===false&&
     (r.batches?r.batches.length>0&&r.batches.every(b=>b.history.at(-1)==='RESTORED'):r.status==='RESTORED'));
    grants.add(row.grant);
   }
   return {slot:i+1,modules:modules??original,objectTrials:rows.length};
  });
  return {source,slots};
 });
 const returns=records['module-106-restore'].copies.map((r,i)=>{
  check(r.slot===i+1&&r.originalModules===originals[i]);
  return {slot:r.slot,originalBooted:r.originalBooted,ready:r.ready,configurationLoaded:r.configurationLoaded,
   savedMatched:r.savedMatched,runningMatched:r.runningMatched};
 });
 const discarded=[...surveys(records['capacity-107'],candidates,capacityScope()),
  ...surveys(records['reduced-107'],alternatives,reducedScope())];
 // Coverage across separate trials does not imply these modules can run together.
 const surveyed=[...new Set(discarded.flatMap(row=>row.modules.split(',')))].sort();
 const observedOnBoth=surveyed.filter(module=>originals.every((_,i)=>
  profiles.some(profile=>profile.slots[i].modules.split(',').includes(module))));
 const blocked=records['license-107'];
 const [,forward,inverse]=reducedVectors(originals[0]).find(([id])=>id==='noswg');
 check(blocked.slot===1&&blocked.request.prior===originals[0]&&blocked.request.requested===alternatives.noswg&&
  blocked.request.forward===hash(forward.join('\n'))&&blocked.request.inverse===hash(inverse.join('\n'))&&
  blocked.request.status==='REQUESTED'&&!blocked.request.provisioningVerified&&!blocked.request.rollbackVerified&&
  blocked.verdict==='BLOCKED_BEFORE_VALIDATION'&&blocked.objectVerdicts===0);
 const carrier=records['carrier-107-provision'].trials.map(({report:r},i)=>{
  check(r.slot===i+1&&r.row===43&&r.disposableCopy&&r.profile==='cgnat,ltm'&&
   r.provision.prior===originals[i]&&r.restore.requested===originals[i]&&r.restore.forward===r.provision.inverse&&
   r.provisioningVerified&&r.startup.promptActive&&r.startup.profileMatched&&r.startup.healthy&&
   r.recovery.profileMatched&&r.recovery.healthy&&r.recovery.promptActive&&!r.recovery.runningMatched&&
   r.status==='RESTORE_DRIFT'&&!r.rollbackVerified&&!r.trafficVerified&&!r.productionApproved&&!r.deploymentEnabled);
  return {slot:r.slot,profile:r.profile,active:r.startup.promptActive,levelsRecovered:r.recovery.profileMatched,
   runningMatched:r.recovery.runningMatched,savedMatched:r.recovery.savedMatched,status:r.status};
 });
 check(carrier.length===2);
 return {version:'1.07',row:43,status:'HOLD',profiles,carrier,originalReturn106:returns,
  surveyedModuleCoverage:{observedOnBoth,missingPairedObservation:surveyed.filter(m=>!observedOnBoth.includes(m))},
  discarded:originals.map((modules,i)=>({
   slot:i+1,modules,accepted:discarded.filter(row=>row.checks[i]==='CLEAN').length,
   rejected:discarded.filter(row=>row.checks[i]!=='CLEAN').map(row=>({modules:row.modules,result:row.checks[i]}))
  })),
  startupFailure:{slot:blocked.slot,requested:blocked.request.requested,feature:blocked.reportedFeature,
   code:blocked.logCode,verdict:blocked.verdict,originalDiskRestored:Object.values(blocked.restoration).every(v=>v===true)},
  missing:['Restore the exact pre-change configuration on both copies after first-use CGNAT provisioning.',
   'Verify application traffic across the module change and recovery. Other allocations require their own trials.'],
  provisioningVerified:false,rollbackVerified:false,productionApproved:false,deploymentEnabled:false};
}

if(import.meta.main)console.log(JSON.stringify(assessProvisioning107(provisioningSources()),null,2));
