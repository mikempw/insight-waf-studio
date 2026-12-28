// Immutable paired evidence for a narrow operation. This is not a target
// grant. Only the local operator service can issue and consume a fresh review.
import metadata from '../package.json' with {type:'json'};
import {qualificationDigest,pairedRuns} from './wizard-evidence.mjs';
import {isDeepStrictEqual} from 'node:util';
import {createHash} from 'node:crypto';
import {readFileSync,accessSync,constants} from 'node:fs';
const hash=data=>createHash('sha256').update(data).digest('hex');
const file=s=>new URL('../'+s,import.meta.url);
const read=s=>readFileSync(file(s),'utf8').replaceAll('\r\n','\n');
const inputs=['lib/live-guard.sh','lib/live-guest.sh','lib/live-priority.mjs','lib/live-verify.mjs',
 'lib/pool-priority-adapter.mjs','lib/rc47-readiness.mjs','offline/src/probe.sh','offline/src/transport-probe.sh','offline/src/interactive.sh',
 'public/offline-worker.js','scripts/studio-live.mjs'];
export function implementation(){return hash(JSON.stringify(inputs.map(path=>[path,hash(read(path))])))}
const code='33d1d9ec66bbc8ab6c624c453cd4b2b97adc6d3a430b8aa82201061a9351ba74';
const evidence='b0c40b431c7d7a058c7a1d314bfc6c21278ca24e292e3d5803f429f5a9eb163e';
const native='2cf2cd85772bd705adcbbe7843516baab97ca6d2dcccf3d0ade7beccf8448489';
const binary='offline/bin/linux-x86_64/bigip-offline';
export function pairedProfiles(rows){
 if(!Array.isArray(rows)||rows.length!==2)throw Error('INCOMPLETE_PAIR');
 const profiles={};
 for(const [i,r] of rows.entries()){
  if(r.modules!==['asm,ltm','apm,ltm'][i]||r.result!=='OBSERVED'||r.version!=='17.5.1.6'||r.build!=='0.0.25'||
   typeof r.profile!=='string'||!/^[a-f0-9]{64}$/.test(r.profile)||r.status!=='QUALIFIED'||r.productionApproved!==false||
   r.replayRejected!==true||r.cleanup!==true||r.offline.rust!=='PASS'||r.offline.wasm!=='PASS'||r.offline.wrongInverse!=='FAIL'||
   r.offline.decision!=='REVIEW'||r.offline.reason!=='PRIORITY_EDIT'||
   JSON.stringify(r.phases)!==JSON.stringify(['REVIEWED','RETAINED','RESTORED','REVIEWED','RECOVERED_FAILURE'])||
   r.retained!=='B'.repeat(16)||JSON.stringify(r.samples)!==JSON.stringify([...'AABAAABA'].map(c=>c.repeat(16))))
    throw Error('INVALID_OBSERVATION');
  profiles[r.modules]=r.profile;
 }
 return Object.freeze(profiles);
}
export function qualification(){
 try{
  const result=read('evidence/live-1.0.json');
  if(hash(result)!==evidence||implementation()!==code)throw Error('CHANGED');
  const bytes=read('evidence/wizard-controller.json');
  if(hash(bytes)!==qualificationDigest)throw Error('UNCONFIRMED');
  const current=JSON.parse(bytes);
  if(!pairedRuns(current.qualification)||current.priorityImplementation!==code||
   !isDeepStrictEqual(current.priority,JSON.parse(result)))throw Error('UNCONFIRMED');
  const profiles=pairedProfiles(current.priority);
  accessSync(file(binary),constants.X_OK);
  if(hash(readFileSync(file(binary)))!==native)throw Error('ENGINE');
  return {ready:true,profiles};
 }catch{return {ready:false,profiles:{}}}
}
export function productReport(){
 const {ready,profiles}=qualification();
 return {
  version:metadata.version,status:ready?'READY':'HOLD',productionReady:ready,
  scope:{version:'17.5.1.6',build:'0.0.25',ha:'Standalone',modules:Object.keys(profiles),
   qualifiedOperations:ready?['ltm.pool /Common/qa_origin /Common/qa_backend_b:8443 priority-group 5 to 15 and exact rollback']:[]},
  deploymentEnabled:ready,targetAuthorized:false,operatorCommand:'node scripts/studio-live.mjs review',
  required:['Enrolled target and approved maintenance window','Fresh MCPD validation and strict Rust/WASM agreement',
   'Single-use operator approval of the traffic shift','Verified inverse and matching running state','Live service probes and readback'],
  blockers:ready?[]:['Check paired evidence, tested adapter files and pinned executable Rust engine.'],
  exclusions:['Browser writes','Unmatched services or modules','Saving across restart','HA and fleet execution'],
  advisory:'Run with --general for historical lab incidents and wider deployment requirements.'
 };
}
