// A private drift reference. Never supplied to requalification, the write
// journal, or the historical comparison as evidence of authorization.
import {linkSync,unlinkSync,lstatSync} from 'node:fs';
import {randomUUID,hkdfSync} from 'node:crypto';
import {isDeepStrictEqual as same} from 'node:util';
import {sha,protectedFile,verifyDirectory,writePrivate,sealSaved,openSaved,syncDir} from './rc88-saved-config.mjs';
import {validateListing} from '../test/rc88-settings.mjs';

const check=ok=>{if(!ok)throw Error('Pair checkpoint unconfirmed')};
const digest=x=>typeof x==='string'&&/^[0-9a-f]{64}$/.test(x);
const uuid=x=>typeof x==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-4[a-f0-9]{3}-[89ab][a-f0-9]{3}-[a-f0-9]{12}$/.test(x);
const hash=value=>sha(JSON.stringify(value));
const profiles=['asm,ltm','apm,ltm'];
const domain='studio/rc91/paired-drift-reference/v1';
export const checkpointFile='rc91-paired-checkpoint.enc';

export function deriveCheckpointKey(key){
 check(Buffer.isBuffer(key)&&key.length===32);
 return Buffer.from(hkdfSync('sha256',key,Buffer.alloc(0),domain,32));
}

function validateSample(r){
 check(r.schema===1&&r.purpose===domain&&digest(r.binding)&&Array.isArray(r.targets)&&r.targets.length===2&&
  r.targets.every(t=>digest(t.snapshot)&&digest(t.readback)&&digest(t.identity))&&
  r.targets[0].identity!==r.targets[1].identity);
 check(Array.isArray(r.challenges)&&r.challenges.length===2&&r.challenges.every(uuid)&&
  r.challenges[0]!==r.challenges[1]);
 check(Number.isSafeInteger(r.started)&&Number.isSafeInteger(r.finished)&&
  r.started>0&&r.finished>r.started&&r.finished-r.started<=1800000);
}
export function makeCheckpoint(binding,first,last,report){
 check(digest(binding)&&report.purpose==='saved-recovery'&&report.status==='HOLD'&&
  report.version==='17.5.1.6'&&report.build==='0.0.25'&&report.scopedBaselineMatched===true&&
  report.byteRestoreChecked===true&&report.unchanged===true&&report.validationOnly===true&&
  report.quarantines===2&&report.rollbackVerified===false&&report.deploymentEnabled===false&&
  report.reentryAuthorized===false&&report.profiles.length===2&&first.bindings.length===2&&
  same(first.bindings,last.bindings)&&same(first.resolvers,last.resolvers)&&same(first.drift,last.drift)&&
  first.started===report.started&&first.finished<last.started&&last.finished===report.finished);
 const targets=report.profiles.map(({saved,drift,...listing},i)=>{
  const {host,snapshot,modules}=first.bindings[i];
  validateListing(listing,profiles[i]);
  check(modules===profiles[i]&&typeof host==='string'&&host.length>0&&
   /^17\.5\.1\.6 0\.0\.25 nominal Standalone(?: [a-f0-9]{64}){3}$/.test(snapshot)&&
   same(saved,{files:[true,true],matched:true})&&first.drift[i]===drift&&
   ['RAW_MATCH','SOFTWARE_UPDATE_STATUS_ONLY','UNEXPLAINED_DRIFT'].includes(drift)&&
   ['NONE','PRESENT'].includes(first.resolvers[i])&&
   !Object.values(listing.namespaces).includes('UNKNOWN')&&!Object.values(listing.settings).includes('UNKNOWN'));
  // Hash the complete unmodified snapshot even for a known status difference.
  return {identity:hash([host,modules]),snapshot:sha(snapshot),readback:hash([listing,drift,first.resolvers[i]])};
 });
 const sample={schema:1,purpose:domain,binding,started:first.started,finished:last.finished,
  challenges:[first.challenge,last.challenge],targets};
 validateSample(sample);
 return sample;
}

export function checkpoint(root,mode,key,current,now=Date.now()){
 verifyDirectory(root);
 validateSample(current);
 check(Number.isSafeInteger(now)&&current.finished<=now&&now-current.finished<10000);
 const path=root+'/'+checkpointFile;
 const aad={domain,binding:current.binding};
 if(mode==='capture'){
  check(!lstatSync(path,{throwIfNoEntry:false}));
  const temp=root+'/.'+randomUUID();
  const data=Buffer.from(JSON.stringify(current));
  try{
   const encrypted=sealSaved(data,key,aad);
   writePrivate(temp,encrypted);
   try{
    const opened=openSaved(protectedFile(temp,8192),key,aad);
    try{check(opened.equals(data))}finally{opened.fill(0)}
    linkSync(temp,path);
   }finally{unlinkSync(temp)}
   syncDir(root);
   check(protectedFile(path,8192).equals(encrypted));
  }finally{data.fill(0)}
  return {action:'CAPTURED',capturedAt:current.finished,comparison:'PENDING'};
 }
 check(mode==='compare');
 const raw=protectedFile(path,8192);
 const bytes=openSaved(raw,key,aad);
 let prior;
 try{prior=JSON.parse(bytes)}finally{bytes.fill(0)}
 validateSample(prior);
 check(prior.binding===current.binding&&prior.finished<current.started&&
  new Set([...prior.challenges,...current.challenges]).size===4);
 const compared=prior.targets.map((t,i)=>{
  const next=current.targets[i];
  check(next.identity===t.identity);
  return {modules:profiles[i],runningMatched:t.snapshot===next.snapshot,
   readbackMatched:t.readback===next.readback};
 });
 check(raw.equals(protectedFile(path,8192)));
 return {action:'COMPARED',capturedAt:prior.finished,
  comparison:compared.every(p=>p.runningMatched&&p.readbackMatched)?'MATCH':'DRIFT',compared};
}
