// Compare attended RC88 pair observations only. The reader authenticates the
// original inventory, archived history and scoped hashes before producing
// each sample. A digest is a consistency check, never proof of custody.
// No result is an RC58 observation, signed disposition, lock or write grant.
import {createHash} from 'node:crypto';
import {isDeepStrictEqual,types} from 'node:util';
import {exactFields} from './incident-review.mjs';
import {driftReport} from './drift-diagnosis.mjs';

const hash=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
const digest=value=>typeof value==='string'&&/^[a-f0-9]{64}$/.test(value);
const uuid=value=>typeof value==='string'&&/^[a-f0-9]{8}-[a-f0-9]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(value);
const limits={quarantines:2,historicalRecoveryVerified:false,exclusiveWriterProven:false,
 serviceRecoveryVerified:false,rollbackVerified:false,reentryAuthorized:false,deploymentEnabled:false};
const check=ok=>{if(!ok)throw Error('Prospective evidence unconfirmed. Retain both holds.')};
function exact(object,names){
 check(!types.isProxy(object)&&exactFields(object,names.split(' ')));
}
function pair(values){
 check(!types.isProxy(values)&&Array.isArray(values)&&Object.getPrototypeOf(values)===Array.prototype&&
  values.length===2&&Reflect.ownKeys(values).length===3);
 for(const i of [0,1]){
  const field=Object.getOwnPropertyDescriptor(values,i);
  check(field?.enumerable&&Object.hasOwn(field,'value'));
 }
}
function profile(p,index){
 exact(p,'modules reason historicalBaselineMatched resolvers updateLog');
 check(p.modules===['asm,ltm','apm,ltm'][index]&&['NONE','PRESENT'].includes(p.resolvers));
 check(p.reason==='RAW_MATCH'?p.historicalBaselineMatched===true:
  p.reason==='SOFTWARE_UPDATE_STATUS_ONLY'&&p.historicalBaselineMatched===false);
 const log=p.updateLog;
 exact(log,'sources matchingLines resolutionErrors transportErrors tlsErrors');
 check(Object.values(log).every(n=>Number.isSafeInteger(n)&&!Object.is(n,-0)&&n>=0&&n<=9999999)&&
  log.sources<=19&&log.matchingLines<=log.sources*1048576&&
  [log.resolutionErrors,log.transportErrors,log.tlsErrors].every(n=>n<=log.matchingLines));
}
function sample(s){
 exact(s,'result purpose version build profiles unchanged quarantines status historicalRecoveryVerified '+
  'reentryAuthorized deploymentEnabled challenge started finished stateDigest evidence historicalBaselineMatched '+
  'scopedBaselineMatched configuredObjects runtimeObjects exclusiveWriterProven serviceRecoveryVerified');
 pair(s.profiles);
 s.profiles.forEach(profile);
 const {challenge,started,finished,stateDigest,evidence}=s;
 check(uuid(challenge)&&digest(stateDigest)&&digest(evidence)&&stateDigest!==evidence);
 check([started,finished].every(Number.isSafeInteger)&&started>0&&started<finished&&finished-started<60000);
 check(isDeepStrictEqual(s,{...driftReport(s.profiles),purpose:'prospective-pair',challenge,started,finished,
  stateDigest,evidence,historicalBaselineMatched:s.profiles.every(p=>p.historicalBaselineMatched),
  scopedBaselineMatched:true,configuredObjects:0,runtimeObjects:0,exclusiveWriterProven:false,serviceRecoveryVerified:false}));
}
const identity=s=>s.profiles.map(({modules,reason,resolvers})=>[modules,reason,resolvers]);
function pairedSamples(samples){
 pair(samples);
 samples.forEach(sample);
 const [a,b]=samples;
 check(a.challenge!==b.challenge&&a.evidence!==b.evidence&&a.finished<b.started);
 check(a.stateDigest===b.stateDigest&&isDeepStrictEqual(identity(a),identity(b)));
}
// An archive brackets two disk streams. It can take longer than a prospective
// baseline and may be inspected long after capture. Never issue a fresh
// observation or imply the guest was restored from these saved samples.
export function assertArchiveSamples(samples,state,now=Date.now()){
 pairedSamples(samples);
 const [a,b]=samples;
 check(a.stateDigest===state&&b.finished-a.started<=1800000&&
  Number.isSafeInteger(now)&&b.finished<=now);
}
function receipt(samples){
 pairedSamples(samples);
 const [a,b]=samples;
 check(b.finished-a.started<120000);
 return {schema:1,purpose:'prospective-baseline',result:'OBSERVED',status:'HOLD',started:a.started,finished:b.finished,
  stateDigest:a.stateDigest,evidence:hash(['rc88/prospective-baseline',samples]),
  profiles:a.profiles.map(({modules,reason})=>({modules,reason})),historicalBaselineMatched:a.historicalBaselineMatched,
  scopedBaselineMatched:true,...limits,samples:structuredClone(samples)};
}
function fresh(value,now){
 check(Number.isSafeInteger(now)&&now>=value.finished&&now-value.finished<=10000);
}
export function prospectiveReceipt(samples,now=Date.now()){
 const value=receipt(samples);
 fresh(value,now);
 return value;
}
function checked(value){
 exact(value,'schema purpose result status started finished stateDigest evidence profiles historicalBaselineMatched '+
  'scopedBaselineMatched quarantines historicalRecoveryVerified exclusiveWriterProven serviceRecoveryVerified '+
  'rollbackVerified reentryAuthorized deploymentEnabled samples');
 pair(value.profiles);
 for(const p of value.profiles)exact(p,'modules reason');
 const expected=receipt(value.samples);
 check(isDeepStrictEqual(value,expected));
 return expected;
}
function compare(first,second,now,archived,pin){
 const a=checked(first),b=checked(second);
 fresh(b,now);
 if(archived)check(digest(pin)&&hash(first)===pin);
 else check(now-a.started<3600000);
 check(a.finished<b.started&&a.evidence!==b.evidence);
 const samples=[...a.samples,...b.samples];
 for(const key of ['challenge','evidence'])check(new Set(samples.map(s=>s[key])).size===4);
 const stateMatched=a.stateDigest===b.stateDigest;
 // A changed archive is diagnostic only. Never let inconsistent labels
 // accompany an identical raw state, even with a matching archive pin.
 if(stateMatched)check(isDeepStrictEqual(identity(a.samples[0]),identity(b.samples[0])));
 else check(archived);
 return {schema:1,purpose:'prospective-comparison',result:'OBSERVED',status:'HOLD',
  version:'17.5.1.6',build:'0.0.25',started:a.started,finished:b.finished,
  evidence:hash(['rc88/prospective-comparison',archived,a.evidence,b.evidence]),
  profiles:b.profiles,historicalBaselineMatched:b.historicalBaselineMatched,
  scopedBaselineMatched:true,stateMatched,archived,...limits};
}
export function compareProspective(first,second,now=Date.now()){
 return compare(first,second,now,false);
}
// Supply the retained SHA-256 from separate trusted custody. No caller may
// derive the trusted pin from the candidate file while verifying it.
export function compareArchivedProspective(first,second,pinnedFirstDigest,now=Date.now()){
 return compare(first,second,now,true,pinnedFirstDigest);
}
