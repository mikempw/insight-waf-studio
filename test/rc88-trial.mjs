// Fixed validation-only trial. No proposal, address, approval, or executable
// comes from an MCP caller. Its result never changes either incident.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {exactFields} from '../lib/incident-review.mjs';
import {reviewPair} from './rc58-review.mjs';
import {comparePair} from './rc88-pair.mjs';
import {prefixes} from './rc60-prefix.mjs';
import {services} from './rc63-services.mjs';
import {inverses} from './rc70-inverse.mjs';
import serviceReference from './rc63-live.json' with {type:'json'};
import inverseReference from './rc70-live.json' with {type:'json'};

const hash=value=>createHash('sha256').update(JSON.stringify(value)).digest('hex');
const engine=()=>createHash('sha256').update(readFileSync('offline/bin/linux-x86_64/bigip-offline')).digest('hex');
const check=condition=>{if(!condition)throw Error('Pair qualification unconfirmed. Preserve both holds.')};
const stages=[services(),inverses()];
const digests=['22efb2e7b292f26af6fe67ea3747e62e72fc834595c25fcd2cbbfabec45c380f',
 'ac8da6aab74630d6ac01d6dd17b1db54add47d03d5ee4122fe6dd93e3702f76f'];
function expected(device,stage){
 const rows=stages[stage];
 check(hash(rows.map(row=>row.commands))===digests[stage]);
 const result={result:'OBSERVED',version:'17.5.1.6',build:'0.0.25',modules:['asm,ltm','apm,ltm'][device],
  risk:'REVIEW',explicitTag:'TAG_01070061',suite:digests[stage],accepted:rows.map(r=>r.id+'/'+r.stage),
  unchanged:true,outcome:'VALIDATED_ONLY',rollbackVerified:false,deploymentEnabled:false};
 assert.deepEqual(result,[serviceReference,inverseReference][stage][device]);
 return result;
}
const digest=x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x);
function validateSample(s){
 check(exactFields(s,('result purpose version build profiles unchanged quarantines status historicalRecoveryVerified '+
  'reentryAuthorized deploymentEnabled challenge started finished stateDigest evidence historicalBaselineMatched '+
  'scopedBaselineMatched configuredObjects runtimeObjects exclusiveWriterProven serviceRecoveryVerified').split(' ')));
 check(typeof s.challenge==='string'&&/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/.test(s.challenge));
 check(Array.isArray(s.profiles)&&s.profiles.length===2);
 for(const profile of s.profiles){
  check(exactFields(profile,['modules','historicalBaselineMatched','reason','resolvers','updateLog'])&&
   ['NONE','PRESENT'].includes(profile.resolvers));
  const log=profile.updateLog;
  check(exactFields(log,['sources','matchingLines','resolutionErrors','transportErrors','tlsErrors'])&&
   Object.values(log).every(n=>Number.isSafeInteger(n)&&n>=0&&n<=9999999)&&log.sources<=19&&
   log.matchingLines<=log.sources*1048576&&
   [log.resolutionErrors,log.transportErrors,log.tlsErrors].every(n=>n<=log.matchingLines));
 }
}
const identities=sample=>sample.profiles.map(({modules,reason,resolvers})=>({modules,reason,resolvers}));
export function trialSummary(samples,batches,engineDigest){
 check(digest(engineDigest)&&Array.isArray(samples)&&Array.isArray(batches)&&samples.length===3&&batches.length===4);
 const first=samples[0],last=samples.at(-1);
 for(const [i,s] of samples.entries()){
  validateSample(s);
  assert.deepEqual(identities(s),identities(first));
  check(s.result==='OBSERVED'&&s.purpose==='prospective-pair'&&s.status==='HOLD'&&s.version==='17.5.1.6'&&s.build==='0.0.25'&&
   s.quarantines===2&&s.scopedBaselineMatched===true&&s.configuredObjects===0&&s.runtimeObjects===0&&s.unchanged===true&&
   s.historicalRecoveryVerified===false&&s.serviceRecoveryVerified===false&&s.exclusiveWriterProven===false&&
   s.reentryAuthorized===false&&s.deploymentEnabled===false&&s.stateDigest===first.stateDigest&&
   [s.stateDigest,s.evidence].every(digest)&&
   [s.started,s.finished].every(Number.isSafeInteger)&&s.started>0&&s.finished>s.started&&s.finished-s.started<60000&&
   (!i||s.started>samples[i-1].finished));
  assert.deepEqual(s.profiles.map(p=>p.modules),['asm,ltm','apm,ltm']);
  check(s.profiles.every(p=>p.reason==='RAW_MATCH'?p.historicalBaselineMatched===true:
   p.reason==='SOFTWARE_UPDATE_STATUS_ONLY'&&p.historicalBaselineMatched===false));
  check(s.historicalBaselineMatched===s.profiles.every(p=>p.historicalBaselineMatched));
 }
 check(last.finished-first.started<=1800000&&new Set(samples.map(s=>s.challenge)).size===3&&
  new Set(samples.map(s=>s.evidence)).size===3);
 for(const [i,b] of batches.entries())assert.deepEqual(b,expected(Math.floor(i/2),i%2));
 return {result:'OBSERVED',purpose:'prospective-validation',status:'HOLD',version:first.version,build:first.build,
  started:first.started,finished:last.finished,profiles:first.profiles.map(({modules,reason})=>({modules,reason})),
  evidence:hash(['rc88/trial',engineDigest,samples,batches]),suites:digests.slice(),validationOnly:true,
  batches:batches.reduce((n,r)=>n+r.accepted.length,0),negativeControls:batches.length,
  unchanged:true,scopedBaselineMatched:true,historicalBaselineMatched:first.historicalBaselineMatched,
  quarantines:2,historicalRecoveryVerified:false,exclusiveWriterProven:false,rollbackVerified:false,
  serviceRecoveryVerified:false,reentryAuthorized:false,deploymentEnabled:false};
}

export function pairObserver(host,pins,sockets,anchor,args,validationOnly=false){
 const samples=[];
 let bindings;
 const observe=()=>{
  const sample=reviewPair(host,pins,sockets,anchor,input=>{
   const report=comparePair(input);
   bindings=input.targets.map((t,i)=>({host:t.host,modules:t.modules,
    snapshot:input.first[i].split('\n')[0].split(' ').slice(2).join(' ')}));
   return report;
  },validationOnly);
  validateSample(sample);
  check(sample.profiles.map(p=>p.modules).join('/')==='asm,ltm/apm,ltm'&&
   (!samples.length||samples[0].stateDigest===sample.stateDigest));
  if(samples.length){
   const previous=samples.at(-1);
   assert.deepEqual(identities(sample),identities(previous));
   check(sample.started>previous.finished&&sample.finished-samples[0].started<=1800000&&
    samples.every(r=>r.challenge!==sample.challenge&&r.evidence!==sample.evidence));
  }
  samples.push(sample);
 };
 function bind(i){
  check(i===0||i===1);
  const binding=bindings[i];
  const transport=['-S',sockets[i],'-oBatchMode=yes','-oProxyCommand=false',...args.slice(0,-1),'root@'+binding.host];
  return [transport,binding];
 }
 return {samples,observe,bind};
}

export async function pairTrial88(host,pins,sockets,anchor,args,script){
 const {samples,observe,bind}=pairObserver(host,pins,sockets,anchor,args,true);
 const batches=[],engineDigest=engine();
 observe();
 for(let i=0;i<2;i++){
  const [transport,binding]=bind(i);
  for(const [j,suite] of [true,'inverse70'].entries()){
   const reference=expected(i,j);
   check(engine()===engineDigest);
   const actual=await prefixes(transport,script,suite,binding);
   assert.deepEqual(actual,reference);
   check(engine()===engineDigest);
   batches.push(actual);
  }
  observe();
 }
 return trialSummary(samples,batches,engineDigest);
}
