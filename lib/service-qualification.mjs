// Fixed lab matrix. Neither historical traffic nor staged inverses qualify a release.
import {isDeepStrictEqual} from 'node:util';

export const serviceIds=Object.freeze(['v4-http','v4-tls','v6-http','v6-tls']);
export const stages=Object.freeze(['setup','setup-cleanup','edit','edit-cleanup','inverse','inverse-cleanup']);
const profiles=['asm,ltm','apm,ltm'];
const suite='22efb2e7b292f26af6fe67ea3747e62e72fc834595c25fcd2cbbfabec45c380f';
const version='17.5.1.6',build='0.0.25';
function requireEvidence(ok){if(!ok)throw Error('Service evidence incomplete')}

export function serviceQualification(rows,history){
 const accepted=serviceIds.flatMap(id=>stages.map(stage=>id+'/'+stage));
 requireEvidence(Array.isArray(rows)&&rows.length===profiles.length);
 const prior=history.pair.filter(trial=>trial.fault===false);
 requireEvidence(prior.length===1&&isDeepStrictEqual(prior[0].order,[
  'CANARY_HEALTHY','EXPAND','FOLLOWER_RESTORED','CANARY_RECHECKED','CANARY_RESTORED']));
 const devices=prior[0].devices;
 requireEvidence(devices.length===profiles.length);
 const cases=[];
 for(const modules of profiles){
  const matches=rows.filter(row=>row.modules===modules);
  requireEvidence(matches.length===1&&isDeepStrictEqual(matches[0],{
   result:'OBSERVED',version,build,modules,risk:'REVIEW',explicitTag:'TAG_01070061',
   suite,accepted,unchanged:true,outcome:'VALIDATED_ONLY',rollbackVerified:false,deploymentEnabled:false
  }));
  const archive=devices.filter(d=>d.modules===modules);
  const d=archive[0];
  requireEvidence(archive.length===1&&d.version===version&&d.build===build&&d.scenario==='normal'&&
   d.approval==='fixture-only'&&d.result==='REHEARSED'&&d.restored===true&&d.deploymentEnabled===false&&
   isDeepStrictEqual(d.events,['APPROVED','STARTED','APPLYING','APPLIED','PROBED','RESTORING','RESTORED','VERIFIED'])&&
   isDeepStrictEqual(d.samples,{baseline:'A'.repeat(16),changed:'B'.repeat(16),restored:'A'.repeat(16)}));
  for(const id of serviceIds){
   cases.push({modules,id,acceptedStages:stages.length,previousHttpTrial:id==='v4-http'?'RC50':'NONE',
    currentRuntime:'UNTESTED',deploymentEnabled:false});
  }
 }
 return {version,build,cases,acceptedBatches:rows.length*accepted.length,expectedBatches:48,
  validationOnly:true,priorHttpRestorations:devices.length,currentRuntimeRestorations:0,
  currentRuntimeRequired:cases.length,productionQualified:false};
}

export function inverseQualification(rows){
 const suite='ac8da6aab74630d6ac01d6dd17b1db54add47d03d5ee4122fe6dd93e3702f76f';
 const stages=['post','post-cleanup','restore','restore-cleanup'];
 const accepted=serviceIds.flatMap(id=>stages.map(stage=>id+'/'+stage));
 validateMatrix(rows,suite,accepted);
 return {version,build,acceptedBatches:profiles.length*accepted.length,
  validationOnly:true,independentRestoreBatches:profiles.length*serviceIds.length*2,
  currentRuntimeRequired:profiles.length*serviceIds.length,currentRuntimeRestorations:0,
  rollbackVerified:false,productionQualified:false};
}

function validateMatrix(rows,suite,accepted){
 requireEvidence(Array.isArray(rows)&&rows.length===profiles.length);
 for(const modules of profiles){
  const matches=rows.filter(r=>r.modules===modules);
  requireEvidence(matches.length===1&&isDeepStrictEqual(matches[0],{
   result:'OBSERVED',version,build,modules,risk:'REVIEW',explicitTag:'TAG_01070061',
   suite,accepted,unchanged:true,outcome:'VALIDATED_ONLY',rollbackVerified:false,deploymentEnabled:false
  }));
 }
}

export function cleanupQualification(generated,controller){
 const names=['v4-after-1','v4-after-2','v4-after-3','v4-after-4','v4-after-5',
  'shared-after-6','shared-after-7','v6-after-1','v6-after-2','v6-after-3','v6-after-4','v6-after-5'];
 const accepted=stages=>names.flatMap(id=>stages.map(stage=>id+'/'+stage));
 validateMatrix(generated,'950ed121542cbe4b1cf092a80ec0a246cf7e70c11cdee5896e651b398e3b43eb',
  accepted(['residual','resume-cleanup']));
 validateMatrix(controller,'6f8f18e298727db1d85f57e9e0d071b50844273bdb4135d28bc9f1846de3d73d',
  accepted(['checkpoint','controller-cleanup']));
 return {version,build,acceptedBatches:profiles.length*names.length*4,statesPerOrder:names.length,
  historicalBaselineMatched:false,driftedProfiles:['asm,ltm'],
  validationOnly:true,rollbackVerified:false,currentRuntimeRestorations:0,productionQualified:false};
}
