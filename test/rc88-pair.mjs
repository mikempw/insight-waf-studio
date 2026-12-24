// Diagnostic only. The attended rc58 reader authenticates the manifest against
// the pinned archive, compares both journals and repeats the VM mapping check.
// These digests are commitments to its observations, never recovery receipts.
import assert from 'node:assert/strict';
import {createHash} from 'node:crypto';
import {diagnoseUpdates} from '../lib/update-signals.mjs';
import {driftReport} from '../lib/drift-diagnosis.mjs';
import {compareHistory,compareBaseline} from './rc58-review.mjs';

const hash=data=>createHash('sha256').update(JSON.stringify(data)).digest('hex');
const uuid=/^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$/;
export function comparePair(input){
 // Avoid serializing assertion diffs containing private identities or captures.
 try{return compare(input)}
 catch{throw Error('Prospective pair comparison failed. Retain both holds.')}
}

function compare({challenge,started,finished,anchor,incident,targets,mapping,first,runtime,last,previous}){
 assert.ok(typeof challenge==='string'&&uuid.test(challenge)&&challenge!==previous.challenge);
 assert.ok([previous.finished,started,finished].every(Number.isSafeInteger)&&
  previous.finished>0&&started>previous.finished&&finished>started&&finished-started<60000);
 for(const pair of [targets,mapping,first,runtime,last])assert.ok(Array.isArray(pair)&&pair.length===2);
 const archived=[],states=[],samples=[];
 const profiles=Array.from(targets,(target,i)=>{
  const {id,name,host,mac,running}=target;
  assert.equal(mapping[i],name+'\n'+mac);
  const profile=diagnoseUpdates(target,first[i],runtime[i],last[i]);
  assert.ok(['RAW_MATCH','SOFTWARE_UPDATE_STATUS_ONLY'].includes(profile.reason));
  const configured=first[i].split('\n')[0];
  const fields=configured.split(' ');
  // Only reconstruct the *archived* line to authenticate the unchanged
  // scoped hashes. The prospective state always includes the actual raw hash.
  fields[6]=running;
  archived.push(compareBaseline(target,fields.join(' '),runtime[i],fields.join(' ')));
  states.push([id,name,host,mac,mapping[i],configured,runtime[i],profile.resolvers]);
  samples.push([first[i],runtime[i],last[i]]);
  return profile;
 });
 compareHistory(previous,anchor,incident,archived);
 const stateDigest=hash(['rc88/state',anchor,incident,previous.evidence,states]);
 const evidence=hash(['rc88/observation',stateDigest,challenge,started,finished,samples]);
 return {...driftReport(profiles),purpose:'prospective-pair',challenge,started,finished,stateDigest,evidence,
  historicalBaselineMatched:profiles.every(p=>p.historicalBaselineMatched),scopedBaselineMatched:true,
  configuredObjects:0,runtimeObjects:0,exclusiveWriterProven:false,serviceRecoveryVerified:false};
}
