// QA-only, immutable list of fixed deployment proposals. The three service
// receipts are retained in order and restored in reverse order. The interface
// proposal needs the empty VE and a management probe, never the HTTP fixture.
import {change,hash} from '../lib/live-verify.mjs';
import {serviceBatch,editBatch} from './wizard-ltm-qualification.mjs';
import {profileBatch,attachBatch} from './wizard-profile-qualification.mjs';
import {networkBatches,interfaceBatch} from './wizard-network-qualification.mjs';

export const fixtureGroups=Object.freeze({
 service:Object.freeze([serviceBatch,editBatch,attachBatch]),
 ssl:Object.freeze([profileBatch]),
 network:networkBatches,
 interface:Object.freeze([interfaceBatch]),
 priority:Object.freeze([change])
});
export const platforms=Object.freeze(['win32','linux','docker']);
export const profiles=Object.freeze(['asm,ltm','apm,ltm']);

// Enumerate the *required* batches. Nothing in the manifest is evidence of
// a run. Callers supply observations only after validating their own journals.
export function requiredBatches(){
 return platforms.flatMap(platform=>profiles.flatMap(modules=>
  Object.entries(fixtureGroups).flatMap(([group,changes])=>changes.map((proposal,index)=>({
   platform,modules,group,index,digest:hash(proposal)
  })))));
}
