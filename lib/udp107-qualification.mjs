// Fixed single-protocol listener. Its prerequisite VLAN exists before
// review. Creation/removal of the lab VLAN never enters a controller plan.
import {createHash} from 'node:crypto';
import {readFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {pairedUdp107} from '../public/ve-scope107.mjs';
import {udp107} from './udp107-inventory.mjs';

const hash=data=>createHash('sha256').update(data).digest('hex');
const digest=s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s);
const check=ok=>{if(!ok)throw Error('UDP_UNQUALIFIED')};
const key='gtm listener /Common/studio_dns_udp';
const proposal='cd2053464ce88f26f779b162f9f3e28272c874b426ed01258fa00cd7740bf100';
const inverse='f79ab3322c073520c854a2b1e48fd0a08c759ee2d9ca8bd00a7d5d583297f802';
const fixtureProposal='4005dae46eaba108a7e04d7b042d09574736dd89f8ebe8829fd799f5728c8586';
const fixtureInverse='82fd75928879cd2b174c815d25ff11a18e2f047626c3265f5ba6cd8711b145f0';
check(hash(udp107.change)===proposal&&hash(udp107.undo)===inverse&&
 hash(udp107.vlan)===fixtureProposal&&hash(udp107.unvlan)===fixtureInverse);
export const udpRow107=Object.freeze({module:'gtm',task:'DNS listener',kind:'gtm listener',
 object:'/Common/studio_dns_udp',value:'/Common/studio_client',address:'192.0.2.53',
 key,command:udp107.change,extension:true,create:true,family:'paired107',id:'udp'});
export const udpTrialScope='81d7998acdbfcbbab5f82a27a2e640adfc46039377400294dead099e001beec8';
export const udpMissing='REJECTED 01020036:3';
const pin='7338e708be6efde6fd95d1e55564849082be246ea6a776ffd87d7c4ac4cff496';
const events=['READY VLAN','BASELINE','READY CREATE','READBACK','INVERSE_VALIDATED','READY DELETE',
 'BASELINE_RESTORED','READY UNVLAN','RESTORED'];

export function qualifiedUdp(rows,undo){
 check(arguments.length===2&&pairedUdp107===true&&same(rows,[udpRow107])&&same(undo,[udp107.undo])&&
  digest(pin)&&digest(udpTrialScope)&&/^REJECTED 01[0-9a-fA-F]{6}:3$/.test(udpMissing));
 const raw=readFileSync(new URL('../evidence/udp-107-live.json',import.meta.url),'utf8').replaceAll('\r\n','\n');
 check(hash(raw)===pin);
 const record=JSON.parse(raw),{trials}=record;
 check(same(record,{version:'1.07',trials})&&Array.isArray(trials)&&trials.length===2&&trials[0].grant!==trials[1].grant);
 const slots=new Set([1,2]);
 let previous=0;
 for(const t of trials){
  const {slot,source,grant,trial,started,guards,finished}=t;
  check(slots.delete(slot)&&typeof source==='string'&&/^[a-f0-9]{40}$/.test(source)&&digest(grant)&&digest(trial)&&
   trials.every(row=>row.grant!==trial)&&Array.isArray(guards)&&guards.length===6);
  const times=[previous,started,...guards,finished];
  check(times.every((stamp,j)=>Number.isSafeInteger(stamp)&&(!j||stamp>times[j-1]))&&
   [15000,7000,2000,15000,20000].every((ms,i)=>guards[i+1]-guards[i]>=ms)&&
   finished-guards[5]>=3000&&finished-started<2700000);
  previous=finished;
  check(same(t,{source,slot,disposableCopy:true,grant,trial,started,guards,finished,
   grantClosed:true,managementRestored:true,baselineMatched:true,result:{
    result:'OBSERVED',status:'RESTORED',version:'17.5.1.6',build:'0.0.25',modules:'gtm,ltm',family:'udp',
    scope:udpTrialScope,proposal,inverse,fixtureProposal,fixtureInverse,missingDnsProfile:udpMissing,events,
    postStateInverse:'CLEAN',gtmSavedRestored:true,cleanup:true,disposableCopy:true,trafficVerified:false,
    rollbackVerified:true,productionApproved:false,deploymentEnabled:false}}));
 }
 return true;
}
