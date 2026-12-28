// Validate the public stage 1 transcript after private grant, time, host
// restoration and journal checks. Shape and coverage cannot attest origin.
import {isDeepStrictEqual as same} from 'node:util';
import {hash} from '../lib/live-verify.mjs';
import {fixtureGroups,platforms,profiles} from './scope106.mjs';

const waves={core:['service'],edges:['interface','ssl','network','priority']};
function expectedBatches(groups){
 return groups.flatMap(group=>fixtureGroups[group].map((proposal,index)=>{
  // Stacking an edit temporarily covers the preceding retained receipt.
  // Restoring the edit must return its parent to RETAINED before rollback.
  const covered=group==='service'&&index<fixtureGroups.service.length-1;
  const history=['REVIEWED','DISPATCHING','RETAINED',...(covered?['COVERED','RETAINED']:[]),'RESTORING','RESTORED'];
  const samples=group==='interface'?Array(4).fill('MANAGEMENT'):
   [...(group==='priority'?'AABA':'AAAA')].map(x=>x.repeat(16));
  return {group,index,digest:hash(proposal),history,replayRejected:true,samples};
 }));
}
const expected=platforms.flatMap(platform=>profiles.flatMap(modules=>
 Object.entries(waves).map(([wave,groups])=>({
  result:'OBSERVED',status:'OBSERVED',platform,modules,version:'17.5.1.6',build:'0.0.25',
  wave,cleanup:true,productionApproved:false,batches:expectedBatches(groups)
 }))));

export function validate106(results){
 if(!Array.isArray(results)||results.length!==expected.length)return false;
 const remaining=new Set(expected);
 for(const run of results){
  const match=expected.find(row=>same(row,run));
  if(!match||!remaining.delete(match))return false;
 }
 return remaining.size===0;
}
