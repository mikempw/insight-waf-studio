// Local qualification diagnostics only. The historical HTTP probe and the
// signed paired exercise have different schedules and cannot be spliced.
import {createHash} from 'node:crypto';
import {assessHaContinuity} from '../lib/ha-continuity.mjs';
import {assessSessions,phases,counts} from '../lib/ha-session.mjs';
import {assessPair} from '../lib/ha-paired.mjs';
import recorded from './rc52-live.json' with {type:'json'};

const limits={deploymentEnabled:false,reentryAuthorized:false,productionQualified:false};
const pin='a47f13044cba6382ebcae240f0678e6ea7775463f74c3c7222e53893f91aadce';
const failed=(values,predicate)=>values.flatMap((value,i)=>predicate(value)?[]:[i+1]);

export function historicalContinuity(){
 const evidence='RC.52';
 const ha=recorded.ha;
 if(createHash('sha256').update(JSON.stringify(ha)??'').digest('hex')!==pin)
  return {...limits,evidence,status:'HOLD',blockers:['historical_record_changed']};
 const assessment=assessHaContinuity(ha);
 return {...limits,evidence,...assessment,
  missedRequests:failed([...ha.duringPause],value=>value==='B'),
  heartbeatGapSeconds:ha.heartbeatGapSeconds,timeoutSeconds:ha.timeoutSeconds,
  dualActiveAtRejoin:ha.resumeRoles.every(role=>role==='active')};
}

// Only report measurements for a verified envelope. An invalid session
// prevents correlation even if the fresh-request observer appears healthy.
export function pairedContinuity(context,sessions,observation){
 const hold=blockers=>({...limits,status:'HOLD',blockers});
 const persistent=assessSessions(context,sessions);
 if(persistent.status!=='CONSISTENT')return hold(persistent.blockers);
 const pair=assessPair(context,sessions,observation);
 if(pair.freshRequests!==80||pair.establishedExchanges!==persistent.observations)
  return hold(pair.blockers.length?pair.blockers:['unconfirmed_sample_counts']);
 const {samples}=JSON.parse(observation.payload);
 const summary={};
 let start=0;
 for(const [index,phase] of phases.entries()){
  const count=counts[index],batch=samples.slice(start,start+count);
  const backend=phase==='RESTORED'?'A':'B';
  const [first,second]=phase==='BEFORE'?['active','standby']:
   phase==='LOSS'?['fenced','active']:['standby','active'];
  const sync=phase==='LOSS'?'isolated':'in-sync';
  summary[phase]={attempts:count,establishedExchanges:count*persistent.connections,
   failedRequests:failed(batch,r=>r.backend===backend&&r.received-r.sent<=400),
   roleFailures:failed(batch,r=>r.roles?.[0]===first&&r.roles?.[1]===second&&r.roles.length===2),
   syncFailures:failed(batch,r=>r.sync===sync)};
  start+=count;
 }
 const blockers=[...pair.blockers];
 const contradiction=Object.values(summary).some(p=>p.failedRequests.length||p.roleFailures.length||p.syncFailures.length);
 if(!blockers.length&&(pair.status!=='CONSISTENT'||contradiction))blockers.push('inconsistent_observations');
 return {...limits,status:blockers.length?'HOLD':'CONSISTENT',blockers,summary};
}
