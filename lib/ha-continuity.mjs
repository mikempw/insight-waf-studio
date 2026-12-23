// Read-only diagnosis of the fixed RC.52 HA exercise. Snapshot hashes describe
// the service scope. No established connections were tracked across the pause.
import {createHash} from 'node:crypto';

const empty=createHash('sha256').update('').digest('hex');
const sequence=['empty','before','changed','failback','switched','restored','clean'];
const same=(a,b)=>a.digest===b.digest&&a.local[0]===b.local[0]&&a.local[1]===b.local[1];
function check(value){if(!value)throw Error('Invalid RC.52 HA observation')}
function pair(roles){
 return Array.isArray(roles)&&roles.length===2&&[roles[0],roles[1]].every(r=>r==='active'||r==='standby');
}

export function assessHaContinuity(ha){
 const {version,build,modules,duringPause,resumeRoles,heartbeatGapSeconds,timeoutSeconds,phases}=ha;
 check(version==='17.5.1.6'&&build==='0.0.25'&&modules==='ltm');
 check(typeof duringPause==='string'&&/^[ABX]{32}$/.test(duringPause)&&pair(resumeRoles));
 check(Number.isFinite(heartbeatGapSeconds)&&heartbeatGapSeconds>=0&&timeoutSeconds===3.1);
 check(Array.isArray(phases)&&phases.length===sequence.length);
 const blockers=[];
 for(const [i,p] of phases.entries()){
  check(p.phase===sequence[i]&&p.action==='inspect'&&p.which==='1'&&p.result==='OBSERVED'&&
   p.deploymentEnabled===false&&typeof p.matched==='boolean'&&pair(p.roles));
  check(Array.isArray(p.local)&&p.local.length===2&&
   [p.digest,...p.local].every(s=>typeof s==='string'&&/^[a-f0-9]{64}$/.test(s)));
  if(i>0&&i<6)check(typeof p.samples==='string'&&/^[ABX]{16}$/.test(p.samples));
  else check(!Object.hasOwn(p,'samples'));
  if(p.roles.join(',')!==(i<4?'standby,active':'active,standby'))blockers.push('election_'+p.phase);
 }
 const [initial,before,changed,failback,switched,restored,clean]=phases;
 const failedAttempts=[...duringPause].filter(x=>x==='X').length;
 if(failedAttempts)blockers.push('request_loss');
 if(duringPause.includes('A'))blockers.push('wrong_backend');
 if(heartbeatGapSeconds>=timeoutSeconds)blockers.push('heartbeat_timeout');
 if(resumeRoles[0]===resumeRoles[1])blockers.push(resumeRoles[0]==='active'?'dual_active':'no_active');
 if(!phases.every(p=>p.matched))blockers.push('peer_mismatch');
 if(![initial,clean].every(p=>p.digest===empty&&p.local.every(s=>s===empty)))blockers.push('inventory');
 if(before.digest===empty||changed.digest===empty||before.digest===changed.digest||
    before.local.some((s,i)=>s===empty||changed.local[i]===empty||s===changed.local[i]))blockers.push('unproven_change');
 if(!same(changed,failback)||!same(changed,switched))blockers.push('handoff_drift');
 if(before.samples!=='A'.repeat(16)||![changed,failback,switched].every(p=>p.samples==='B'.repeat(16)))
  blockers.push('phase_traffic');
 const configurationRestored=before.matched&&restored.matched&&same(before,restored)&&before.digest!==empty&&
  !before.local.includes(empty);
 const serviceRecovered=before.samples==='A'.repeat(16)&&restored.samples===before.samples;
 if(!configurationRestored)blockers.push('inverse_drift');
 if(!serviceRecovered)blockers.push('restored_traffic');
 blockers.push('established_sessions_unobserved');
 return {status:'HOLD',attempts:duringPause.length,failedAttempts,configurationRestored,
  serviceRecovered,establishedSessionsVerified:false,deploymentEnabled:false,blockers};
}
