// Local planning data only. No subscriber identities, event payloads,
// destination addresses, credentials or commands are needed for a review.
import {taskEvidence} from './task-evidence.mjs';

const check=(ok,message)=>{if(!ok)throw Error(message)};
function exact(obj,keys){
 const fields=keys.split(' ');
 check(obj&&typeof obj==='object'&&Object.getPrototypeOf(obj)===Object.prototype&&
  Reflect.ownKeys(obj).length===fields.length&&fields.every(k=>Object.hasOwn(obj,k)),
  'Use exactly the fields in the example. Omit credentials, event contents and subscriber data.');
}
const name=s=>typeof s==='string'&&/^[A-Za-z][A-Za-z0-9_-]{0,62}$/.test(s);
function path(s){
 check(typeof s==='string'&&s.startsWith('/Common/')&&name(s.slice(8)),'Enter a named /Common/ reference.');
}
function inventory(list){
 check(Array.isArray(list)&&list.length<=64,'Provide a list of up to 64 object paths.');
 for(const value of list)path(value);
 check(new Set(list.map(s=>s.toLowerCase())).size===list.length,'Remove duplicate or ambiguous inventory names.');
}
function flags(...values){
 check(values.every(v=>typeof v==='boolean'),'Use true or false for each switch.');
}
function count(n,min=0){
 check(Number.isSafeInteger(n)&&n>=min,'Use whole numbers of at least '+min+'.');
}
const amount=(n,unit)=>n+' '+unit+(n===1?'':'s');
function origin(source){
 check(['synthetic','manual'].includes(source),'Label each sample synthetic or manual.');
 return source==='synthetic'?'Synthetic example':'Manually entered sample';
}
function freeze(value){
 if(value&&typeof value==='object'){
  Object.values(value).forEach(freeze);
  Object.freeze(value);
 }
 return value;
}
function task(module,task,example,scope,assess){
 const hint=taskEvidence(module,task);
 return Object.freeze({module,task,example:freeze(example),review(input){
  const result={module,task,changes:[],blockers:[],warnings:[scope,hint.next],restore:[],
   nativeVerified:false,rollbackVerified:false,deploymentEnabled:false,productionApproved:false};
  assess(input,result);
  result.status=result.blockers.length?'BLOCK':'REVIEW';
  return result;
 }});
}
function compare(input,result,keys,inspect){
 const {before,after}=input;
 for(const [state,phase] of [[before,'original'],[after,'proposed']]){
  exact(state,keys);
  inspect(state,phase);
 }
 for(const key of keys.split(' ')){
  if(before[key]===after[key])continue;
  result.changes.push(key+' from '+before[key]+' to '+after[key]+'.');
  result.restore.push('Restore '+key+' to '+before[key]+'.');
 }
 if(!result.changes.length)result.blockers.push('The proposed settings match the original settings.');
 result.restore.unshift('Preserve the original settings privately and confirm the active configuration still matches before changing it.');
}
function reference(result,list,value,phase){
 path(value);
 if(!list.includes(value))result.blockers.push('The '+phase+' reference '+value+' is missing from the supplied inventory.');
}

const subscriber=task('pem','Subscriber profile',{
 policies:['/Common/regular','/Common/limited'],addressesShared:true,drainPlanned:true,
 before:{identity:'session',policy:'/Common/regular',fallback:'/Common/limited',idleSeconds:600,lifetimeSeconds:3600},
 after:{identity:'session',policy:'/Common/regular',fallback:'/Common/limited',idleSeconds:300,lifetimeSeconds:1800}
},'The RC.29 PEM gate rule was a configuration check. Subscriber identification and session behavior remain unverified.',
(p,r)=>{
 exact(p,'policies addressesShared drainPlanned before after');
 inventory(p.policies);
 flags(p.addressesShared,p.drainPlanned);
 compare(p,r,'identity policy fallback idleSeconds lifetimeSeconds',(s,phase)=>{
  check(['session','address'].includes(s.identity),'Choose session or address as the identity source.');
  reference(r,p.policies,s.policy,phase);
  reference(r,p.policies,s.fallback,phase);
  count(s.idleSeconds,1);
  count(s.lifetimeSeconds,1);
  if(s.idleSeconds>s.lifetimeSeconds)r.blockers.push('The '+phase+' idle timeout exceeds the session lifetime.');
 });
 const {before,after}=p;
 if(after.identity==='address'&&p.addressesShared)r.blockers.push('Shared addresses cannot distinguish subscribers. Review a session-based identity source.');
 if(after.policy===after.fallback)r.warnings.push('Matched and unmatched sessions select the same policy.');
 if(after.identity!==before.identity||after.idleSeconds<before.idleSeconds||after.lifetimeSeconds<before.lifetimeSeconds){
  if(!p.drainPlanned)r.blockers.push('Plan how to drain existing sessions before changing identity or shortening timeouts.');
  r.warnings.push('A settings rollback cannot recreate expired sessions.');
 }
 r.restore.push('Keep both previous policies. Recheck matched, unmatched and expired sessions after restoration.');
});

// Frequency names come from the recorded analytics HTTP scheduled-report
// topic. Retention and sampling are planning inputs, not appliance limits.
const hours=Object.freeze({'every-6-hours':6,'every-12-hours':12,'every-24-hours':24,'every-week':168,'every-month':744});
const reports=task('avr','Reporting settings',{
 smtpProfiles:['/Common/mail'],retentionHours:48,samplePeriodSeconds:60,
 before:{smtp:'/Common/mail',frequency:'every-24-hours',includeTotal:true},
 after:{smtp:'/Common/mail',frequency:'every-6-hours',includeTotal:true}
},'Check the scheduled report directly. The recursive configuration can omit it. Studio has no report delivery receipt.',
(p,r)=>{
 exact(p,'smtpProfiles retentionHours samplePeriodSeconds before after');
 inventory(p.smtpProfiles);
 count(p.retentionHours,1);
 count(p.samplePeriodSeconds,1);
 compare(p,r,'smtp frequency includeTotal',(s,phase)=>{
  reference(r,p.smtpProfiles,s.smtp,phase);
  check(typeof s.frequency==='string'&&Object.hasOwn(hours,s.frequency),'Use a recorded HTTP scheduled-report frequency.');
  flags(s.includeTotal);
  const monthly=s.frequency==='every-month';
  if(p.retentionHours<hours[s.frequency])r.blockers.push('Retention falls short of the '+phase+' reporting interval.');
  if(p.samplePeriodSeconds>(monthly?672:hours[s.frequency])*3600)
   r.blockers.push('The sampling period can leave a '+phase+' reporting interval empty.');
 });
 if(!r.blockers.length&&p.before.frequency==='every-24-hours'&&p.after.frequency==='every-6-hours'&&
  [p.before,p.after].every(v=>v.smtp==='/Common/mail'&&v.includeTotal))
  r.warnings.push('Both lab VEs restored the 24-hour schedule after a 6-hour interval test. The test ended before delivery and did not check your report.');
 if([p.before.frequency,p.after.frequency].includes('every-month'))
  r.warnings.push('The calendar-month check uses 28 days for sampling and 31 days for retention.');
 if(hours[p.after.frequency]<hours[p.before.frequency])r.warnings.push('More frequent delivery increases receiver load. Check quotas and scheduling.');
 r.restore.push('Confirm the previous report arrives through the original mail profile and check for missed or duplicate deliveries.');
});

const stats=task('analytics','Statistics',{
 expectedRequests:120,maxFailures:1,
 before:{source:'synthetic',virtual:'/Common/shop',epoch:'windowA',elapsedSeconds:0,requests:500,failures:3},
 after:{source:'synthetic',virtual:'/Common/shop',epoch:'windowA',elapsedSeconds:60,requests:620,failures:4}
},'Studio compares supplied counters offline. It did not read equipment counters or generate traffic.',
(p,r)=>{
 exact(p,'expectedRequests maxFailures before after');
 count(p.expectedRequests,1);count(p.maxFailures);
 check(p.maxFailures<=p.expectedRequests,'The failure budget cannot exceed the expected request count.');
 const {before,after}=p;
 for(const s of [before,after]){
  exact(s,'source virtual epoch elapsedSeconds requests failures');
  origin(s.source);
  path(s.virtual);
  check(name(s.epoch),'Use a short label for a single uninterrupted counter epoch.');
  count(s.elapsedSeconds);count(s.requests);count(s.failures);
  check(s.failures<=s.requests,'Failure counts must be a subset of requests.');
 }
 r.restore.push('Preserve both original readings with their source, target and counter epoch. A comparison does not reset or restore counters.');
 if(before.source!==after.source)r.blockers.push('Keep synthetic values separate from manually entered measurements.');
 if(before.virtual!==after.virtual)r.blockers.push('Compare the same virtual server.');
 if(before.epoch!==after.epoch||after.requests<before.requests||after.failures<before.failures)
  r.blockers.push('Counter reset, rollover or epoch change detected. Collect a fresh interval.');
 const duration=after.elapsedSeconds-before.elapsedSeconds;
 if(duration<=0)r.blockers.push('The final sample must be later than the initial one.');
 if(r.blockers.length)return;
 const requests=after.requests-before.requests,failures=after.failures-before.failures;
 if(failures>requests){
  r.blockers.push('The increase in failures exceeds new requests. Check counter scope and timing.');
  return;
 }
 r.changes.push(origin(before.source)+' for '+before.virtual+' shows '+amount(requests,'request')+' and '+
  amount(failures,'failure')+' over '+amount(duration,'second')+' ('+(requests/duration).toFixed(2)+' requests per second).');
 if(requests!==p.expectedRequests)r.blockers.push('The request delta does not match the supplied traffic count.');
 if(failures>p.maxFailures)r.blockers.push('The failure delta exceeded the selected budget.');
});

const alerts=task('fps','Alert settings',{
 receivers:['/Common/old_sink','/Common/new_sink'],
 before:{receiver:'/Common/old_sink',redact:true},after:{receiver:'/Common/new_sink',redact:true},
 probe:{source:'synthetic',receiver:'/Common/new_sink',expectedAlerts:1,receivedAlerts:1,cleanRequests:10,unexpectedAlerts:0}
},'The recorded anti-fraud profile contained a description only. Studio did not send an event or inspect a receiver.',
(p,r)=>{
 exact(p,'receivers before after probe');
 inventory(p.receivers);
 compare(p,r,'receiver redact',(s,phase)=>{
  reference(r,p.receivers,s.receiver,phase);
  flags(s.redact);
  if(!s.redact)r.blockers.push('Preserve redaction in the '+phase+' alert route. Keep payloads out of this review.');
 });
 r.restore.push('Retain the prior receiver. After restoring it, confirm a redacted test event arrives there once and clean traffic raises no alerts.');
 const probe=p.probe;
 if(probe===null){
  r.warnings.push('No alert delivery or clean-traffic samples were supplied.');
  return;
 }
 exact(probe,'source receiver expectedAlerts receivedAlerts cleanRequests unexpectedAlerts');
 const label=origin(probe.source);
 path(probe.receiver);
 count(probe.expectedAlerts,1);count(probe.receivedAlerts);count(probe.cleanRequests,1);count(probe.unexpectedAlerts);
 r.warnings.push(label+' only. '+amount(probe.receivedAlerts,'alert')+' reported for '+probe.expectedAlerts+' expected and '+
  amount(probe.unexpectedAlerts,'unexpected alert')+' across '+amount(probe.cleanRequests,'clean request')+'.');
 if(probe.receiver!==p.after.receiver)r.blockers.push('The sample concerns a different receiver from the proposed route.');
 if(probe.receivedAlerts!==probe.expectedAlerts)r.blockers.push('Resolve missing or duplicate alerts before changing the route.');
 if(probe.unexpectedAlerts)r.blockers.push('Clean requests generated unexpected alerts. Review exclusions and event classification.');
});

export const reviews=Object.freeze([subscriber,reports,stats,alerts]);
