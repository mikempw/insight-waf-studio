// Print the offline qualification plan with node test/rc88-service-criteria.mjs.
// This module accepts no proposal or target and never runs a live trial.
import assert from 'node:assert/strict';
import {cases86} from './rc86-cases.mjs';
import {assessBehavior} from './rc88-behavior.mjs';
import {expectedReviews} from './rc88-review-trial.mjs';
import {projectReviews88} from '../scripts/rc88-evidence.mjs';
import receipt from './rc88-ve-live.json' with {type:'json'};

function criteria(task,before,after){
 // Only parse fixed cases86 declarations after both exact digests matched.
 const number=(text,key)=>Number(text.match(new RegExp(' '+key+' ([0-9]+) '))[1]);
 if(task==='ltm/Pool monitor'){
  const timing=t=>({interval:number(t,'interval'),timeout:number(t,'timeout')});
  const original=timing(before),corrected=timing(after);
  assert.deepEqual(corrected,{interval:5,timeout:16});
  const field=original.interval===0?'interval':'timeout';
  return {field,original,corrected,checks:[
   'Confirm the HTTPS monitor is attached to the pool. Read back interval 5 and timeout 16. The original zero '+field+' remains under review.',
   'Record the last successful check and the failed probes when one healthy backend stops responding. Compare the detection time with the effective 16-second timeout and the agreed scheduler tolerance.',
   'Once the failed member is offline, new requests must reach only its healthy peer. Restore the backend, confirm successful checks and show both members serving again. Repeat for the other member.'
  ]};
 }
 if(task==='ltm/Create pool'){
  const threshold=t=>({minimum:number(t,'min-active-members'),
   priorities:Array.from(t.matchAll(/ priority-group (\d+) /g),m=>Number(m[1]))});
  const original=threshold(before),corrected=threshold(after);
  assert.ok(original.minimum>2&&corrected.minimum===2);
  assert.deepEqual(original.priorities,corrected.priorities);
  return {field:'min-active-members',original,corrected,checks:[
   'The original threshold of '+original.minimum+' exceeds the two members. Read back the corrected threshold of 2 and both member addresses.',
   corrected.priorities.length?
    'Verify priority groups 10 and 5. With only one member in the higher group, check that the lower group also participates when both are healthy.':
    'No explicit priority groups are configured. Verify both members receive new connections and do not claim priority fallback.',
   'Fail each backend separately. After convergence only the survivor should receive requests. Restore both and confirm the two-member distribution returns.'
  ]};
 }
 if(task==='ltm/Create virtual server'){
  const source=before.includes('rate-limit-src-mask');
  const field=source?'rate-limit-src-mask':'rate-limit-dst-mask';
  const limits=t=>({width:number(t,field),rate:number(t,'rate-limit'),mode:t.match(/ rate-limit-mode ([^ ]+) /)[1]});
  const original=limits(before),corrected=limits(after);
  assert.ok(original.width>32);
  assert.deepEqual(corrected,{width:32,rate:100,mode:'object-source-destination'});
  return {field,original,corrected,checks:[
   'Confirm '+field+' changed from '+original.width+' to 32. Read back rate 100 and object-source-destination mode.',
   'On the isolated listener, compare accepted new connections and limit counters below and above the configured rate over bounded sampling windows. Require counter evidence of limiting and then recovery below the rate. HTTP status alone is insufficient.',
   source?'Hold the destination fixed. Compare two client addresses and confirm the second remains below its limit while the first is limited.':
    'The exact listener has one IPv4 destination. It cannot prove separation between destination buckets. Keep grouping unverified until a separate multi-address control tests the same client against two destinations. Never transfer its result to this declaration.'
  ],additionalControl:source?null:'MULTIPLE_DESTINATIONS'};
 }
 assert.equal(task,'asm/Policy attachment');
 const policy=t=>({
  name:t.match(/^asm policy (\S+) /m)[1],
  state:t.match(/^asm policy \S+ \{ (active|inactive) /m)[1],
  action:t.includes('{ asm disable }')?'disable':'enable',
  blocking:t.match(/ blocking-mode (enabled|disabled) /)?.[1]??'read back',
  builder:t.match(/ policy-builder (enabled|disabled) /)?.[1]??'read back',
  logging:t.includes('"/Common/Log illegal requests"')
 });
 const original=policy(before),corrected=policy(after);
 assert.ok(corrected.state==='active'&&corrected.action==='enable');
 assert.ok(after.includes('asm enable policy '+corrected.name+' }'));
 const field=original.action==='disable'?'action':'state';
 assert.deepEqual({...original,[field]:corrected[field]},corrected);
 return {field,original,corrected,checks:[
  (field==='action'?'The original rule disables inspection. ':'The original policy is inactive. ')+
   'Confirm the published policy '+corrected.name+' is active and the matching listener rule enables it. Check the websecurity profile.',
  'Read back the effective blocking and policy-builder settings. Identify a benign test violation with known enforcement and staging state. If no such rule exists, keep enforcement unverified. Do not import a different policy and count it as this case.',
  'Confirm a normal request reaches an origin before and after the test. Correlate the violation with the policy event and both origin logs. A response status alone cannot prove blocking.',
  corrected.blocking==='enabled'?'For an enforced blocking violation require a block event and no request at either origin.':
   corrected.blocking==='disabled'?'Confirm inspection and origin delivery for a nonblocking violation. This is detection only and cannot qualify prevention.':
   'Determine the effective mode first. Require origin exclusion for an enforced block, or origin delivery for detection only. Keep the result open if the effective mode is unknown.',
  corrected.logging?'Confirm the illegal-request log profile receives the correlated event.':'No explicit illegal-request log profile. Obtain independent policy event evidence before crediting inspection.',
  'Record learning and policy revisions. Investigate any change to the effective policy before accepting the result.'
 ]};
}

export async function serviceCriteria(){
 const {recordedAt,batches,suites,...hold}=receipt;
 const reports=expectedReviews();
 assert.deepEqual(projectReviews88({...hold,reports},Date.parse(recordedAt)),receipt);
 const inputs=cases86(),{version,build,cases,pairs}=await assessBehavior();
 const profile=reports[0].provisioned.join(',');
 const trials=pairs.map(({task,original,alternative})=>{
  const a=cases[original],b=cases[alternative];
  for(const row of [a,b]){
   const merge=reports[0].rows[row.index];
   assert.equal(merge.sha256,row.sha256);
   assert.equal(merge.status,'ACCEPTED');
   assert.equal(inputs[row.index].sha256,row.sha256);
  }
  assert.equal(a.modules,b.modules);
  return {task,originalIndex:original,alternativeIndex:alternative,originalDigest:a.sha256,alternativeDigest:b.sha256,
   modules:b.modules,matchingMerge:profile===b.modules,
   originalRemoval:a.recordedRemoval,alternativeRemoval:b.recordedRemoval,
   listener:{port:b.offline.port,protocol:b.offline.port===443?'HTTPS':'HTTP',backend:'HTTPS'},
   flow:b.offline.flowStatus,traffic:b.traffic,
   ...criteria(task,inputs[original].text,inputs[alternative].text),
   status:'REVIEW',serviceVerified:false,rollbackVerified:false};
 });
 return {version,build,merge:{profile,recordedAt,digest:suites[0].digest},deploymentEnabled:false,
  prerequisites:[
   'Use only an authorized, cleared and isolated sandbox. Keep both existing holds intact. Do not install the original warning to reproduce a fault.',
   'Match build, module profile and alternative digest. Repeat merge validation on the intended profile when it differs. Record topology and dependencies separately. Any changed declaration requires a new case.',
   'Capture the original configuration and service baseline. Verify recovery for the complete change and every partial prefix before applying. Stop on drift or incomplete evidence.',
   'Use fresh connections without persistence cookies. Confirm frontend protocol, backend TLS and both origin identities. Record timestamps, effective configuration, health and request counts.'
  ],trials,restoration:[
   'After each trial restore the original state in dependency order. Recheck the baseline, bindings and unrelated objects. Confirm the test listener and its generated dependencies leave no residue.',
   'Repeat baseline traffic checks. Retain redacted before, during and after observations tied to this exact profile and declaration. Preserve the hold if any check is inconclusive.'
  ]};
}
if(import.meta.main)console.log(JSON.stringify(await serviceCriteria(),null,2));
