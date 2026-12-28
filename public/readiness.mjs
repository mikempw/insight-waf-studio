// Public release evidence only. Keep device identifiers and private journal data out of this bundle.
// The operator snapshot is populated from the locally captured fixed suites.
export const baselineObservedAt=1798050422923;
export const rollbackRecheckAt='2026-12-23T20:40:12.104Z';
export const veReviewRepeatAt='2026-12-23T19:43:56.461Z';
export const veReviewsAt='2026-12-23T18:15:04.814Z';
export const repeat88='2026-12-23T17:27:08.021Z';
export const review88={"recordedAt":"2026-12-23T17:16:42.991Z","batches":88,"negativeControls":4,"profiles":[{"modules":"asm,ltm","reason":"SOFTWARE_UPDATE_STATUS_ONLY"},{"modules":"apm,ltm","reason":"RAW_MATCH"}],"serviceBatches":80,"platformBatches":8};
export const review87={"recordedAt":"2026-12-23T16:59:13.521Z","declarations":125,"batches":20,"negativeControls":4};
export const reviewRun={"recordedAt":"2026-12-23T16:26:50.603Z","version":"17.5.1.6","build":"0.0.25","batches":20,"negativeControls":4,"declarations":29,"review":{"accepted":69,"differentProvisioning":32}};
export const profileRun={"recordedAt":"2026-12-23T15:08:38.101Z","version":"17.5.1.6","build":"0.0.25","profiles":["asm,ltm","apm,ltm"],"suite":"2b098c6c55f08ffb95aff55585ad661cc42f98ef6f729aa0656be6848d5f1540","acceptedPerProfile":["client/checkpoint","client/checkpoint-cleanup","server/checkpoint","server/checkpoint-cleanup","interface/checkpoint","interface/checkpoint-cleanup","listener/checkpoint","listener/checkpoint-cleanup","self/checkpoint","self/checkpoint-cleanup"],"batches":20,"negativeControls":2,"validationOnly":true,"rollbackVerified":false,"runtimeRestorations":0,"deploymentEnabled":false};
export const run={
  "recordedAt": "2026-12-23T14:57:12.498Z",
  "version": "17.5.1.6",
  "build": "0.0.25",
  "profiles": [
    "asm,ltm",
    "apm,ltm"
  ],
  "validationOnly": true,
  "batches": 214,
  "uniqueInputs": 100,
  "independentInverse": 32,
  "cleanup": 96,
  "service": 48,
  "negativeControls": 10,
  "rollbackVerified": false,
  "deploymentEnabled": false,
  "editor": {
    "suite": "2184e7f108b75e330824c476cc0562f53c616d264f1dafbfc1273052be0e6901",
    "acceptedPerProfile": [
      "create-node/checkpoint",
      "create-node/checkpoint-cleanup",
      "create-pool/checkpoint",
      "create-pool/checkpoint-cleanup",
      "create-virtual/checkpoint",
      "create-virtual/checkpoint-cleanup",
      "create-tls/checkpoint",
      "create-tls/checkpoint-cleanup",
      "limit/checkpoint",
      "limit/checkpoint-cleanup",
      "monitor/checkpoint",
      "monitor/checkpoint-cleanup",
      "route/checkpoint",
      "route/checkpoint-cleanup",
      "vlan-fixed/checkpoint",
      "vlan-auto/checkpoint",
      "vlan-auto/checkpoint-cleanup",
      "self/checkpoint",
      "self/checkpoint-cleanup"
    ],
    "batches": 38,
    "combinedCleanupPerProfile": 9,
    "runtimeRestorations": 0
  }
};
// Checked against both pinned verify-merge receipts. Keep the older
// transaction totals and controller state separate from file validation.
export const pairedValidation=Object.freeze({
 checkedAt:1798315951159,correctedAt:1798317140083,devices:2,inputs:1999,
 cleanPerDevice:1973,monitorWarnings:19,loggingWarnings:7,correctionsPerDevice:26,
 rollbackVerified:false,deploymentEnabled:false
});

export const snapshot={
 release:'1.06',status:'BLOCKED',deploymentEnabled:false,version:'17.5.1.6',build:'0.0.25',
 quarantines:2,dispositions:0,acceptedBatches:96,currentRuntimeRestorations:0,
 failedAttempts:5,attempts:32,establishedSessionsVerified:false,
 profiles:[
  {modules:'asm,ltm',historicalBaselineMatched:false,reason:'SOFTWARE_UPDATE_STATUS_ONLY',resolvers:'NONE'},
  {modules:'apm,ltm',historicalBaselineMatched:true,reason:'RAW_MATCH',resolvers:'PRESENT'}
 ]
};

// The CLI has the same release requirements plus current controller checks when run with a journal.
export const checks=[
 ['historical_drift','Inventory drift','Keep the original baseline. Check the intended DNS policy, update logs and access to approved update services before repeating the inventory comparison.'],
 ['inventory','Controller journal','Run the release diagnostic on the trusted controller with the original journal. Check for interrupted work and active reservations.'],
 ['recovery','Incident recovery','Preserve both lost-key records. Run sandbox checks as the Studio operator and verify recovery after controller loss.'],
 ['rollback','Rollback','Prove that each operation restores configuration and service, including first use of Analytics and SSLO.'],
 ['continuity','High availability','Check service recovery and peer roles. Verify session continuity when connection mirroring is enabled.'],
 ['adapter','MCP execution','Verify the production adapter and confirm that all other writers are excluded throughout execution and rollback.'],
 ['identities','Access and approvals','Test customer sign-in, role revocation, configured approval rules and audit history against the customer identity provider.'],
 ['git','Customer Git','Verify branch protections, reviewer requirements, drift detection and rollback references with the hosted provider.'],
 ['fleet','Fleet recovery','Exercise recovery across separate hosts and confirm safe behavior when shared storage fails.'],
 ['operations','Installation and recovery','Verify installation and upgrade, then restore the backup on a separate host and compare the audit history.'],
 ['security','Security review','Verify security controls on the exact release candidate.']
];

function element(tag,text,style){
 const node=document.createElement(tag);
 if(text)node.textContent=text;
 if(style)node.className=style;
 return node;
}

async function recoveryStatus(node){
 node.textContent='Checking the original controller records…';
 try{
  const response=await fetch('/local-recovery',{headers:{'X-Studio-Summary':'1'},cache:'no-store',signal:AbortSignal.timeout(6000)});
  const {summary:r}=await response.json();
  if(!response.ok||r?.pending!==2||r.quarantined!==2||![0,1].includes(r.dispositions))throw Error();
  node.textContent='Checked '+new Date(r.at).toLocaleString()+'. The archive matches. '+
   r.pending+' historical changes remain unresolved, with '+r.quarantined+' devices on hold in the historical workflow. '+
   (r.dispositions?'One record covers both incidents. ':'No historical recovery decision is recorded. ')+
   (r.busy?'The controller has a reservation. ':'')+
   (r.drafts===2&&Number.isSafeInteger(r.preparedAt)&&r.preparedAt>0&&r.preparedAt<=r.at?
    'Studio has two recovery drafts for future trials, prepared '+new Date(r.preparedAt).toLocaleString()+
    '. They do not approve a change or clear either hold. ':'')+
   'Studio cannot confirm that the earlier changes were undone. Offline checks remain available. No devices were contacted.';
 }catch{
  node.textContent='The controller records could not be checked. Reopen this report to retry. The recorded results below cannot confirm recovery.';
 }
}

async function checkAccess(button,node){
 button.disabled=true;
 node.textContent='Checking both drafts and testing the Studio controller lock…';
 try{
  const response=await fetch('/local-recovery/check',{headers:{'X-Studio-Summary':'1'},cache:'no-store',signal:AbortSignal.timeout(6000)});
  const {check:r}=await response.json();
  if(response.ok&&r?.status==='BUSY'){
   node.textContent='Another operation holds the Studio lock. Wait for it to finish, then retry.';
   return;
  }
  if(!response.ok||r?.status!=='HOLD'||r.commandsMatched!==true||r.offlineReplay!==true||r.controllerLockTested!==true||
   r.lockReleased!==true||r.independentApproval!==false||r.exclusiveWriterProven!==false||
   r.rollbackVerified!==false||r.deploymentEnabled!==false||!Number.isSafeInteger(r.at))throw Error();
  node.textContent='Checked '+new Date(r.at).toLocaleString()+'. Both drafts match the recorded VE dry runs. '+
   'The offline engine verified the sample change and its inverse. It rejected the same inverse after a simulated priority change. '+
   (r.studioPairReservedAndReleased===true?'Studio verified the local trust policy and reserved both VEs for this check. ':'')+
   'Studio blocked a second controller session and released the lock. This does not lock other BIG-IP management paths. '+
   'Both holds remain for production. This access check does not repeat the live sandbox trial.';
 }catch{
  node.textContent='Studio could not confirm both drafts and the controller lock. Check the local recovery service and retry. No device changes were requested.';
 }finally{button.disabled=false}
}

function render(dialog){
 const s=snapshot;
 const top=element('div',null,'rr-top');
 const title=element('h2','Release readiness');
 title.id='readinessTitle';
 const close=element('button','Close');
 close.type='button';
 close.autofocus=true;
 close.addEventListener('click',()=>dialog.close());
 top.append(title,close);
 const body=element('div',null,'rr-body');
 const intro=element('div',null,'rr-hold');
 const label=element('strong',document.documentElement.dataset.edition==='offline'?'Offline validation only':'Live deployment by operation');
 const offline=document.documentElement.dataset.edition==='offline';
 const summary=element('p',offline?'Plan and verify changes on this computer. The offline edition cannot contact a device.':
  'Sign in on an enrolled operator controller to check a wizard transaction against a standalone BIG-IP. Studio verifies the current configuration, MCPD response, service and rollback before live approval.');
 summary.id='readinessSummary';
 intro.append(label,summary);
 if(!offline){
  intro.append(element('h3','Check a transaction'),
   element('p','Choose Configure a BIG-IP and verify a guided task or a single-device plan. Select Check on enrolled BIG-IP, then review the device, commands and rollback before approving.'),
   element('p','The connected operator checks typed LTM, TLS and network edits on standalone TMOS 17.5.1.6 build 0.0.25. WAF publication, HA, fleet deployment and saving across restarts are unavailable.'),
   element('p','If the control is missing, sign in on the Windows, Linux or Docker controller with live plans enabled. The evaluation container supports simulation only.'));
  const example=element('details');
  example.append(element('summary','Original command-line example for pool priority'),
   element('p','TMOS 17.5.1.6 build 0.0.25 · ASM + LTM or APM + LTM. The tested service moves qa_backend_b on qa_origin from priority 5 to 15. Rollback restores 5.'),
   element('p','From the enrolled Linux controller, run the review command first. Check the target and traffic impact before approving.'),
   element('code','node scripts/studio-live.mjs review'),
   element('p','This command applies only to this example. Offline results alone cannot authorize deployment.'));
  intro.append(example);
 }
 const local=document.documentElement.dataset.localSummary==='yes';
 if(local){
  const state=element('p','');
  state.setAttribute('role','status');
  const test=element('button','Check recovery access');
  test.type='button';
  const result=element('p','');
  result.setAttribute('role','status');
  test.addEventListener('click',()=>checkAccess(test,result));
  intro.append(element('h3','Local recovery check'),state,test,result);
  recoveryStatus(state);
 }
 const results=element('section',null,'rr-results');
 const service=element('section',null,'rr-paired');
 service.setAttribute('aria-label','Committed sandbox recovery');
 service.append(element('h3','Live rollback passed on both VEs · 27 December 2026 UTC'),
  element('p','ASM + LTM and APM + LTM each committed one pool priority change. Studio raised member B from 5 to 15 and restored it to 5.'),
  element('p','HTTP traffic followed A → B → A. Each phase ended with 16 consecutive responses from the expected member on each VE. Initial requests reached both members while the pool settled.'),
  element('p','Studio removed the temporary service and verified both configurations against their pre-test state. This result covers one IPv4 HTTP service. Other changes still need their own rollback and traffic checks.'));
 const ha=element('section',null,'rr-paired');
 ha.setAttribute('aria-label','HA service continuity');
 ha.append(element('h3','HA service recovered with interruptions'),
  element('p','Without mirroring, clients may need to reconnect after failover. A brief timeout followed by recovery is a warning unless it exceeds the request budget.'),
  element('p','Both peers reported In Sync even when every mirror channel was closed. Matching the TMM counts on the temporary VEs opened all four primary channels.'),
  element('p','Warning · In the latest unmirrored handoff the existing connection failed and 1 of 120 new requests timed out. All 16 checks after handoff reached the correct backend.'),
  element('p','Passed · Planned handoff with connected mirrors served 120 of 120 new requests and 122 of 122 on the established connection. The previous run had one transient failure.'),
  element('p','Hold · Automatic takeover with connected mirrors timed out on 6 of 120 new requests. Established connections timed out at 1, 10 and 32 seconds. Both peers reported active in successive checks on rejoin.'),
  element('p','All three repeat runs restored the service and removed the test objects. Wait for one active peer and a synchronized standby before making changes. HA deployment remains unavailable.'));
 results.append(service,ha);
 const v=pairedValidation;
 const count=n=>n.toLocaleString('en-US');
 const recent=element('section',null,'rr-paired');
 recent.setAttribute('aria-label','Latest paired MCPD results');
 recent.append(element('h3','MCPD results · '+new Date(v.correctedAt).toISOString().slice(0,10)+' UTC'),
  element('p','Both VEs checked the same '+count(v.inputs)+' proposals, including one template. All '+
   count(v.inputs*v.devices)+' responses matched the earlier results.'));
 const totals=element('div',null,'rr-paired-counts');
 for(const [value,label] of [[v.cleanPerDevice,'Clean per VE'],[v.monitorWarnings,'Monitor warnings per VE'],[v.loggingWarnings,'Access warnings per VE']]){
  const metric=element('div');
  metric.append(element('strong',count(value)),element('span',label));
  totals.append(metric);
 }
 recent.append(totals,
  element('p','Both VEs accepted all '+v.correctionsPerDevice+' corrections without warnings. Each correction was tested separately from the original file.'),
  element('p','All '+count(v.inputs)+' original reviews remain open. The checks verified files without committing changes. They did not test live traffic or rollback.'));
 results.append(recent,element('h3','Earlier VE comparison baseline'),
  element('p','Recorded '+new Date(baselineObservedAt).toLocaleString()+'. Four paired inventory checks agreed. Studio can compare future observations with this baseline to detect drift.'),
  element('p','The new baseline contains comparison data only. It cannot restore device configuration, prove recovery of the earlier changes or release either quarantine.'),
  element('h3','Earlier isolated recovery checks'),
  element('p','24 December 2026 · Both backup copies booted and MCPD loaded their configurations. Both copies reported invalid licenses even though the readiness flag said yes.'),
  element('p','The original VEs reported active module lists. Their license validity remains unconfirmed. The copies had no network connections. Those isolated copies did not test traffic or committed rollback.'),
  element('h3','RC.88 sandbox checks'),
  element('p','On '+new Date(rollbackRecheckAt).toLocaleString()+', MCPD accepted 40 service and inverse dry runs per VE plus eight settings checks across the pair. All four invalid controls were rejected. Studio discarded the transactions. Live rollback remains unverified for those settings.'),
  element('p','Recorded '+new Date(veReviewsAt).toLocaleString()+'. MCPD accepted 95 merge dry runs across both VEs, covering the 73 reviews and 22 distinct alternatives. Some declarations were repeated on different profiles.'),
  element('p','Repeated '+new Date(veReviewRepeatAt).toLocaleString()+'. All 95 results matched the first run. Neither run committed changes or tested live rollback.'),
  element('p','The offline engines agreed on 1,066 VE cases. Both passed 993 and flagged 73 for review. Both blocked all 1,066 invalid rollback attempts.'),
  element('p','52 reviews included the original provisioning. The other 21 used a different module mix. Three LDAP cases used temporary values. See Qualification for the evidence on each case.'),
  element('p','Recorded '+new Date(review88.recordedAt).toLocaleString()+'. Both VEs accepted 40 service batches each for IPv4 and IPv6, including pool changes, inverses and cleanup. ASM + LTM accepted '+review88.platformBatches+' additional platform batches.'),
  element('p',review88.batches+' batches were validated and discarded. All '+review88.negativeControls+' invalid VLAN controls were rejected. The measured configuration matched before and after each trial.'),
  element('p','A second run on '+new Date(repeat88).toLocaleString()+' reproduced all 92 outcomes and the same object visibility. Repeating a case adds no new coverage.'),
  element('p','The original LTM and network scope matched on both VEs. '+review88.profiles.map(p=>p.modules.toUpperCase().replace(',',' + ')+
   (p.reason==='RAW_MATCH'?' matched the full archived digest.':' differed only in software update status.')).join(' ')),
  element('p','APM + LTM accepted six additional batches. URL filter and webtop checks included deletion. Both access profile creations passed separately. MCPD rejected both combined creation and deletion batches with error 01070295. Keep the inverse separate and verify it against the resulting state.'),
  element('h4','Why 73 VE cases still need review'),
  element('p','49 cases have a recorded live rollback. In 29, monitor timing, pool capacity or network masks could disrupt traffic. Another 18 leave WAF protection inactive or disabled. Two need a real LDAP bind.'),
  element('p','Of the other 24, 17 lack readable objects with the original modules. Seven need prior platform settings, leave first-use state or repeat a setting already in effect. The archive excludes one hardware-only case from VE totals.'),
  element('p','These checks do not prove a committed change can restore service. Both historical incidents remain on hold. See Qualification for the observed object listings.'));
 if(run){
  results.append(element('h3','Earlier MCPD validation on '+run.recordedAt.slice(0,10)+' UTC'));
  const totals=element('div',null,'rr-totals');
  for(const [count,caption] of [[run.uniqueInputs,'Distinct batches'],[run.batches,'Accepted checks'],[run.negativeControls,'Expected rejections']]){
   const metric=element('div');
   metric.append(element('strong',String(count)),element('span',caption));
   totals.append(metric);
  }
  results.append(totals,element('p','Both VEs tested the same inputs. Some cleanup sequences repeat. MCPD discarded the transactions before commit.'),
   element('p','Each run checked the same known VLAN error (01070061). The corrected batches used automatic tag allocation.'));
 }
 if(run?.editor){
  results.append(element('h4','Offline editor checks'),
   element('p','Both VEs accepted '+run.editor.acceptedPerProfile.length+' fixed batches each, covering the original nine editor operations. The fixtures include dependencies for existing objects.'),
   element('p','The lab validated '+run.editor.combinedCleanupPerProfile+' combined cleanup batches per VE. Fixed VLAN tags need separate rollback. No live restoration was performed.'));
 }
 if(profileRun)results.append(element('h3','Additional TLS and interface checks'),
   element('p','Both VEs accepted '+profileRun.acceptedPerProfile.length+' batches each with built-in SSL parents, a TLS listener, an untagged VLAN or a self IP. Both fixed-tag controls were rejected as expected. Validation only. No handshakes, traffic or live restores were tested.'));
 results.append(element('h3','RC.82 configuration dry runs'),
   element('p','Both VEs accepted 10 additional transaction batches each. In separate verify-merge runs, ASM/LTM accepted 27 declarations and APM/LTM accepted two. These checks did not execute a live rollback or test traffic.'));
 if(review87){
  results.append(element('h3','RC.87 validation on both sandbox VEs'),
   element('p','Recorded '+new Date(review87.recordedAt).toLocaleString()+'. MCPD accepted '+review87.declarations+
    ' declaration checks and '+review87.batches+' transaction batches. All '+review87.negativeControls+' invalid VLAN controls were rejected. Repeated checks are included.'),
   element('p','Of 73 VE review cases, 52 had a matching module mix. The other 21 were checked on different profiles. Three used temporary credentials. No traffic or live rollback was tested. See Qualification for each case.'));
 }
 if(reviewRun){
  const {review}=reviewRun;
  results.append(element('h3','RC.86 appliance checks'),
   element('p','Recorded '+new Date(reviewRun.recordedAt).toLocaleString()+' on TMOS '+reviewRun.version+' build '+reviewRun.build+'.'),
   element('p','The two VEs accepted '+reviewRun.declarations+' declarations and '+reviewRun.batches+' transaction batches. The '+reviewRun.negativeControls+' invalid VLAN controls were rejected as expected.'),
   element('p','In a separate run, ASM + LTM accepted '+review.accepted+' declarations covering 47 warnings and 22 distinct alternatives. '+review.differentProvisioning+' inputs previously included GTM in their lab environment. The new run covers ASM + LTM only.'),
   element('p','MCPD can accept an inactive WAF policy or risky monitor setting. Studio keeps those warnings. No change was committed or rolled back.'));
 }
 const incidents=element('details');
 incidents.append(element('summary','Why do the original incident records remain open?'),
  element('h4','VE 1 · ASM + LTM'),
  element('p','The controller stopped after commit. The supervisor observed service return to the original pool member. The journal had no pinned recovery signer or challenge, so it could not authenticate that recovery.'),
  element('h4','VE 2 · APM + LTM'),
  element('p','The restart check counted both pending incidents instead of checking the interrupted change. Cleanup restored the configuration before the service check ran. The temporary signing identities were lost. The restart check now uses the specific target and change.'),
  element('p','Studio requalified the isolated pool exercise on both VEs. The original records remain on hold because a successful test today cannot establish past service continuity.'),
  element('p','A single Studio operator can run sandbox qualification with the encrypted checkpoint. An external approval service is optional. Live changes still need a verified recovery plan and an exclusive management reservation.'));
 results.append(incidents);
 const profiles=element('div',null,'rr-profiles');
 s.profiles.forEach((profile,i)=>{
  const card=element('div',null,'rr-card');
  const name=profile.modules.toUpperCase().split(',').join(' + ');
  card.append(element('h4','VE '+(i+1)+'  /  '+name),
   element('strong',profile.historicalBaselineMatched?'Baseline matched':'Baseline changed',
    profile.historicalBaselineMatched?'rr-match':'rr-drift'),
   element('p',profile.reason==='SOFTWARE_UPDATE_STATUS_ONLY'
    ?'The update check failed. No DNS resolvers were configured. The cause is unconfirmed.'
    :'The recorded inventory matched the original. DNS resolvers were present. Connectivity was untested.'));
  profiles.append(card);
 });
 const evidence=element('ul',null,'rr-evidence');
 for(const [name,detail] of [
  ['1. Recovery',s.quarantines+' quarantines and '+s.dispositions+' signed dispositions were recorded in the original journal. RC.94 verified a new sandbox baseline on both VEs.'],
  ['2. Rollback',(run?run.cleanup:s.acceptedBatches)+' cleanup batches passed validation. The separate committed test restored the pool and its traffic on both VEs.'],
  ['3. Failover',s.failedAttempts+' of '+s.attempts+' requests failed in RC.52. The first five requests failed. The heartbeat gap was 9.5 seconds and the timeout was 3.1 seconds. Both peers briefly reported active. Established connections were unverified.'],
  ['4. Modules',run?'The tests covered IPv4 and IPv6 HTTP and TLS services. These results do not qualify every object in the catalog.':'No current service run is attached.'],
  ['5. Access and Git','Session revocation and Git drift checks were exercised locally. Customer identity and hosted branch protections require separate tests.'],
  ['6. Release','General and HA writes remain unavailable. Use a fresh target review for the qualified standalone operation.']
 ]){
  const item=element('li');
  item.append(element('strong',name),element('span',detail));
  evidence.append(item);
 }
 const details=element('details');
 details.append(element('summary','Additional requirements for other deployment modes'));
 const list=element('ol');
 for(const [id,name,action] of checks){
  const item=element('li');
  item.append(element('strong',name),element('p',local&&id==='inventory'?
   'Studio checks the original controller records each time you open this report. See Local recovery check above.':action));
  if(!local&&id==='inventory')item.append(element('code','node scripts/release-readiness.mjs --journal "$JOURNAL"'));
  list.append(item);
 }
 details.append(list);
 body.append(intro,results,element('h3','Recorded lab inventory'),profiles,
  element('h3','Historical checks and scope limits'),evidence,details);
 dialog.setAttribute('aria-labelledby',title.id);
 dialog.setAttribute('aria-describedby',summary.id);
 dialog.replaceChildren(top,body);
}

export function readiness(){
 const opener=document.getElementById('openReadiness');
 const dialog=document.getElementById('readinessDialog');
 opener.setAttribute('aria-haspopup','dialog');
 opener.setAttribute('aria-controls',dialog.id);
 opener.addEventListener('click',()=>{
  if(dialog.open)return;
  render(dialog);
  dialog.showModal();
  dialog.scrollTop=0;
 });
}
