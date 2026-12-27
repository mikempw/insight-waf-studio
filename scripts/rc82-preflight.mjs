// Read-only triage on the original Linux controller. Never open a broker,
// read a policy or key, accept a journal override, or issue a decision.
import assert from 'node:assert/strict';
import {spawnSync} from 'node:child_process';
import {lstatSync,realpathSync} from 'node:fs';
import {fileURLToPath} from 'node:url';
import {labJournal} from '../test/rc57-authority.mjs';
import {pairedSummary} from '../lib/controller-summary.mjs';
import {checks} from '../public/readiness.mjs';

const denied={productionReady:false,deploymentEnabled:false,reentryAuthorized:false};
const remedies={
 controller:'An active or interrupted writer reservation exists. Reconcile ownership before taking any action.',
 disposition:'Preserve both lost-key records. Use the local Studio operator and the original encrypted checkpoint for sandbox qualification.',
 archive:'Preserve the recorded disposition and check the current pair against its protected checkpoint.',
 pending:'Reconcile both pending scopes through the original journal. Preserve the incident history.'
};

// Inspect only the documented controller paths. The packaged relay defaults
// are advisory because a site may use a different root-owned installation.
// Never execute the runtime, query systemd, read unit contents or dial a socket.
export function installationMetadata({stat=lstatSync,real=realpathSync}={}){
 function inspect(path,type){
  try{
   const st=stat(path);
   if(st.uid!==0||st.isSymbolicLink()||real(path)!==path)return 'INVALID_METADATA';
   let valid;
   if(type==='socket')valid=st.isSocket()&&!(st.mode&7);
   else if(type==='directory')valid=st.isDirectory()&&!(st.mode&0o022);
   else valid=st.isFile()&&st.nlink===1&&st.size>0&&!(st.mode&0o022)&&
     (type!=='policy'||st.size<=4096)&&(type!=='node'||Boolean(st.mode&0o100));
   return valid?'PRESENT_UNVERIFIED':'INVALID_METADATA';
  }catch(e){
   if(e.code==='ENOENT')return 'ABSENT';
   if(['ENOTDIR','ELOOP','EACCES','EPERM'].includes(e.code))return 'INVALID_METADATA';
   throw e;
  }
 }
 const policyDirectory=inspect('/etc/insight-studio','directory');
 const endpointDirectory=inspect('/run/insight-studio','directory');
 // Do not traverse a missing, writable, redirected or untrusted parent.
 return {
  policyDirectory,endpointDirectory,
  policy:policyDirectory==='PRESENT_UNVERIFIED'?inspect('/etc/insight-studio/disposition.json','policy'):policyDirectory,
  endpoint:endpointDirectory==='PRESENT_UNVERIFIED'?inspect('/run/insight-studio/disposition.sock','socket'):endpointDirectory,
  defaultNode:inspect('/usr/bin/node','node'),
  relayUnit:inspect('/etc/systemd/system/insight-authority-proxy.service','file'),
  relayScript:inspect('/opt/insight-authority-proxy/authority-proxy.mjs','file')
 };
}

function readDiagnostic(name,args,expected){
 const script=fileURLToPath(new URL(name,import.meta.url));
 const result=spawnSync(process.execPath,[script,...args],{
  env:{},encoding:'utf8',stdio:['ignore','pipe','pipe'],timeout:10000,maxBuffer:1024*1024
 });
 assert.equal(result.status,expected);
 return JSON.parse(result.stdout);
}

function assessCore({release,summary},now){
 const {at,pending,quarantined,busy,dispositions}=pairedSummary(summary,now);
 assert.equal(release.schema,1);
 assert.equal(release.status,'BLOCKED');
 assert.equal(release.deploymentEnabled,false);
 assert.equal(release.productionReady,false);
 assert.deepEqual(release.errors,[]);
 assert.deepEqual(release.scope.qualifiedOperations,[]);
 const {journal,historical}=release;
 assert.equal(journal.status,'OBSERVED');
 assert.deepEqual([journal.pending,journal.quarantined,journal.dispositions,journal.controllerHeld],
  [pending,quarantined,dispositions,busy]);
 for(const n of [journal.total,journal.queued])assert.ok(Number.isSafeInteger(n)&&n>=0);
 assert.ok(journal.total>=pending+journal.queued);
 const actions=new Map(checks.filter(([id])=>id!=='inventory').map(([id,,action])=>[id,action]));
 if(busy)actions.set('controller',remedies.controller);
 const disposition=dispositions?'archive':'disposition';
 actions.set(disposition,remedies[disposition]);
 actions.set('pending',remedies.pending);
 assert.deepEqual(release.blockers.map(b=>b.id).sort(),[...actions.keys()].sort());
 assert.ok(historical.rc73.profiles.some(profile=>profile.modules==='asm,ltm'&&
  profile.historicalBaselineMatched===false&&profile.reason==='SOFTWARE_UPDATE_STATUS_ONLY'));
 const ha=historical.rc52.continuity;
 assert.equal(ha.status,'HOLD');
 assert.equal(ha.establishedSessionsVerified,false);
 assert.ok(Number.isSafeInteger(ha.attempts)&&Number.isSafeInteger(ha.failedAttempts)&&
  ha.attempts>=ha.failedAttempts&&ha.failedAttempts>0);
 const validation=[];
 const receipts=new Map([
  ['rc91reviews','rc91-ve-reviews'],['rc91ltm','rc91-ve-ltm'],['rc91merge','rc91-ve-merge'],['rc91priority','rc91-ve-priority'],
  ['rc88ve','rc88-ve-live'],['rc88veRepeat','rc88-ve-repeat'],
  ['rc88rollback','rc88-rollback-recheck'],['rc88access','rc88-access-live'],['rc88repeat','rc88-repeat']
 ]);
 if(release.veEvidence){
  for(const key of receipts.keys())assert.equal(historical[key]?.validationOnly,true);
 }
 for(const [id,row] of Object.entries(historical)){
  if(row?.validationOnly!==true||!row.recordedAt)continue;
  assert.ok(receipts.has(id)||/^rc\d+$/.test(id));
  assert.equal(row.rollbackVerified,false);
  assert.equal(row.deploymentEnabled,false);
  assert.ok(Number.isSafeInteger(row.batches)&&row.batches>0);
  assert.equal(new Date(row.recordedAt).toISOString(),row.recordedAt);
  assert.ok(Date.parse(row.recordedAt)<=now);
  const file=receipts.get(id)??id+'-live';
  assert.equal(release.evidence.filter(r=>r.source==='test/'+file+'.json').length,1);
  validation.push({id,recordedAt:row.recordedAt,accepted:row.batches});
 }
 assert.ok(validation.some(r=>r.id==='rc81'));
 const context={
  recovery:'Both original records match the archive. Committed recovery remains unverified.',
  continuity:'Recorded HA run lost '+ha.failedAttempts+' of '+ha.attempts+' attempts. Existing sessions were unverified.',
  rollback:'Recorded validation-only transactions cannot prove restoration after a commit.',
  historical_drift:'The recorded ASM/LTM update-status difference remains unresolved.',
  disposition:'Neither incident has a recorded disposition.',
  archive:'One record exists for the pair. This is not a signature audit.',
  pending:'Two pending scopes are quarantined.',
  controller:'The controller reports an outstanding reservation.'
 };
 return {schema:1,status:'HOLD',...denied,checkedAt:new Date(at).toISOString(),
  controller:{archiveMatches:true,total:journal.total,queued:journal.queued,pending,quarantined,dispositions,busy},
  recordedValidationOnly:validation.sort((a,b)=>b.recordedAt.localeCompare(a.recordedAt)),
  outstanding:[...actions].map(([id,action])=>({id,observation:context[id]||'No qualifying evidence in the release diagnostic.',action}))};
}

export function assessEnterprise({release,summary,policy,endpoint,policyDirectory,endpointDirectory,defaultNode,relayUnit,relayScript},now=Date.now()){
 const report=assessCore({release,summary},now);
 const {busy}=report.controller;
 const authority=[policy,endpoint,policyDirectory,endpointDirectory];
 const relay=[defaultNode,relayUnit,relayScript];
 for(const state of [...authority,...relay])assert.ok(['ABSENT','INVALID_METADATA','PRESENT_UNVERIFIED'].includes(state));
 for(const [directory,entry] of [[policyDirectory,policy],[endpointDirectory,endpoint]]){
  if(directory!=='PRESENT_UNVERIFIED')assert.equal(entry,directory);
 }
 const installationIssue=busy?'CONTROLLER_HELD':
  authority.includes('INVALID_METADATA')?'INVALID_INSTALLATION':
  policy==='ABSENT'?'TRUST_POLICY_MISSING':endpoint==='ABSENT'?'BROKER_ENDPOINT_MISSING':'INDEPENDENT_BINDING_UNVERIFIED';
 const firstAction={
  CONTROLLER_HELD:remedies.controller,
  TRUST_POLICY_MISSING:'Locate the independently managed public policy bound to the original archive and incident pair. Do not generate replacement identities.',
  BROKER_ENDPOINT_MISSING:'Restore the independent approval service connection for this controller.',
  INVALID_INSTALLATION:'Check ownership, type and permissions on both parent directories, the policy and the broker socket.',
  INDEPENDENT_BINDING_UNVERIFIED:'Run the separate authenticated disposition check with the original broker. This local check cannot authenticate it.'
 }[installationIssue];
 return {...report,
  localInstallation:{policyDirectory,policy,endpointDirectory,endpoint,authenticated:false,
   relayDefaults:{defaultNode,relayUnit,relayScript,
    action:relay.every(s=>s==='PRESENT_UNVERIFIED')?
     'Check the installed Node version, service state and approved relay identity separately.':
     'Compare the default Node executable, unit and script paths with RC75-PROXY.md. Confirm any custom installation separately.'}},
  firstBlocker:installationIssue,firstAction};
}

// Local qualification uses the enrolled operator, never a remote signing
// service. Keep the separately deployed broker diagnostic opt-in.
export function assessLocal({release,summary},reservation,now=Date.now(),sandbox=null){
 const report=assessCore({release,summary},now);
 assert.ok(['BUSY','UNAVAILABLE','VERIFIED_AND_RELEASED'].includes(reservation.localPolicy));
 if(sandbox){
  const run=release.historical.rc94;
  assert.ok(run&&run.productionApproved===false&&run.committedRollbackVerified&&run.liveServiceRecoveryVerified);
  assert.deepEqual(sandbox.profiles,run.profiles);
  assert.ok(sandbox.scope===run.scope&&sandbox.closed>=Date.parse(run.recordedAt)&&sandbox.closed<=now&&
   sandbox.activeSandboxHolds===0&&sandbox.committedRollbackVerified===true&&sandbox.liveServiceRecoveryVerified===true&&
   sandbox.historicalRecoveryVerified===false&&sandbox.deploymentEnabled===false);
  report.sandbox=sandbox;
  const update=(id,observation,action)=>Object.assign(report.outstanding.find(item=>item.id===id),{observation,action});
  update('recovery','The paired priority exercise passed. Two older interrupted changes remain unauthenticated.',
   'Verify recovery after a controller crash under the production execution path.');
  update('rollback','Both VEs committed and restored the fixed priority edit and served A, B and A again.',
   'Verify failure handling on the deployment adapter. Other operations require their own evidence.');
  const {ha94,workflows94}=release.historical;
  if(ha94&&workflows94){
   const latest=release.historical.haRepeat94??ha94;
   const observation=name=>{
    const r=latest.find(row=>row.name===name);
    assert.ok(r?.serviceRecovered&&r.deploymentEnabled===false);
    return r.status+' ('+r.newFailures+'/120 new requests failed, established connection '+
     (r.established?'survived':r.establishedOutcome==='TIMEOUT'?'timed out':'interrupted')+')';
   };
   update('continuity','Planned without mirroring '+observation('planned')+
    '. Planned with connected mirrors '+observation('aligned')+'. Automatic with connected mirrors '+observation('takeover')+'.',
    'Allow for reconnects without mirroring. Require an unambiguous active peer before writing and verify mirrored sessions during automatic takeover.');
   update('adapter',release.historical.transactions94?
    'Both VEs completed native transactions and lost-acknowledgement recovery under the Studio writer lock.':
    'Both VEs completed the mandatory inverse and lost-acknowledgement exercises using the isolated transport.',
    'Verify atomic state and writer checks with the production backend. No operation is certified for retention yet.');
  }
  update('pending','Two historical records remain quarantined in the original journal.',
   'Keep the original evidence separate from the scoped sandbox closure.');
  if(!report.controller.dispositions)update('disposition','A scoped sandbox disposition exists. Historical recovery was not certified.',
   'Use the production admission policy for a new target and preserve prior incident history.');
 }
 const blocker=report.controller.busy||reservation.localPolicy==='BUSY'?'CONTROLLER_HELD':
  reservation.localPolicy==='UNAVAILABLE'?'STUDIO_PAIR_UNAVAILABLE':sandbox?'PRODUCTION_ADMISSION_REQUIRED':'COMMITTED_RECOVERY_UNVERIFIED';
 return {...report,authorization:'STUDIO_OPERATOR',independentApprovalRequired:false,
  firstBlocker:blocker,firstAction:{
   CONTROLLER_HELD:remedies.controller,
   STUDIO_PAIR_UNAVAILABLE:'Check the original Studio enrollment, journal owner and protected pair drafts.',
   PRODUCTION_ADMISSION_REQUIRED:'Check the production adapter, target, exact change and current authorization. The sandbox recovery exercise is complete.',
   COMMITTED_RECOVERY_UNVERIFIED:'Use the enrolled Studio operator for the checkpoint-bound sandbox checks. Before deployment verify an actual change, inverse and restored service.'
  }[blocker]};
}
if(import.meta.main){
 let stage='USAGE';
 try{
  const enterprise=process.argv.length===3&&process.argv[2]==='--enterprise';
  assert.ok(process.platform==='linux'&&(process.argv.length===2||enterprise));
  stage='ORIGINAL_JOURNAL';
  const path=labJournal();
  stage='ARCHIVE_AND_PAIR';
  const summary=readDiagnostic('disposition-check.mjs',['--local-summary'],0);
  stage='RELEASE_EVIDENCE';
  const release=readDiagnostic('release-readiness.mjs',['--journal',path],1);
  stage='INSTALLATION_METADATA';
  const metadata=enterprise?installationMetadata():null;
  stage='INCONSISTENT_OR_STALE_EVIDENCE';
  const {studioStatus}=await import('./rc91-studio-policy.mjs');
  const reservation=await studioStatus();
  let sandbox=null;
  if(!enterprise&&reservation.localPolicy==='VERIFIED_AND_RELEASED'){
   const {inspectStudioPair}=await import('./rc88-admission.mjs');
   sandbox=(await inspectStudioPair()).sandbox??null;
  }
  const report=enterprise?assessEnterprise({release,summary,...metadata}):assessLocal({release,summary},reservation,Date.now(),sandbox);
  stage='PAIRED_FILE_EVIDENCE';
  const {recordedPairedSummary}=await import('./rc91-warning-recovery.mjs');
  report.recordedPairedFiles=recordedPairedSummary();
  report.studioReservation=reservation;
  console.log(JSON.stringify(report,null,2));
  process.exitCode=1;
 }catch{
  console.log(JSON.stringify({schema:1,status:'UNCONFIRMED',...denied,stage}));
  process.exitCode=2;
 }
}
