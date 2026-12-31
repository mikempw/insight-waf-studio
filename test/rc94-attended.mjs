// Attended sandbox only. One process owns both Studio locks for the
// duration of each fixed MCP operation. No commands arrive over JSON-RPC.
import {DatabaseSync} from 'node:sqlite';
import {userInfo} from 'node:os';
import {spawnSync} from 'node:child_process';
import {readFileSync,lstatSync,writeFileSync} from 'node:fs';
import {isDeepStrictEqual as same} from 'node:util';
import {trialGrant} from '../lib/rc91-studio-policy.mjs';
import {sha,verifyDirectory,writePrivate,syncDir} from '../lib/rc88-saved-config.mjs';
import {sandboxClosure} from '../scripts/rc94-audit.mjs';
import {poolImplementation} from '../lib/rc94-admission.mjs';
import {deploymentJournal} from '../lib/rc88-deployment-journal.mjs';
import {connect,isolated,isolatedCopy,isolatedModule,observe} from './rc94-isolated.mjs';
import {qaScope,exercise106} from './qa106.mjs';
import {combinedGroups,combinedWave,combinedWorkerTarget,combinedBatches} from './combined107-exercise.mjs';
import {levelTarget107,moduleWave,moduleTarget,moduleWorkerTarget,combinedTarget,fileTarget107,carrierTarget,fraudTarget,routingTarget,requestCopyTarget,asmTarget,apmTarget} from './module106-grant.mjs';
import {cutScope} from './cut106.mjs';
import {negativeScope} from './negative106.mjs';
import {driftScope} from './drift106.mjs';
import {temporalScope} from './temporal-attended.mjs';
import {explicitScope} from './attended-waf-explicit.mjs';
import {matrixScope,matrixTrial} from './attended-matrix.mjs';
import {wizardScope,wizardTrial} from './attended-wizard.mjs';
import {qualifyLive} from './live-priority-ve.mjs';
import {workflow} from './rc94-workflow.mjs';
import {paired} from './rc51-pair.mjs';
import {recoveryCode} from './rc94-live.mjs';

const check=ok=>{if(!ok)throw Error('Attended exercise unconfirmed')};
const root=userInfo().homedir+'/.local/state/insight-studio';
export function trialCode(){
 return sha(JSON.stringify([recoveryCode(),poolImplementation(),...['rc94-attended.mjs','rc51-pair.mjs',
  'level107-boot-probe.mjs','level107-preboot.mjs','original107-comparison.mjs','original107-diagnostic.mjs',
  'level107-second.mjs','level107-prerequisite.mjs',
  'level107-lifecycle.mjs','level107-lifecycle.sh','level107-inventory.py','rc94-ve-check-original.json',
  'report107-lifecycle.mjs','report107-lifecycle.sh','report107-inventory.mjs',
  'report107-survey.mjs','rc30-topics.json','../evidence/module-106-live.json',
  'udp107-inventory.mjs','udp107-lifecycle.mjs','udp107-lifecycle.sh',
  'listener107-survey.mjs','rc29-dns-lab.mjs','listener107-lifecycle.mjs','listener107-lifecycle.sh','listener107-dns.mjs',
  'waf107-bind.mjs','waf107-bind.sh','waf107-policy.mjs','waf107-policy.sh',
  'ldap107-live.mjs','ldap107-live.sh','ldap107-private.py','ldap107-read.py',
  'waf107-signature-live.mjs','waf107-signature-live.sh',
  'waf107-graph.mjs','waf107-projection.sh','waf107-receipt.mjs',
  '../evidence/waf-107-split-1.json','../evidence/waf-107-split-2.json',
  'waf107-merge.mjs','waf107-merge.sh','waf107-mode.mjs','waf107-split.mjs',
  '../offline/src/interactive.sh','../public/offline-worker.js','ltm-service.mjs','ltm-inputs.mjs',
  'attachment107-grant.mjs','attachment107-inventory.mjs','../lib/attachment107-inventory.mjs','attachment107-http.mjs','attachment107-lifecycle.mjs',
  'attachment107-lifecycle.sh','rc32-live.mjs','rc29-network.mjs','rc49-service.mjs','../lib/validation-probe107.mjs',
  'attended-waf-recovery.mjs','attended-waf-copy.mjs','attended-waf-explicit.mjs','attended-waf-export.sh','attended-waf.mjs','attended-waf.sh','rc46-lab.sh','rc34-asm.mjs','rc30-asm-services.mjs',
  'attended-matrix.mjs','ve-corpus.mjs','../offline/src/probe.sh','attended-wizard.mjs','attended-service-recovery.mjs','attended-self.mjs','attended-http.mjs','attended-idle.mjs','interface-recovery.mjs','wizard-ltm-qualification.mjs','wizard-profile-qualification.mjs','wizard-network-qualification.mjs',
  '../lib/cache107-inventory.mjs','../lib/detached107-inventory.mjs','../lib/linked107-inventory.mjs','../lib/validation-probe107.mjs','../lib/paired107.mjs','../lib/paired107.sh','../lib/qualification107.mjs','../lib/protection-qualification107.mjs','../evidence/cache-107-live.json','../evidence/detached-107-live.json','../evidence/protection-107-live.json','../public/ve-scope107.mjs','../public/plan-actions.mjs',
  '../lib/rule107-inventory.mjs','../lib/cgnat107-inventory.mjs','../lib/fps107-inventory.mjs','fraud107-save.mjs','../lib/template107.mjs','file107-merge.sh',
  'request107-lifecycle.mjs','../evidence/request-107-merge.json',
  'link107-inventory.mjs','routing107-save.mjs','asm107-save.mjs','apm107-save.mjs','../evidence/capacity-107.json','../evidence/remedy-107-exact.json',
  'profile107.mjs','carrier107-save.mjs','linked107-inventory.mjs','detached107-inventory.mjs','detached107-lifecycle.mjs','detached107-lifecycle.sh',
  'bot107-diagnostic.mjs','bot107-diagnostic.py','cache107-lifecycle.mjs','cache107-lifecycle.sh','cache107.mjs','access107.mjs','module106-provision.mjs','module106-survey.mjs','module106-grant.mjs','module106-exercise.mjs','combined107-exercise.mjs',
  '../lib/gtm-model106.mjs','../lib/gtm-inventory106.sh','../lib/afm-model106.mjs','../lib/afm-inventory106.sh',
  '../lib/profiles-model106.mjs','../lib/profiles-inventory106.sh','../lib/carrier107.mjs','../lib/carrier107.sh','../lib/protection107.mjs','../lib/protection107.sh',
  'rc94-isolate.py','request107.mjs','remedy107.mjs','remedy107-access.mjs','remedy107-carrier.mjs','remedy107-rules.mjs','extended106-trial.mjs','stage106-cases.mjs','irule106-diagnostics.mjs','../lib/fixed-rule106.mjs','module106-diagnostics.mjs','fixture106-recovery.mjs','cut106.mjs','cut106-child.mjs','cut106-container.mjs','qa106-fixtures.mjs',
  'negative106.mjs','negative106-child.mjs','negative106-container.mjs','rc91-transient-trial.mjs',
  'drift106.mjs','drift106-child.mjs','drift106-container.mjs','ui106-child.mjs','ui106-browser.mjs','ui-live106.py',
  'qa106.mjs','qa106-child.mjs','qa106-container.mjs','scope106.mjs',
  'live-priority-ve.mjs','temporal-child.mjs','temporal-attended.mjs','temporal-pipe.mjs','temporal-docker.mjs',
  '../delivery/controller.mjs','../delivery/service.mjs','../delivery/sidecar.mjs','../delivery/workflows.cjs',
  '../delivery/temporal.mjs','../delivery/postgres.mjs','../delivery/ledger.mjs','../delivery/binary.mjs',
  '../delivery/package-lock.json','../lib/plan-qualification.mjs','../lib/verified-plan.mjs','../lib/plan-runtime.mjs','../lib/plan-journal.mjs','../lib/plan-mcp.mjs','../package-lock.json','../lib/studio-mcp.mjs','../lib/plan-tools.mjs','../lib/plan-guest.sh','../lib/plan-times.sh','../lib/plan-profiles.sh','../lib/plan-defaults.sh','../lib/plan-domain.sh','../lib/plan-interface.sh','../lib/plan-media.sh','../lib/plan-monitor.sh',
  '../lib/extended-model.mjs','../lib/scoped-model106.mjs','../lib/empty-model106.mjs','../lib/virtual-statistics106.mjs','../lib/settings-model106.mjs','../lib/empty-inventory106.sh','../lib/settings-inventory106.sh','../lib/plan-extensions.sh','../lib/extended-qualification.mjs','../lib/additional-qualification106.mjs',
  '../public/operation-exercise.mjs','../public/operation-examples-a.mjs','../public/operation-examples-b.mjs',
  '../public/task-comparison.mjs','../public/platform-task-review.mjs','../public/waf-task-review.mjs','../public/sslo-task-review.mjs','../public/service-task-review.mjs','../public/access-task-review.mjs','../public/reporting-task-review.mjs',
  '../public/extended-operations.mjs','../public/survey-review106.mjs','../public/access-operations.mjs','../public/afm-operations.mjs','../public/dns-operations.mjs','../public/ltm-operations.mjs','../public/platform-operations.mjs','../public/shared-operations.mjs','../public/system-operations.mjs',
  '../public/change-wizard.mjs','../public/rollback-evidence.mjs','../lib/live-qualification.mjs','../evidence/live-1.0.json','../lib/live-priority.mjs','../lib/live-guest.sh','../lib/live-guard.sh','../lib/live-verify.mjs',
  'plan-cleanup.mjs','rc94-isolated.mjs','rc94-workflow.mjs','rc94-guard.sh','rc50-channel.sh','rc50-journal.mjs','rc91-transaction-replay.mjs',
  '../offline/bin/linux-x86_64/bigip-offline','../scripts/rc94-audit.mjs']
  .map(f=>sha(readFileSync(new URL(f,import.meta.url))))]));
}
function read(link,script){
 const r=spawnSync('/usr/bin/ssh',[...link,'bash -s'],{input:'set -eo pipefail\n'+script+'\n',
  encoding:'utf8',stdio:['pipe','pipe','ignore'],timeout:30000,maxBuffer:1024});
 check(!r.error&&r.status===0);
 return r.stdout.trim();
}
function checkCopy(link,r,i,network){
 const {id,mac}=link.target;
 check(Number.isSafeInteger(id)&&/^[0-9a-f:]{17}$/.test(mac));
 const host=read(link.hypervisor,`cfg=$(qm config ${id} --current)
echo "$cfg"|grep -Fxq "name: F5BIGIP${i+1}"
echo "$cfg"|grep '^net0:'|grep -iq '${mac}'
echo "$cfg"|sha256sum|cut -c1-64
vol=$(pvesm path "$(echo "$cfg"|sed -n 's/^virtio0: \\([^,]*\\),.*/\\1/p')")
[[ "$vol" == /dev/zvol/*/vm-${id}-disk-9496 ]]
snap=$(zfs get -Hpo value origin "\${vol#/dev/zvol/}")
[[ "$snap" == */vm-${id}-disk-0@studio94ha ]]
test "$(zfs get -Hpo value written@studio94ha "\${snap%@*}")" = 0
zfs get -Hpo value guid "$snap"|tr -d '\\n'|sha256sum|cut -c1-64
${network?`for j in $(seq 1 ${i?2:4});do
 test "$(basename "$(readlink /sys/class/net/tap${id}i$j/master)")" = st94ha$j
done
tc filter show dev tap${id}i0 egress|grep -q 'pref 30'`:''}`);
 check(host===r.config+'\n'+r.point);
 check(read(link.guest,`test "$(cat /sys/class/net/eth0/address)" = '${mac}'
cat /proc/sys/kernel/random/boot_id|sha256sum|cut -c1-64`)===r.boot);
}
export function campaignScope(platform,wave){
 if(typeof wave!=='string'||moduleWave(wave)||combinedWave(wave))return null;
 if(wave==='negative')return negativeScope(platform);
 if(wave==='drift')return driftScope(platform);
 return cutScope(platform,wave)||qaScope(platform,wave);
}
export async function exercise(scope,host,sockets,anchor,step,side){
 const grant=trialGrant(scope);
 check(grant.code===trialCode()&&sandboxClosure(grant.binding)?.activeSandboxHolds===0);
 check(typeof step==='string'&&(grant.platformTrial?.wave==null||
  (typeof grant.platformTrial.wave==='string'&&!moduleWave(grant.platformTrial.wave)&&!combinedWave(grant.platformTrial.wave))));
 const links=[0,1].map(i=>connect(host,sockets,anchor,i));
 check(['1','2'].includes(side));
 const index=Number(side)-1;
 const intent=sha(JSON.stringify(grant));
 const prefix=root+'/trial-'+intent+'-';
 verifyDirectory(root);
 const record=(key,value)=>{
  writePrivate(prefix+key+'.json',Buffer.from(JSON.stringify({at:Date.now(),value})));
  syncDir(root);
 };
 const current=()=>same(grant,trialGrant(scope));
 const worker107=step.startsWith('combined-qa-');
 if(Object.hasOwn(grant,'moduleWorker')||step.startsWith('module-qa-')||worker107){
  const ref=(worker107?combinedWorkerTarget:moduleWorkerTarget)(grant,side,step);
  const spec=grant.moduleWorker;
  // Only the measured profile with an active pre/post observer on a
  // freshly reserved copy may exercise the bot path. No standalone retry.
  if(worker107)check(['only-filter','protection','ui-cache','ui-resolver','ui-dos','ui-app','ui-linked','ui-filter','ui-bot'].includes(spec.wave));
  const {moduleExercise,combinedExercise}=await import('./module106-exercise.mjs');
  check(scope==='workflow94'&&current()&&grant.expires>Date.now()+1050000);
  const key=step+side;
  let seq=0;
  const stage=name=>record(key+'-stage-'+(++seq),name);
  record(key+'-intent',{step,side,fixture:grant.wizardFixture,wave:spec.wave});
  const result=await isolatedModule(links[index],index,ref,'guard',async(guest,client,confirm)=>{
   const reserved=async()=>{check(current());await confirm();check(current());return true};
   await reserved();
   return (worker107?combinedExercise:moduleExercise)(guest,client,reserved,ref,stage,spec);
  });
  const {platform,wave}=spec,{batches}=result;
  check(current()&&same(result,{status:'OBSERVED',version:'17.5.1.6',build:'0.0.25',modules:ref.modules,
   platform,wave,batches,cleanup:true,productionApproved:false})&&Array.isArray(batches)&&
   batches.length===(worker107?combinedGroups[wave].length:wave==='reports'?2:3));
  if(worker107)combinedBatches(wave,batches);
  else for(const [index,row] of batches.entries()){
   const history=['REVIEWED','DISPATCHING','RETAINED'];
   if(wave!=='reports'&&index<2)history.push('COVERED','RETAINED');
   history.push('RESTORING','RESTORED');
   check(typeof row?.digest==='string'&&/^[a-f0-9]{64}$/.test(row.digest)&&same(row,{
    group:wave,index,digest:row.digest,samples:Array(4).fill('A'.repeat(16)),history,replayRejected:true}));
  }
  record(key+'-result',result);
  return {...result,result:'OBSERVED'};
 }
 if(step==='udp-lifecycle'){
  check(scope==='workflow94'&&current()&&grant.expires>Date.now()+1050000);
  const {udpLifecycle,udpLifecycleFixture,udpGuards,udpObserved107}=await import('./udp107-lifecycle.mjs');
  const fixture=udpLifecycleFixture(),key=step+side;
  const ref=routingTarget(grant,side,step,fixture);
  record(key+'-intent',{side,step,fixture:grant.wizardFixture});
  const guards=[];
  const result=await isolatedModule(links[index],index,ref,'guard',async(guest,client,confirm)=>
   udpLifecycle(guest,async action=>{
    check(action===udpGuards[guards.length]&&current());await confirm();check(current());
    guards.push(action);
    record(key+'-guard-'+guards.length,{action,fixture});
    return true;
   },ref));
  check(current()&&same(guards,udpGuards)&&same(result,udpObserved107(result.missingDnsProfile)));
  record(key+'-result',result);
  return result;
 }
 if(step==='listener-lifecycle'){
  check(scope==='workflow94'&&current()&&grant.expires>Date.now()+1050000);
  const {listenerLifecycle,listenerLifecycleFixture,listenerGuards}=await import('./listener107-lifecycle.mjs');
  const fixture=listenerLifecycleFixture(),key=step+side;
  const ref=routingTarget(grant,side,step,fixture);
  record(key+'-intent',{side,step,fixture:grant.wizardFixture});
  const guards=[];
  const result=await isolatedModule(links[index],index,ref,'guard',async(guest,client,confirm)=>
   listenerLifecycle(guest,client,async action=>{
    check(action===listenerGuards[guards.length]&&current());await confirm();check(current());
    guards.push(action);
    record(key+'-guard-'+guards.length,{action,fixture});
    return true;
   },ref));
  check(current()&&same(guards,listenerGuards)&&result.scope===fixture&&result.cleanup===true&&
   result.status==='RESTORED'&&result.disposableCopy===true&&result.modules==='gtm,ltm'&&
   result.postStateInverse==='CLEAN'&&result.gtmSavedRestored===true&&result.rollbackVerified===true&&
   result.trafficVerified===true&&same(result.samples,['SILENT','A'.repeat(16),'SILENT'])&&
   result.productionApproved===false&&result.deploymentEnabled===false);
  record(key+'-result',result);
  return result;
 }
 if(step==='level-lifecycle'&&side==='2'){
  check(scope==='workflow94'&&current()&&grant.expires>Date.now()+1050000);
  const {secondLevelFixture107,secondLevelLifecycle107,levelGuards}=await import('./level107-second.mjs');
  const priorLevel107=Object.hasOwn(grant,'asmBootProof')?
   (await import('./level107-preboot.mjs')).priorPrebootLevel107:
   (await import('./level107-prerequisite.mjs')).priorLevel107;
  const fixture=secondLevelFixture107(),key=step+side;
  const ref=priorLevel107(grant,side,step,fixture,root);
  const bound=()=>current()&&same(priorLevel107(grant,side,step,fixture,root),ref);
  record(key+'-intent',{side,step,fixture:grant.wizardFixture});
  let seq=0;
  const result=await isolatedModule(links[index],index,ref,'guard',async(guest,client,confirm)=>
   secondLevelLifecycle107(guest,async action=>{
    check(action===levelGuards[seq]&&bound());await confirm();check(bound());
    record(key+'-guard-'+(++seq),{action,fixture});
    return true;
   },ref,grant.references[index].saved));
  check(bound()&&seq===levelGuards.length&&result.scope===fixture&&result.slot===2&&result.cleanup===true&&
   result.status==='RESTORED'&&result.postStateInverse==='CLEAN'&&result.rollbackVerified===true&&
   result.provisioningVerified===true&&result.promptActive===true&&result.sameBoot===true&&
   result.runningMatched===true&&result.savedMatched===true&&result.restartVerified===false&&
   result.trafficVerified===false&&result.productionApproved===false&&result.deploymentEnabled===false);
  record(key+'-result',result);
  return result;
 }
 if(step==='level-lifecycle'){
  check(scope==='workflow94'&&side==='1'&&current()&&grant.expires>Date.now()+1050000);
  const {levelFixture107,levelLifecycle107,levelGuards}=await import('./level107-lifecycle.mjs');
  const fixture=levelFixture107(),key=step+side;
  const ref=levelTarget107(grant,side,step,fixture);
  record(key+'-intent',{side,step,fixture:grant.wizardFixture});
  let seq=0;
  const result=await isolatedModule(links[index],index,ref,'guard',async(guest,client,confirm)=>
   levelLifecycle107(guest,async action=>{
    check(action===levelGuards[seq]&&current());await confirm();check(current());
    record(key+'-guard-'+(++seq),{action,fixture});
    return true;
   },ref));
  check(current()&&seq===levelGuards.length&&result.scope===fixture&&result.cleanup===true&&
   result.status==='RESTORED'&&result.postStateInverse==='CLEAN'&&result.rollbackVerified===true&&
   result.provisioningVerified===true&&result.promptActive===true&&result.sameBoot===true&&
   result.runningMatched===true&&result.savedMatched===true&&result.restartVerified===false&&
   result.trafficVerified===false&&result.productionApproved===false&&result.deploymentEnabled===false);
  record(key+'-result',result);
  return result;
 }
 if(step==='report-lifecycle'){
  check(scope==='workflow94'&&current()&&grant.expires>Date.now()+1050000);
  const {reportLifecycleFixture,reportLifecycle,reportGuards}=await import('./report107-lifecycle.mjs');
  const fixture=reportLifecycleFixture(),key=step+side;
  const ref=moduleTarget(grant,side,step,fixture);
  record(key+'-intent',{side,step,fixture:grant.wizardFixture});
  let seq=0;
  const result=await isolatedModule(links[index],index,ref,'guard',async(guest,client,confirm)=>
   reportLifecycle(guest,async action=>{
    check(action===reportGuards[seq]&&current());await confirm();check(current());
    record(key+'-guard-'+(++seq),{action,fixture});
    return true;
   },ref));
  check(current()&&seq===reportGuards.length&&result.scope===fixture&&result.cleanup===true&&
   result.status==='RESTORED'&&result.postStateInverse==='CLEAN'&&result.rollbackVerified===true&&
   result.trafficVerified===false&&result.deliveryVerified===false&&result.gtmSavedRestored===true&&
   result.productionApproved===false&&result.deploymentEnabled===false);
  record(key+'-result',result);
  return result;
 }
 if(step==='report-survey'){
  check(scope==='workflow94'&&current()&&grant.expires>Date.now()+1050000);
  const {reportFixture,reportSurvey,reportVectors}=await import('./report107-survey.mjs');
  const fixture=reportFixture(),key=step+side;
  const ref=moduleTarget(grant,side,step,fixture);
  record(key+'-intent',{side,step,fixture:grant.wizardFixture});
  let seq=0;
  const result=await isolatedModule(links[index],index,ref,'guard',async(guest,client,confirm)=>
   reportSurvey(guest,async action=>{
    check(current());await confirm();check(current());
    record(key+'-guard-'+(++seq),{action,fixture});
    return true;
   },ref));
  check(current()&&seq===2+reportVectors().length&&result.scope===fixture&&result.cleanup===true&&
   result.status==='DISCARDED'&&result.validationOnly===true&&result.rollbackVerified===false&&
   result.deliveryVerified===false&&result.productionApproved===false&&result.deploymentEnabled===false);
  record(key+'-result',result);
  return result;
 }
 if(step==='listener-survey'){
  check(scope==='workflow94'&&current()&&grant.expires>Date.now()+1050000);
  const {listenerFixture,listenerSurvey,listenerVectors}=await import('./listener107-survey.mjs');
  const fixture=listenerFixture(),key=step+side;
  const ref=routingTarget(grant,side,step,fixture);
  record(key+'-intent',{side,step,fixture:grant.wizardFixture});
  let seq=0;
  const result=await isolatedModule(links[index],index,ref,'guard',async(guest,client,confirm)=>
   listenerSurvey(guest,async action=>{
    check(current());await confirm();check(current());
    record(key+'-guard-'+(++seq),{action,fixture});
    return true;
   },ref));
  check(current()&&seq===2+2*listenerVectors().length&&result.scope===fixture&&result.cleanup===true&&
   result.status==='DISCARDED'&&result.validationOnly===true&&result.rollbackVerified===false&&
   result.trafficVerified===false&&result.productionApproved===false&&result.deploymentEnabled===false);
  record(key+'-result',result);
  return result;
 }
 if(step==='ldap-copy'){
  check(scope==='workflow94'&&current()&&grant.expires>Date.now()+1050000);
  const {ldapTarget107,ldapFixture107,ldapTrial107}=await import('./ldap107-live.mjs');
  const fixture=ldapFixture107(),ref=ldapTarget107(grant,side,step),key=step+side;
  record(key+'-intent',{side,step,fixture:grant.wizardFixture});
  const guards=[];
  const result=await isolatedModule(links[index],index,ref,'guard',async(guest,client,confirm)=>
   ldapTrial107(guest,async action=>{
    check(current());await confirm();check(current());
    guards.push(action);
    record(key+'-guard-'+guards.length,{action,fixture});
    return true;
   },ref));
  check(current()&&same(guards,['BEGIN','CREATE','REMOVE','RESTORED'])&&result.scope===fixture&&
   result.status==='RESTORED'&&result.result==='OBSERVED'&&result.family===step&&result.method==='tmsh-merge'&&
   result.modules==='apm,ltm'&&result.encryptedMarkerObserved===true&&result.missingBind==='REJECTED 01071176:3'&&
   result.postStateInverse==='CLEAN'&&result.cleanup===true&&result.disposableCopy===true&&
   result.applianceLoggingVerified===false&&result.authenticationVerified===false&&
   result.offlineRollbackVerified===false&&result.serviceAttached===false&&result.trafficVerified===false&&
   result.productionApproved===false&&result.deploymentEnabled===false);
  record(key+'-result',result);
  return result;
 }
 if(step==='waf-signature'){
  check(scope==='workflow94'&&current()&&grant.expires>Date.now()+1050000);
  const {wafSignatureTarget,wafSignatureFixture,wafSignatureTrial}=await import('./waf107-signature-live.mjs');
  const fixture=wafSignatureFixture(),ref=wafSignatureTarget(grant,side,step),key=step+side;
  record(key+'-intent',{side,step,fixture:grant.wizardFixture});
  const guards=[];
  const result=await isolatedModule(links[index],index,ref,'guard',async(guest,client,confirm)=>
   wafSignatureTrial(guest,async action=>{
    check(current());await confirm();check(current());
    guards.push(action);
    record(key+'-guard-'+guards.length,{action,fixture});
    return true;
   },ref));
  check(current()&&same(guards,['BEGIN','IMPORT','REMOVE','RESTORED no'])&&result.scope===fixture&&
   result.status==='RESTORED'&&result.result==='OBSERVED'&&result.family===step&&result.method==='tmsh-json-load'&&
   result.modules==='asm,ltm'&&result.signatureId===200104718&&result.installedVendor===true&&
   typeof result.revision==='string'&&/^[1-9][0-9]{0,14}$/.test(result.revision)&&
   result.selectedFieldsVerified===true&&result.staging===false&&result.blockingMode==='enabled'&&
   result.enforcementMode==='blocking'&&result.effectiveFlagsMatched===true&&result.postStateInverse==='CLEAN'&&
   result.inverseOnly===true&&result.reconciled===false&&result.cleanup===true&&result.disposableCopy===true&&
   result.offlineRollbackVerified===false&&result.policyContentVerified===false&&result.serviceAttached===false&&
   result.trafficVerified===false&&result.productionApproved===false&&result.deploymentEnabled===false);
  record(key+'-result',result);
  return result;
 }
 if(step==='waf-split'){
  check(scope==='workflow94'&&current()&&grant.expires>Date.now()+1050000);
  const {wafGraphTarget,wafGraphFixture,wafBindTrial}=await import('./waf107-bind.mjs');
  const fixture=wafGraphFixture(),ref=wafGraphTarget(grant,side,step),key=step+side;
  record(key+'-intent',{side,step,fixture:grant.wizardFixture});
  const guards=[];
  const result=await isolatedModule(links[index],index,ref,'guard',async(guest,client,confirm)=>
   wafBindTrial(guest,async action=>{
    check(current());await confirm();check(current());
    guards.push(action);
    record(key+'-guard-'+guards.length,{action,fixture});
    return true;
   },ref));
  check(current()&&same(guards,['BEGIN','CREATE','ATTACH','DETACH','REMOVE','RESTORED '+(result.reconciled?'yes':'no')])&&
   result.scope===fixture&&result.status==='RESTORED'&&result.cleanup===true&&result.disposableCopy===true&&
   result.fixedGraphRollbackVerified===true&&result.selectedFieldsVerified===true&&result.reconciled===false&&
   result.policyUnchanged===true&&same(result.enforcementModes,Array(3).fill('transparent'))&&
   same(result.postStateInverses,['CLEAN','CLEAN'])&&result.strictService==='REVIEW'&&
   result.offlineRollbackVerified===false&&result.trafficVerified===false&&
   result.productionApproved===false&&result.deploymentEnabled===false);
  record(key+'-result',result);
  return result;
 }
 if(step==='waf-policy'){
  check(scope==='workflow94'&&current()&&grant.expires>Date.now()+1050000);
  const {wafPolicyTarget,wafPolicyFixture,wafPolicyTrial}=await import('./waf107-policy.mjs');
  const fixture=wafPolicyFixture(),ref=wafPolicyTarget(grant,side,step),key=step+side;
  record(key+'-intent',{side,step,fixture:grant.wizardFixture});
  const guards=[];
  const result=await isolatedModule(links[index],index,ref,'guard',async(guest,client,confirm)=>
   wafPolicyTrial(guest,async action=>{
    check(current());await confirm();check(current());
    guards.push(action);
    record(key+'-guard-'+guards.length,{action,fixture});
    return true;
   },ref));
  check(current()&&same(guards,['BEGIN','CREATE','MODE '+result.observed+' '+result.enforcementMode,'REMOVE',
   'RESTORED '+(result.reconciled?'yes':'no')])&&result.scope===fixture&&result.status==='RESTORED'&&
   result.family==='waf-policy'&&result.method==='tmsh-create'&&result.modules==='asm,ltm'&&
   result.requested==='disabled'&&result.matched===(result.observed==='disabled')&&
   result.exportModeCompared===true&&result.identityVerified===true&&result.policyContentVerified===false&&
   result.offlineRollbackVerified===true&&result.inverseOnly===!result.reconciled&&
   result.postStateInverse==='CLEAN'&&result.cleanup===true&&result.disposableCopy===true&&
   result.serviceAttached===false&&result.trafficVerified===false&&
   result.productionApproved===false&&result.deploymentEnabled===false);
  record(key+'-result',result);
  return result;
 }
 if(step==='waf-mode'){
  check(scope==='workflow94'&&side==='1'&&current()&&grant.expires>Date.now()+1050000);
  const {wafMergeTarget,wafMergeFixture,wafMergeTrial}=await import('./waf107-merge.mjs');
  const fixture=wafMergeFixture(),ref=wafMergeTarget(grant,side,step),key=step+side;
  record(key+'-intent',{side,step,fixture:grant.wizardFixture});
  const guards=[];
  const result=await isolatedModule(links[index],index,ref,'guard',async(guest,client,confirm)=>
   wafMergeTrial(guest,async action=>{
    check(current());await confirm();check(current());
    guards.push(action);
    record(key+'-guard-'+guards.length,{action,fixture});
    return true;
   },ref));
  check(current()&&same(guards,['BEGIN','LOAD','MODE '+result.observed+' '+result.enforcementMode,'REMOVE',
   'RESTORED '+(result.reconciled?'yes':'no')])&&result.scope===fixture&&result.status==='RESTORED'&&
   result.postStateInverse==='CLEAN'&&result.cleanup===true&&result.disposableCopy===true&&
   result.serviceAttached===false&&result.trafficVerified===false&&
   result.productionApproved===false&&result.deploymentEnabled===false);
  record(key+'-result',result);
  return result;
 }
 if(step==='attachment-lifecycle'){
  check(scope==='workflow94'&&current()&&grant.expires>Date.now()+1050000);
  const {attachmentTarget}=await import('./attachment107-grant.mjs');
  const {attachmentFixture,attachmentLifecycle}=await import('./attachment107-lifecycle.mjs');
  const fixture=attachmentFixture(),key=step+side;
  const ref=attachmentTarget(grant,side,step,fixture);
  record(key+'-intent',{side,step,fixture:grant.wizardFixture});
  let seq=0;
  const result=await isolatedModule(links[index],index,ref,'guard',async(guest,client,confirm)=>{
   return attachmentLifecycle(guest,client,async action=>{
    check(current());await confirm();check(current());
    record(key+'-guard-'+(++seq),{action,fixture});
    return true;
   },ref);
  });
  check(current()&&seq===28&&result.scope===fixture&&result.status==='RESTORED'&&result.cleanup===true&&
   same(result.samples,Array(3).fill('A'.repeat(16)))&&result.ruleRetained===true&&result.postStateInverse==='CLEAN'&&
   result.deploymentEnabled===false&&result.productionApproved===false);
  record(key+'-result',result);
  return result;
 }
 if(['cache-lifecycle','resolver-lifecycle','app-lifecycle','dos-lifecycle','linked-lifecycle','rule-lifecycle','template-lifecycle','lsn-lifecycle','napt-lifecycle','fps-lifecycle','link-lifecycle','request-lifecycle'].includes(step)){
  const family=step.slice(0,-'-lifecycle'.length);
  const dns=family==='cache'||family==='resolver';
  const runner=dns?await import('./cache107-lifecycle.mjs'):await import('./detached107-lifecycle.mjs');
  const lifecycle=dns?runner.cacheLifecycle:runner.detachedLifecycle;
  const fixture=family==='fps'?runner.detachedLifecycleScope(family,grant.moduleTrial.name):
   (dns?runner.cacheLifecycleScope:runner.detachedLifecycleScope)(family);
  const ref=(family==='request'?requestCopyTarget:family==='link'?routingTarget:family==='lsn'||family==='napt'?carrierTarget:family==='fps'?fraudTarget:
   family==='rule'||family==='template'?fileTarget107:combinedTarget)(grant,side,step,fixture);
  check(scope==='workflow94'&&current()&&grant.expires>Date.now()+660000);
  const key=step+side;
  record(key+'-intent',{step,side,fixture:grant.wizardFixture,disposableCopy:true});
  let count=0;
  const result=await isolatedModule(links[index],index,ref,'guard',async(guest,client,confirm)=>{
   const reserved=async()=>{
    check(current());
    await confirm();
    check(current());
    record(key+'-guard-'+(++count),{family,fixture});
    return true;
   };
   return lifecycle(guest,reserved,ref,family);
  });
  if(family==='request')check(count===4&&result.modules==='apm,ltm'&&result.attached===false&&result.sessionVerified===false&&
   result.missingAgent==='REJECTED 01020036:3'&&Array.isArray(result.missingObjects)&&result.missingObjects.length===4&&
   result.missingObjects[0]===result.missingDelete&&result.missingObjects.every(x=>/^REJECTED 01[0-9a-fA-F]{6}:3$/.test(x)));
  if(family==='link')check(count===4&&result.modules==='gtm,ltm'&&
   /^REJECTED 01[0-9a-fA-F]{6}:3$/.test(result.missingDatacenter));
  check(current()&&result.result==='OBSERVED'&&result.status==='RESTORED'&&result.family===family&&
   result.scope===fixture&&result.cleanup===true&&result.disposableCopy===true&&result.postStateInverse==='CLEAN'&&
   result.deploymentEnabled===false&&result.productionApproved===false&&result.trafficVerified===false);
  record(key+'-result',result);
  return result;
 }
 if(step==='carrier-save'||step==='fraud-save'||step==='routing-save'||step==='asm-save'||step==='apm-save'){
  const fps=step==='fraud-save',route=step==='routing-save',policy=step==='asm-save',access=step==='apm-save';
  const {priorApmRequest,priorAsmRequest,priorRoutingRequest,priorFraudRequest,priorCarrierRequest,saveProgram}=access?
   await import('./apm107-save.mjs'):policy?
   await import('./asm107-save.mjs'):route?await import('./routing107-save.mjs'):fps?await import('./fraud107-save.mjs'):await import('./carrier107-save.mjs');
  const priorRequest=access?priorApmRequest:policy?priorAsmRequest:route?priorRoutingRequest:fps?priorFraudRequest:priorCarrierRequest;
  check(scope==='workflow94'&&current()&&grant.expires>Date.now()+660000);
  const ref=priorRequest(grant,side,root),key=step+side;
  record(key+'-intent',{step,side,fixture:grant.wizardFixture});
  const result=await isolatedModule(links[index],index,ref,'provision',async(guest,client,confirm)=>{
   await confirm();
   check(current()&&same(ref,priorRequest(grant,side,root)));
   record(key+'-dispatch',{step,side,fixture:grant.wizardFixture});
   const r=spawnSync('/usr/bin/ssh',[...guest,"bash -c '"+saveProgram(ref).replaceAll("'","'\\''")+"'"],{input:'',
    stdio:['pipe','pipe','ignore'],encoding:'utf8',timeout:75000,maxBuffer:128});
   if(r.status!==0||r.stdout!=='SAVED\n'){
    console.error(access?'APM save unconfirmed':policy?'ASM save unconfirmed':route?'Routing save unconfirmed':fps?'FPS save unconfirmed':'Carrier save unconfirmed',Number.isInteger(r.status)?r.status:'transport');
    throw Error(access?'APM_SAVE_UNCONFIRMED':policy?'ASM_SAVE_UNCONFIRMED':route?'ROUTING_SAVE_UNCONFIRMED':fps?'FPS_SAVE_UNCONFIRMED':'CARRIER_SAVE_UNCONFIRMED');
   }
   check(current());
   return {result:'REQUESTED',modules:ref.modules,savedChanged:true,
    provisioningVerified:false,rollbackVerified:false,productionApproved:false,deploymentEnabled:false};
  });
  check(current());
  record(key+'-result',result);
  return {...result,result:'OBSERVED',status:'REQUESTED'};
 }
 const apm=step==='apm-provision'||step==='apm-restore';
 const asm=step==='asm-provision'||step==='asm-restore';
 const route=step==='routing-provision'||step==='routing-restore';
 const fraud=step==='fraud-provision'||step==='fraud-restore';
 const carrier=step==='carrier-provision'||step==='carrier-restore';
 const combined=step==='combined-provision'||step==='combined-survey';
 if(Object.hasOwn(grant,'moduleTrial')||step==='module-survey'||step==='module-provision'||combined){
  const probes=await import('./module106-survey.mjs');
  const actions=await import('./module106-provision.mjs');
  const surveyScope=combined?probes.combinedSurveyScope:probes.surveyScope;
  const survey=combined?probes.combinedSurvey:probes.survey;
  const provision=combined?actions.provisionCombined:actions.provision;
  const ref=apm?apmTarget(grant,side,step,actions.apmFixture(grant.moduleTrial,step)):
   asm?asmTarget(grant,side,step,actions.asmFixture(grant.moduleTrial,step)):
   route?routingTarget(grant,side,step,actions.routingFixture(grant.moduleTrial,step)):
   fraud?fraudTarget(grant,side,step,actions.fraudFixture(grant.moduleTrial,step)):
   carrier?carrierTarget(grant,side,step,actions.carrierFixture(grant.moduleTrial,step)):
   (combined?combinedTarget:moduleTarget)(grant,side,step,surveyScope());
  check(scope==='workflow94'&&current()&&grant.expires>Date.now()+660000);
  const apply=apm||asm||route||fraud||carrier||step==='module-provision'||step==='combined-provision';
  record(step+side+'-intent',{step,side,fixture:grant.wizardFixture});
  const result=await isolatedModule(links[index],index,ref,apply?'provision':'guard',async(guest,client,confirm)=>{
   const reserved=async()=>{check(current());await confirm();check(current());return true};
   if(apm)return actions.provisionApm(guest,reserved,ref,step);
   if(asm)return actions.provisionAsm(guest,reserved,ref,step);
   if(route)return actions.provisionRouting(guest,reserved,ref,step);
   if(fraud)return actions.provisionFraud(guest,reserved,ref,step);
   return carrier?actions.provisionCarrier(guest,reserved,ref,step):apply?provision(guest,reserved,ref):survey(guest,reserved,ref);
  });
  check(current()&&result.productionApproved===false);
  if(apply)check(result.result==='REQUESTED'&&result.deploymentEnabled===false&&
   result.provisioningVerified===false&&result.rollbackVerified===false);
  else check(result.result==='OBSERVED'&&result.cleanup===true&&result.validationOnly===true);
  record(step+side+'-result',result);
  return apply?{...result,result:'OBSERVED',status:'REQUESTED'}:result;
 }
 if(scope==='ha94'){
  check(['ltm','interfaces','trust','group','bootstrap','sync','service','mirror','mirrored','match','priority','inverse','handoff','remove','inspect'].includes(step));
  for(const [i,link] of links.entries()){
   const r=grant.references[i];
   checkCopy(link,r,i,step!=='ltm');
   if(step==='ltm'&&i===index){
    const {boot,saved,running}=observe(link,i);
    check(boot===r.boot&&saved===r.saved&&running===r.running);
   }
  }
  check(current());
  const action=step+side+'-'+Date.now();
  record(action,{scope,step,side});
  const result=await paired(links[0].guest,links[1].guest,step,side,step==='trust'?'tty':undefined,true);
  check(current());
  record(action+'-result',result);
  return result;
 }
 if(scope==='wafcopy94'){
  const {guard,wafScope}=await import('./attended-waf.mjs');
  const {provision}=await import('./attended-waf-copy.mjs');
  const ref=grant.references[index];
  check(index===1&&step===(ref.modules==='apm,ltm'?'provision':'guard')&&
   grant.wizardFixture===explicitScope&&grant.expires>Date.now()+660000&&
   ref.disposableCopy===true&&grant.disposableCopies===true&&current());
  record(step+'-copy-intent',{step,fixture:wafScope,explicitScope,side});
  const result=await isolatedCopy(links[index],ref,step,(guest,client,confirm)=>{
   const reserved=async()=>{check(current());await confirm();check(current());return true};
   return step==='provision'?provision(guest,reserved,ref):guard(guest,client,reserved,ref);
  });
  check(current()&&result.productionApproved===false&&result.deploymentEnabled===false);
  record(step+'-copy-result',result);
  if(step==='provision'){
   check(result.result==='REQUESTED'&&!result.provisioningVerified&&!result.rollbackVerified);
   return {...result,result:'OBSERVED',status:'REQUESTED'};
  }
  check(result.result==='OBSERVED'&&result.cleanup===true);
  return result;
 }
 if(scope==='waf94'){
  const {guard,wafScope}=await import('./attended-waf.mjs');
  check(index===0&&step===(grant.cleanup?'clean-guard':'guard')&&grant.wizardFixture===explicitScope&&grant.expires>Date.now()+660000);
  if(grant.cleanup){
   const {interrupted,recoverProfile}=await import('./attended-waf-recovery.mjs');
   const dirty=interrupted(root,grant),ref=grant.references[0];
   record('clean-guard-intent',{step,dirty,side});
   const result=await isolated(links[index],index,ref,(guest,client,confirm)=>
    recoverProfile(guest,async()=>{check(current());await confirm();check(current())},ref,dirty),dirty);
   record('clean-guard-result',result);
   return result;
  }
  const ref=grant.references[index];
  check(current()&&ref.modules==='asm,ltm');
  record('guard-intent',{step,fixture:wafScope,explicitScope,side});
  const result=await isolated(links[index],index,ref,(guest,client,confirm)=>
   guard(guest,client,async()=>{check(current());await confirm();check(current())},ref));
  check(current()&&result.cleanup===true&&result.productionApproved===false);
  record('guard-result',result);
  return result;
 }
 if(step==='request-survey'){
  const {requestScope,requestSurvey}=await import('./request107.mjs');
  const fixture=requestScope(side),key=step+side;
  check(scope==='workflow94'&&current()&&grant.expires>Date.now()+540000&&
   grant.wizardFixture===fixture&&grant.disposableCopies===false&&grant.deploymentEnabled===false&&
   !['moduleWorker','moduleTrial','platformTrial','cleanup'].some(k=>Object.hasOwn(grant,k)));
  const ref=grant.references[index];
  check(ref.name==='F5BIGIP'+side&&ref.modules===['asm,ltm','apm,ltm'][index]&&!Object.hasOwn(ref,'disposableCopy'));
  record(key+'-intent',{step,side,fixture,validationOnly:true});
  let seq=0;
  const result=await isolated(links[index],index,ref,(guest,client,confirm)=>
   requestSurvey(guest,async()=>{
    check(current());await confirm();check(current());
    record(key+'-guard-'+(++seq),{step,side,fixture});
    return true;
   },ref));
  check(current()&&seq===6&&result.scope===fixture&&result.status==='DISCARDED'&&result.cleanup===true&&
   result.validationOnly===true&&result.productionApproved===false&&result.deploymentEnabled===false&&
   result.rollbackVerified===false&&result.trafficVerified===false);
  record(key+'-result',result);
  return result;
 }
 if(step==='remedy-survey'||step==='original-survey'||step==='dns-survey'||step==='reduced-survey'||step==='capacity-survey'||step==='extended-survey'||step==='recovery-survey'||step==='stage-survey'){
  const probes=await import('./extended106-trial.mjs');
  const capacity=await import('./module106-survey.mjs');
  const remedies=await import('./remedy107.mjs');
  const {surveyScope,survey}=step==='remedy-survey'?
   {surveyScope:remedies.remedyScope,survey:remedies.remedySurvey}:step==='original-survey'?
   {surveyScope:capacity.originalScope,survey:capacity.originalSurvey}:step==='dns-survey'?
   {surveyScope:capacity.dnsScope,survey:capacity.dnsSurvey}:step==='reduced-survey'?
   {surveyScope:capacity.reducedScope,survey:capacity.reducedSurvey}:step==='capacity-survey'?
   {surveyScope:capacity.capacityScope,survey:capacity.capacitySurvey}:step==='recovery-survey'?
   {surveyScope:probes.recoveryScope,survey:probes.recoverySurvey}:step==='stage-survey'?
   {surveyScope:probes.stageScope,survey:probes.stageSurvey}:probes;
  check(scope==='workflow94'&&grant.wizardFixture===surveyScope()&&grant.expires>Date.now()+540000);
  record(step+side+'-intent',{step,side,validationOnly:true});
  const result=await isolated(links[index],index,grant.references[index],(guest,client,confirm)=>
   survey(guest,async()=>{check(current());await confirm()},grant.references[index]));
  check(current()&&result.cleanup===true);
  record(step+side+'-result',result);
  return result;
 }
 const matrix=matrixScope(step);
 if(matrix){
  check(scope==='workflow94'&&index===0&&grant.wizardFixture===matrix&&grant.expires>Date.now()+1860000);
  record(step+'-intent',{step,paired:true,validationOnly:true});
  const result=await matrixTrial(step,links,grant,async()=>{check(current())});
  check(current());
  record(step+'-result',result);
  return result;
 }
 const qa=step.startsWith('qa106-')&&campaignScope(step.slice(6),grant.platformTrial?.wave);
 if(qa)check(grant.wizardFixture===qa&&grant.platformTrial.platform===step.slice(6)&&grant.platformTrial.side===side);
 const temporal=step.startsWith('temporal-')&&temporalScope(step.slice(9));
 if(temporal)check(!grant.platformTrial?.wave&&grant.wizardFixture===temporal&&grant.platformTrial?.platform===step.slice(9)&&
  grant.platformTrial.side===side&&grant.scope==='workflow94');
 const wizard=wizardScope(step);
 if(wizard)check(grant.wizardFixture===wizard);
 check(scope==='workflow94'&&(qa||temporal||wizard||['clean','lost-ack','qualify','plans','cleanup-plans','cleanup-service','cleanup-fixture','cleanup-interface','inventory','service-plan'].includes(step)));
 const ref=grant.references[index],key=step+side;
 const requestId='trial-'+intent.slice(0,24)+'-'+key;
 const epoch=sha(requestId+ref.boot);
 check(grant.expires>Date.now()+540000);
 record(key+'-intent',{requestId,epoch,step,side});
 if(step==='cleanup-interface'){
  check(grant.wizardFixture==='interface-recovery'&&grant.cleanup.side===side&&/^[a-f0-9]{64}$/.test(grant.cleanup.journal));
  const {interfaceRecovery}=await import('./interface-recovery.mjs');
  const file=root+'/trial-'+grant.cleanup.journal+'-wizard-interface'+side+'.sqlite';
  const ok=await isolated(links[index],index,ref,(guest,client,confirm)=>
   interfaceRecovery(guest,async()=>{check(current());await confirm()},ref,file),grant.cleanup.dirty);
  check(ok&&current());
  const result={result:'OBSERVED',cleanup:true,status:'CLEANUP_ONLY',productionApproved:false};
  record(key+'-result',result);
  return result;
 }
 if(step==='cleanup-fixture'){
  check((side==='1'&&['qa106-scheduled-drift','qa106-ntp-recovery'].includes(grant.wizardFixture)||
   side==='2'&&['qa106-category-recovery','qa106-partition-recovery'].includes(grant.wizardFixture))&&grant.cleanup.side===side);
  const {cleanupFixture}=await import('./fixture106-recovery.mjs');
  const result=await isolated(links[index],index,ref,(guest,client,confirm)=>
   cleanupFixture(guest,client,async()=>{check(current());await confirm()},grant,root),grant.cleanup.dirty);
  check(current());
  record(key+'-result',result);
  return result;
 }
 if(step==='cleanup-service'){
  check(grant.wizardFixture==='first-monitor-recovery'&&side==='1'&&grant.cleanup.side===side);
  const {serviceRecovery}=await import('./attended-service-recovery.mjs');
  const result=await isolated(links[index],index,ref,(guest,client,confirm)=>
   serviceRecovery(guest,client,async()=>{check(current());await confirm()},grant,root),grant.cleanup.dirty);
  check(current());
  record(key+'-result',result);
  return result;
 }
 if(step==='cleanup-plans'){
  check(grant.wizardFixture==='studio_trial_node+studio_trial_pool'&&grant.cleanup.side===side);
  const {cleanupPlans}=await import('./plan-cleanup.mjs');
  const result=await isolated(links[index],index,ref,(guest,client,confirm)=>
   cleanupPlans(guest,async()=>{check(current());await confirm()},grant,root,index),grant.cleanup.dirty);
  record(key+'-result',result);
  return result;
 }
 if(qa||temporal||wizard||step==='qualify'||step==='plans'||step==='inventory'||step==='service-plan'){
  if(step==='service-plan')check(grant.wizardFixture==='profile-review+studio_trial_node+studio_trial_pool+studio_trial_vip');
  if(step==='plans')check(grant.wizardFixture==='studio_trial_node+studio_trial_pool');
  let seq=0;
  const stage=name=>record(key+'-stage-'+(++seq),name);
  const result=await isolated(links[index],index,ref,async(guest,client,confirm)=>{
   if(qa){
    const authorized=async()=>{check(current());await confirm();check(current())};
    const spec=grant.platformTrial;
    const probes=[];
    if(spec.wave==='edges'){
     const management=running=>{
      const seen=observe(links[index],index,running);
      check(seen.running===running&&seen.saved===ref.saved&&seen.boot===ref.boot&&seen.modules===ref.modules);
      return 'MANAGEMENT';
     };
     probes.push(...await exercise106(spec,guest,client,authorized,ref,stage,management));
     management(ref.running);
    }
    const restored=await qualifyLive(guest,client,authorized,ref,prefix+key+'.sqlite',stage,spec);
    return probes.length?{...restored,batches:[...probes,...restored.batches]}:restored;
   }
   if(step==='wizard-interface'){
    // The interface must start unused. The normal HTTP fixture owns 1.1.
    const file=prefix+key+'.sqlite';
    writeFileSync(file,'',{mode:0o600,flag:'wx',flush:true});
    const phases=[];
    const authorized=async()=>{check(current());await confirm()};
    const baseline=()=>{
     const seen=observe(links[index],index);
     check(seen.running===ref.running&&seen.saved===ref.saved&&seen.boot===ref.boot&&seen.modules===ref.modules);
    };
    let r;
    try{
     r=await wizardTrial(step,guest,client,authorized,ref,file,stage,(phase,db)=>{
      const running=phase==='after'?JSON.parse(db.prepare("SELECT plan FROM changes WHERE stage='DISPATCHING'").get().plan).changed.split(' ')[4]:ref.running;
      const seen=observe(links[index],index,running);
      check(seen.running===running&&seen.saved===ref.saved&&seen.boot===ref.boot&&seen.modules===ref.modules);
      phases.push(phase);
      return true;
     });
    }catch(error){
     if(/^[A-Z_]{2,40}$/.test(error.message))stage('failure-'+error.message);
     await authorized();
     try{baseline()}catch{
      const {interfaceRecovery}=await import('./interface-recovery.mjs');
      check(await interfaceRecovery(guest,authorized,ref,file));
      await authorized();
      baseline();
      stage('emergency-restoration');
     }
     throw error;
    }
    check(same(phases,['before','before','after','before']));
    return {...r,managementChecks:phases,cleanup:true};
   }
   return qualifyLive(guest,client,async()=>{check(current());await confirm()},ref,prefix+key+'.sqlite',stage,temporal?grant.platformTrial:wizard?step:step==='service-plan'?'service':step==='inventory'?'inventory':step==='plans');
  });
  check(current());
  record(key+'-result',result);
  return {result:'OBSERVED',...result};
 }
 const dbs=[];
 try{
  function create(role){
   const path=prefix+key+'-'+role+'.sqlite';
   writeFileSync(path,Buffer.alloc(0),{flag:'wx',mode:0o600,flush:true});
   const db=new DatabaseSync(path);
   dbs.push(db);
   const journal=deploymentJournal(db);
   syncDir(root);
   const {dev,ino}=lstatSync(path,{bigint:true});
   return {journal,valid(){
    const f=lstatSync(path,{bigint:true});
    return f.dev===dev&&f.ino===ino&&f.isFile()&&f.nlink===1n&&(f.mode&0o777n)===0o600n;
   }};
  }
  const a=create('controller'),b=create('service');
  function authorize(plan,s,e,expires){
   check(current()&&e===epoch&&plan.target===ref.target&&plan.requestId===requestId&&plan.adapter===grant.code);
   let used=false,claimed=false;
   const valid=(x,id,y)=>x===s&&id===requestId&&y===epoch&&Date.now()<expires&&a.valid()&&b.valid()&&current();
   return {
    checkOriginal:(target,x,y)=>target===ref.target&&valid(x,requestId,y),
    consumeTrial(x,id,y){
     check(!used&&valid(x,id,y)&&a.journal.status(s)==='RESERVED');
     record(key+'-consume',{s,id,y});return used=true;
    },
    claimRehearsal(x,id,y,nonce){
     check(used&&!claimed&&valid(x,id,y)&&a.journal.status(s)==='DISPATCHING'&&
      b.journal.status(s)==='RESERVED'&&/^[a-f0-9]{64}$/.test(nonce));
     record(key+'-dispatch',{s,id,y,nonce});return claimed=true;
    }
   };
  }
  let seq=0;
  function stage(name){
   check(/^[A-Za-z_]{1,32}$/.test(name));
   record(key+'-stage-'+(++seq),name);
  }
  const result=await isolated(links[index],index,ref,(guest,client,confirm)=>
   workflow({guest,client,ref,confirm,requestId,epoch,adapter:grant.code,journal:a.journal,
    serviceJournal:b.journal,authorize,scenario:step,stage}));
  check(current()&&a.valid()&&b.valid());
  record(key+'-result',result);
  return {result:'OBSERVED',...result};
 }finally{for(const db of dbs)db.close()}
}
