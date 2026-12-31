import {pairedWizard,qualificationDigest,pairedRuns} from './wizard-evidence.mjs';
import {pairedLdap107,pairedWafGraph107,pairedWafSignature107} from '../public/ve-scope107.mjs';
import {nativePath} from './plan-runtime.mjs';
// Verify the operator build and both fixed exercise results. A matching
// installation never substitutes for review of the customer's proposal.
import {readFileSync,accessSync,constants} from 'node:fs';
import {createHash} from 'node:crypto';
import {isDeepStrictEqual} from 'node:util';
const hash=v=>createHash('sha256').update(v).digest('hex');
const path=file=>new URL('../'+file,import.meta.url);
const text=file=>readFileSync(path(file),'utf8').replaceAll('\r\n','\n');
const inputs=['lib/udp107-inventory.mjs','lib/udp107-qualification.mjs',
 'lib/ldap107-qualification.mjs','lib/ldap107-guest.sh','lib/ldap107-private.py','lib/ldap107-read.py',
 ...(pairedLdap107?['evidence/ldap-107-1.json','evidence/ldap-107-2.json']:[]),
 'lib/wafsig107-qualification.mjs','lib/wafsig107-guest.sh','lib/wafsig107-inventory.sh','lib/wafsig107-export.sh',
 ...(pairedWafSignature107?['evidence/waf-107-signature-1.json','evidence/waf-107-signature-2.json']:[]),
 'lib/wafgraph107-qualification.mjs','lib/wafgraph107-guest.sh','lib/wafgraph107-projection.sh',
 ...(pairedWafGraph107?['evidence/waf-107-projected-1.json','evidence/waf-107-projected-2.json']:[]),
 'lib/waft107-qualification.mjs','lib/waft107-guest.sh','lib/waft107-export.sh','evidence/waf-107-direct-1.json','evidence/waf-107-direct-2.json',
 'lib/cache107-inventory.mjs','lib/detached107-inventory.mjs','lib/linked107-inventory.mjs','lib/validation-probe107.mjs','lib/paired107.mjs','lib/paired107.sh','lib/qualification107.mjs','lib/protection-qualification107.mjs','evidence/cache-107-live.json','evidence/detached-107-live.json','evidence/protection-107-live.json','public/ve-scope107.mjs','public/file-scope107.mjs','lib/attachment107-inventory.mjs','lib/attachment107-qualification.mjs','lib/request107-inventory.mjs','lib/request107-qualification.mjs','lib/link107-inventory.mjs','lib/link107-qualification.mjs','lib/fps107-inventory.mjs','lib/cgnat107-inventory.mjs','lib/rule107-inventory.mjs','lib/fixed-rule106.mjs','lib/template107.mjs','lib/file107-guest.mjs','lib/file107-qualification.mjs','public/plan-actions.mjs','public/applications.mjs',
 'package-lock.json','lib/studio-mcp.mjs','lib/plan-tools.mjs','lib/plan-runtime.mjs','lib/plan-guest.sh','lib/plan-times.sh','lib/plan-profiles.sh','lib/plan-defaults.sh','lib/plan-domain.sh','lib/plan-monitor.sh','lib/plan-interface.sh','lib/plan-media.sh','lib/plan-journal.mjs','lib/plan-mcp.mjs','lib/verified-plan.mjs',
 'lib/live-priority.mjs','lib/live-guard.sh','lib/live-verify.mjs','public/rollback-evidence.mjs',
 'public/change-wizard.mjs','public/offline-worker.js','offline/src/probe.sh','offline/src/interactive.sh',
 'offline/src/transport-probe.sh','lib/extended-model.mjs','lib/scoped-model106.mjs',
 'lib/gtm-model106.mjs','lib/gtm-inventory106.sh','lib/afm-model106.mjs','lib/afm-inventory106.sh','lib/profiles-model106.mjs','lib/profiles-inventory106.sh','lib/carrier107.mjs','lib/carrier107.sh','lib/protection107.mjs','lib/protection107.sh',
 'lib/empty-model106.mjs','lib/settings-model106.mjs','lib/empty-inventory106.sh','lib/settings-inventory106.sh','lib/plan-extensions.sh','lib/extended-qualification.mjs','lib/additional-qualification106.mjs','lib/module-qualification106.mjs','lib/virtual-statistics106.mjs',
 'public/operation-exercise.mjs','public/operation-examples-a.mjs','public/operation-examples-b.mjs',
 'public/task-comparison.mjs','public/platform-task-review.mjs','public/waf-task-review.mjs','public/sslo-task-review.mjs','public/service-task-review.mjs','public/access-task-review.mjs','public/reporting-task-review.mjs',
 'public/extended-operations.mjs','public/survey-review106.mjs','public/access-operations.mjs','public/afm-operations.mjs','public/dns-operations.mjs','public/ltm-operations.mjs','public/platform-operations.mjs','public/shared-operations.mjs','public/system-operations.mjs'];
// The earlier transcript belongs to its original build. Independently bind
// the revised controller and require separate paired evidence for new forms.
export const previousBuild='5c5074fa254bce8e77ddee24da1dafa71ab49c832eb09b6d0070d786eb630621';
export const currentBuild='0aeb245f8d887e78e5b513218354181fc05252a17ae85ffb2c786d7c1a7f3bda';
// The original appliance record binds the dependency lock including two
// release labels. Compare its exact contents after restoring those labels.
// The current lock (including the labels) is independently pinned below.
export function observedInputs(file){
 const data=text(file);
 return file==='package-lock.json'?data.replace(/^( {2}| {6})"version": "1\.0\.6",/gm,
  (line,spaces)=>spaces+'"version": "1.0.0",'):data;
}
export const planBuild=()=>hash(JSON.stringify(inputs.map(file=>[file,hash(observedInputs(file))])));
// Keep the installed launchers pinned separately. The attended transport
// calls the plan tools directly and does not exercise every distribution.
const controllerFiles=['package.json','package-lock.json','studio.mjs','studio-mcp.mjs','scripts/studio-plans.mjs','scripts/studio-live.mjs',
 'lib/controller-store.mjs','lib/action-tools.mjs','delivery/controller.mjs','delivery/service.mjs',
 'delivery/ledger.mjs','delivery/sidecar.mjs','delivery/workflows.cjs','delivery/binary.mjs',
 'delivery/package.json','delivery/package-lock.json','delivery/temporal.mjs','delivery/postgres.mjs'];
const controllerPin='6985c7739dbe5b6a4f18914e8169d6aa07eeea0ada25074e849b825d1b4c06ac';
export function controllerMatches(read=text){
 return hash(JSON.stringify(controllerFiles.map(file=>[file,hash(read(file))])))===controllerPin;
}
const portablePin='e972cb2390ecebfefb7c235cf501c390addb434674a323b95b0db5f08741156d';
const observation='8996ff7a59cb4da158370bcd4ea8c98ffdd56ebfa603a0673231c5afdbbd8333';
const engines={
 linux:'2cf2cd85772bd705adcbbe7843516baab97ca6d2dcccf3d0ade7beccf8448489',
 win32:'cb3f8d4f9187726e2b087114aba2540e72de6201509d8e41989b5526760f91bb'
};
export function pairedTransactions(rows,service=false){
 const phases=service?['REVIEWED','REVIEWED','RETAINED','RETAINED','RESTORED']:['REVIEWED','RETAINED','RETAINED','RESTORED','REVIEWED','RECOVERED_FAILURE',
  'REVIEWED','RETAINED','RETAINED','RESTORED'];
 const samples=Array.from(service?'AAAAA':'AAAAAAAAAABA',letter=>letter.repeat(16));
 return Array.isArray(rows)&&rows.length===2&&rows.every((r,i)=>
  r?.result==='OBSERVED'&&r.status==='OBSERVED'&&r.version==='17.5.1.6'&&r.build==='0.0.25'&&
  r.modules===['asm,ltm','apm,ltm'][i]&&r.cleanup===true&&r.productionApproved===false&&r.replayRejected===true&&
  isDeepStrictEqual(r.phases,phases)&&isDeepStrictEqual(r.samples,samples)&&
  Array.isArray(r.proposals)&&r.proposals.length===2&&new Set(r.proposals).size===2&&
  r.proposals.every(x=>typeof x==='string'&&/^[a-f0-9]{64}$/.test(x))&&isDeepStrictEqual(r.proposals,rows[0].proposals));
}
export function planQualification(){
 try{
  if(!Object.hasOwn(engines,process.platform)||process.arch!=='x64')return false;
  if(!controllerMatches())return false;
  accessSync(nativePath,constants.X_OK);
  const bytes=text('evidence/live-plans.json'),record=JSON.parse(bytes);
  const portable=text('evidence/portable-controller.json'),latest=JSON.parse(portable);
  const sdk=text('evidence/mcp-controller.json'),current=JSON.parse(sdk);
  const bytesV2=text('evidence/wizard-controller.json'),v2=JSON.parse(bytesV2);
  return hash(bytesV2)===qualificationDigest&&pairedRuns(v2.qualification)&&
   v2.priorAdapter==='800bb8f1990d31ad4697e68726cfd6cdcd5e550080d62a06d2aba0d18956c36d'&&
   v2.implementation===previousBuild&&planBuild()===currentBuild&&v2.previous===current.implementation&&pairedWizard(v2.wizard)&&
   pairedTransactions(v2.results)&&pairedTransactions(v2.service,true)&&
   isDeepStrictEqual(v2.results,current.results)&&isDeepStrictEqual(v2.service,current.service)&&
   hash(sdk)==='d477acf12cb8e9bea0f81df83b0d875a53af0704747c528d1a86b495946b37aa'&&
   current.previous===latest.implementation&&
   pairedTransactions(current.results)&&isDeepStrictEqual(current.results,record.results)&&
   pairedTransactions(current.service,true)&&isDeepStrictEqual(current.service,latest.service)&&
   hash(portable)===portablePin&&pairedTransactions(latest.service,true)&&
   hash(bytes)===observation&&record.implementation===latest.previous&&pairedTransactions(record.service,true)&&
   isDeepStrictEqual(latest.service.map(r=>r.proposals),record.service.map(r=>r.proposals))&&
   record.firstImplementation==='fa4cfc424da547ac05fc047bac075814b7b55e4c39e9f09677f5e177bfbe2ca6'&&pairedTransactions(record.results)&&
   hash(readFileSync(nativePath))===engines[process.platform];
 }catch{return false}
}
