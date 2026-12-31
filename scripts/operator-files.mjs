// Include only release inputs. Never package a controller home, target or journal.
import {readdirSync} from 'node:fs';
import {pairedLdapGroup107,pairedWafGraphGroup107,pairedWafSignatureGroup107} from './paired-groups107.mjs';
import {binaryName,sqlName} from '../delivery/binary.mjs';
import {operatorAssets} from './rc88-offline-build.mjs';
import {extendedSamples,additionalSamples,moduleSamples} from '../public/extended-operations.mjs';
import {extendedRow} from '../lib/scoped-model106.mjs';
import {requireExtendedQualification} from '../lib/extended-qualification.mjs';
import {paired106,reports} from './qualification-106.mjs';
import {pairedUdpGroup107,pairedWaftGroup107,pairedGroups107,pairedFiles107,pairedAttachmentGroup107} from './paired-groups107.mjs';
if(!paired106())throw Error('Check the paired 1.06 trial records before packaging');
for(const change of [...extendedSamples,...additionalSamples,...moduleSamples])requireExtendedQualification([extendedRow(change)]);
if(!pairedGroups107().verified)throw Error('Check the seven fixed VE proposals, wizard selections and paired evidence before packaging');
const fileCheck=pairedFiles107();
if(fileCheck.status==='HOLD')throw Error('Check the fixed file selections, VE profiles and paired rollback evidence before packaging');
if(!pairedWaftGroup107().verified)throw Error('Check both direct transparent policy receipts before packaging');
if(pairedLdapGroup107().status==='HOLD')throw Error('Check both LDAP receipts before packaging');
if(pairedWafSignatureGroup107().status==='HOLD')throw Error('Check both signature policy receipts before packaging');
if(pairedWafGraphGroup107().status==='HOLD')throw Error('Check both projected attachment receipts before packaging');
const udpCheck=pairedUdpGroup107();
if(udpCheck.status==='HOLD')throw Error('Check both UDP listener receipts before packaging');
const attachmentCheck=pairedAttachmentGroup107();
if(attachmentCheck.status==='HOLD')throw Error('Check the fixed attachment selection and paired rollback evidence before packaging');
const files=`
 lib/ldap107-qualification.mjs lib/ldap107-guest.sh lib/ldap107-private.py lib/ldap107-read.py
 ${pairedLdapGroup107().verified?'evidence/ldap-107-1.json evidence/ldap-107-2.json':''}
 lib/wafsig107-qualification.mjs lib/wafsig107-guest.sh lib/wafsig107-inventory.sh lib/wafsig107-export.sh
 ${pairedWafSignatureGroup107().verified?'evidence/waf-107-signature-1.json evidence/waf-107-signature-2.json':''}
 lib/wafgraph107-qualification.mjs lib/wafgraph107-guest.sh lib/wafgraph107-projection.sh
 ${pairedWafGraphGroup107().verified?'evidence/waf-107-projected-1.json evidence/waf-107-projected-2.json':''}
 lib/waft107-qualification.mjs lib/waft107-guest.sh lib/waft107-export.sh evidence/waf-107-direct-1.json evidence/waf-107-direct-2.json
 UDP-107.md lib/udp107-inventory.mjs lib/udp107-qualification.mjs
 VE-QUALIFICATION-107.md VE-STATUS-107.md ATTACHMENT-107.md lib/attachment107-inventory.mjs lib/attachment107-qualification.mjs lib/request107-inventory.mjs lib/request107-qualification.mjs lib/link107-inventory.mjs lib/link107-qualification.mjs lib/fps107-inventory.mjs lib/cgnat107-inventory.mjs lib/rule107-inventory.mjs lib/fixed-rule106.mjs lib/template107.mjs lib/file107-guest.mjs lib/file107-qualification.mjs lib/cache107-inventory.mjs lib/detached107-inventory.mjs lib/linked107-inventory.mjs lib/validation-probe107.mjs lib/paired107.mjs lib/paired107.sh lib/qualification107.mjs lib/protection-qualification107.mjs evidence/ui-107-live.json evidence/cache-107-live.json evidence/detached-107-live.json evidence/protection-107-live.json
 TASK-LIMITS-106.md VE-BACKLOG-106.md evidence/idle-106-http.json evidence/module-106-live.json evidence/module-106-http.json evidence/module-106-restore.json evidence/module-106-survey.json evidence/recovery-106-names.json evidence/stage-106-controls.json evidence/stage-107-controls.json evidence/remedy-107-controls.json evidence/remedy-107-exact.json evidence/additional-106-live.json evidence/extended-106-live.json evidence/extended-106-initial.json evidence/extended-106-corrections.json
OPERATOR-1.0.md STUDIO-DEPLOYMENT.md APPLICATIONS.md MCP.md MCP-QUALIFICATION.md studio.mjs studio-mcp.mjs Dockerfile.controller
 lib/controller-store.mjs lib/plan-runtime.mjs evidence/portable-controller.json evidence/mcp-controller.json
 delivery/package.json delivery/package-lock.json delivery/ledger.mjs delivery/workflows.cjs delivery/postgres.mjs delivery/temporal.mjs
 delivery/sidecar.mjs delivery/binary.mjs delivery/controller.mjs delivery/service.mjs runtime/temporal-server/LICENSE
 package.json package-lock.json server.mjs access.mjs audit.mjs connections.mjs fleet.mjs
 inactive.mjs lab-client.mjs lab-mcp.mjs lab.mjs sandbox.mjs vulnerabilities.mjs
 revisions.mjs compatibility.mjs trusted.mjs replay/examples/live.config.json
 lib/approval-inbox.mjs lib/controller-summary.mjs lib/execution-journal.mjs lib/recovery-proof.mjs
 scripts/studio-plans.mjs lib/plan-journal.mjs lib/plan-mcp.mjs lib/studio-mcp.mjs lib/plan-tools.mjs lib/action-tools.mjs lib/plan-guest.sh lib/plan-times.sh lib/plan-profiles.sh lib/plan-defaults.sh lib/plan-domain.sh lib/plan-monitor.sh lib/plan-interface.sh lib/plan-media.sh lib/verified-plan.mjs lib/extended-model.mjs lib/scoped-model106.mjs lib/gtm-model106.mjs lib/gtm-inventory106.sh lib/afm-model106.mjs lib/afm-inventory106.sh lib/profiles-model106.mjs lib/profiles-inventory106.sh lib/carrier107.mjs lib/carrier107.sh lib/protection107.mjs lib/protection107.sh lib/empty-model106.mjs lib/settings-model106.mjs lib/empty-inventory106.sh lib/settings-inventory106.sh lib/plan-extensions.sh lib/extended-qualification.mjs lib/virtual-statistics106.mjs lib/additional-qualification106.mjs lib/module-qualification106.mjs
 lib/plan-qualification.mjs lib/wizard-evidence.mjs evidence/wizard-controller.json evidence/temporal-controller.json evidence/live-plans.json
 evidence/wizard-trials.json evidence/paired-waf.json evidence/paired-guards.json
 evidence/waf-lifecycle-first.json evidence/waf-lifecycle-second.json
 evidence/live-1.0.json
 scripts/studio-live.mjs
 lib/live-qualification.mjs lib/live-priority.mjs lib/live-verify.mjs
 lib/live-guest.sh lib/live-guard.sh lib/pool-priority-adapter.mjs lib/rc47-readiness.mjs
 offline/src/interactive.sh offline/src/probe.sh offline/src/transport-probe.sh
`.trim().split(/\s+/);
files.push(binaryName,sqlName,'HANDOFF-1.06.md','STUDIO-OFFLINE.md',...reports);
if(udpCheck.verified)files.push('evidence/udp-107-live.json');
if(attachmentCheck.verified)files.push('evidence/attachment-107-live.json');
if(fileCheck.verified){
 if(fileCheck.enabled.some(id=>['rule','template'].includes(id)))files.push('evidence/file-107-live.json');
 if(fileCheck.enabled.some(id=>['lsn','napt'].includes(id)))files.push('evidence/carrier-107-live.json');
 if(fileCheck.enabled.includes('request'))files.push('evidence/request-107-live.json');
 if(fileCheck.enabled.includes('link'))files.push('evidence/link-107-live.json');
 if(fileCheck.enabled.includes('fps'))files.push('evidence/fps-107-live.json');
}
files.push('runtime/postgres/COPYRIGHT','runtime/postgres/LICENSE.md');
for(const entry of readdirSync('runtime/postgres/native',{recursive:true,withFileTypes:true})){
 if(entry.isDirectory())continue;
 if(!entry.isFile())throw Error('Unexpected database runtime file');
 files.push(entry.parentPath.replaceAll('\\','/')+'/'+entry.name);
}
if(process.platform==='win32'){
 files.push('offline/bin/windows-x86_64/studio-review.exe','Launch Studio.cmd');
}else files.push('offline/bin/linux-x86_64/bigip-offline');
for(const file of [...files,...operatorAssets.map(f=>'public/'+f)])console.log(file);
