// Include only release inputs. Never package a controller home, target or journal.
import {binaryName} from '../delivery/binary.mjs';
import {operatorAssets} from './rc88-offline-build.mjs';
const files=`
OPERATOR-1.0.md STUDIO-DEPLOYMENT.md APPLICATIONS.md MCP.md MCP-QUALIFICATION.md studio.mjs studio-mcp.mjs Dockerfile.controller
 lib/controller-store.mjs lib/plan-runtime.mjs evidence/portable-controller.json evidence/mcp-controller.json
 delivery/package.json delivery/package-lock.json delivery/ledger.mjs delivery/workflows.cjs
 delivery/sidecar.mjs delivery/binary.mjs delivery/controller.mjs delivery/service.mjs runtime/temporal/LICENSE
 package.json package-lock.json server.mjs access.mjs audit.mjs connections.mjs fleet.mjs
 inactive.mjs lab-client.mjs lab-mcp.mjs lab.mjs sandbox.mjs vulnerabilities.mjs
 revisions.mjs compatibility.mjs trusted.mjs replay/examples/live.config.json
 lib/approval-inbox.mjs lib/controller-summary.mjs lib/execution-journal.mjs lib/recovery-proof.mjs
 scripts/studio-plans.mjs lib/plan-journal.mjs lib/plan-mcp.mjs lib/studio-mcp.mjs lib/plan-tools.mjs lib/action-tools.mjs lib/plan-guest.sh lib/plan-times.sh lib/plan-profiles.sh lib/plan-defaults.sh lib/plan-domain.sh lib/plan-monitor.sh lib/plan-interface.sh lib/plan-media.sh lib/verified-plan.mjs
 lib/plan-qualification.mjs lib/wizard-evidence.mjs evidence/wizard-controller.json evidence/live-plans.json
 evidence/wizard-trials.json evidence/paired-waf.json evidence/paired-guards.json
 evidence/waf-lifecycle-first.json evidence/waf-lifecycle-second.json
 evidence/live-1.0.json
 scripts/studio-live.mjs
 lib/live-qualification.mjs lib/live-priority.mjs lib/live-verify.mjs
 lib/live-guest.sh lib/live-guard.sh lib/pool-priority-adapter.mjs lib/rc47-readiness.mjs
 offline/src/interactive.sh offline/src/probe.sh offline/src/transport-probe.sh
`.trim().split(/\s+/);
files.push(binaryName);
if(process.platform==='win32'){
 files.push('offline/bin/windows-x86_64/studio-review.exe','Launch Studio.cmd');
}else files.push('offline/bin/linux-x86_64/bigip-offline');
for(const file of [...files,...operatorAssets.map(f=>'public/'+f)])console.log(file);
