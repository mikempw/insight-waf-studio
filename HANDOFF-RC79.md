# Insight BIG-IP Studio RC.79 handoff

## Resume here

Local checkout on this machine is C:\Users\mikew\Projects\insight-rc28. The repository is mikempw/insight-waf-studio. RC.79 application source is commit 777050c9f41741c7b903cfb3330a8aab7b55c4e7 on rc79-production. The next branch rc80-appliance-parity was created directly from that commit. Original rc27-unified-lab commit e95d38375516d88a78dd916297d737c33391c26f is an ancestor. The last locally known origin/main was 52499e2. Check current Git status before any integration. RC.79 was kept local.

The user authorized RC.80 through 1.0 after RC.79. Keep development and QA together, fix failures before expanding scope, and use the real appliance as the source of truth for MCPD. Keep offline use possible without an export, appliance or LLM. Use the existing application and avoid extra administration. Never report unsupported functionality as verified. Keep credentials, customer exports, private keys and raw lab inventories outside Git.

Read README.md, START-HERE.md, WORKFLOW.md, offline/README.md, RC79.md, RC77.md, RC58.md and RELEASE-CHECKS.md. Inspect the current checkout, installed build, live journal and evidence first. Windows Git may need a command-scoped exception because Administrators owns this checkout.

~~~powershell
Set-Location C:\Users\mikew\Projects\insight-rc28
git -c safe.directory=C:/Users/mikew/Projects/insight-rc28 status -sb
git -c safe.directory=C:/Users/mikew/Projects/insight-rc28 log -5 --oneline
wsl -u root docker ps --filter name=insight-studio
curl.exe -fsS http://localhost:8080/healthz
~~~

## RC.79 installation

The local WSL Docker app at http://localhost:8080 used insight-studio-rc79-studio and volume insight-studio-rc79-studio-data. Its image ID was sha256:a7d709b11ac4f88943b40f09a0c7ff28a77e825fa61238ae46fdf972cc255966. The running server and five browser assets matched source. The preceding container insight-studio-rc79-local and its data were preserved. The local script ~/insight-rc79-ui/studio.sh is specific to those two builds. Check its preconditions. Rollback starts an older data copy. Preserve new data and export browser drafts first. A changed image needs its own checked upgrade path.

Release readiness requests counts from the original controller via the existing user's local-summary.socket. See RC79.md for installation details. The Docker app has no journal mount or appliance secrets. An unavailable listener means current counts are unknown. Recorded results remain separate. This installation is a lab preview. Production writes remain disabled.

## Code map

* public/change-wizard.mjs implements guided tasks, advanced modules, dependency ordering and temporary models. public/verification.mjs checks TMSH and JSON WAF drafts independently. public/rollback-evidence.mjs checks inverse evidence and the fixed-tag limitation.
* public/offline-worker.js contains the shipped Rust WebAssembly engine. Sources are in offline/. Keep the native and browser engines aligned. replay/ contains the Rust replay engine. server.mjs runs the Node 24 control service.
* scripts/recorded-batches.mjs derives the fixed lab index. public/recorded-batches.mjs matches commands. test/rc79-rules.test.mjs verifies the index and replays each unique case.
* lab-mcp.mjs and test/ve-protocol.mjs implement scoped operations. lib/pool-session.mjs bounds waits. lib/rehearsal.mjs and lib/execution-journal.mjs enforce one-use approvals and recovery. An unresolved in-flight mutation closes the session and preserves quarantine.
* public/readiness.mjs displays recorded results. scripts/release-readiness.mjs checks pinned historical evidence and optionally the original journal. lib/rc47-readiness.mjs is diagnostic only. Production execution remains unqualified.

## Verification at RC.79

The Node suite reported 643 tests with 637 passing and six privilege-dependent skips. The separate privileged run passed 51 tests including those six. These counts overlap. The RC.78 upgrade and isolated restore drills passed. Chrome walkthroughs passed at 1280 and 375 pixels for publishing an application, network setup, switching pools, changing a monitor and limiting node connections. The catalog test covered 80 choices including a discovered entry, with nine modeled, 70 held and one WAF handoff. The authenticated VE browser fixture was simulated.

Reproduce the reported user issue by switching virtual server /Common/test to pool /Common/test. Verify offline needs no file. The model shows assumptions about prior state. Only a supplied baseline can produce downloadable device-specific rollback. The WAF check covers JSON draft reversal separately. It cannot establish live attachment or XML support.

Choose Try a lab-tested batch in the standalone verifier and select Verify offline. The recorded RC.77 suite on TMOS 17.5.1.6 build 0.0.25 had 176 accepted attempts across 81 distinct inputs on two VEs. RC.79 reproduced 37 unique batches with generated inverses and 44 with no net change. Eight negative controls returned 01070061. Keep a required fixed VLAN tag and validate setup and cleanup separately. Automatic allocation is an explicit choice. An edited customer command loses the recorded match. No validation-only result proves committed recovery.

## Reproduce tests

From the repo root in WSL as the original controller user, verify the local Node 24 runtime and offline npm cache are present. The last two diagnostics return 1 for known holds and 2 for unusable evidence.

~~~bash
export PATH=/tmp/node-v24.18.0-linux-x64/bin:$PATH
node -v
node --test test/*.test.mjs
node test/rc61-upgrade.mjs --rc78
node scripts/disposition-check.mjs --local-summary
node scripts/disposition-check.mjs
node scripts/release-readiness.mjs --journal "$HOME/.local/state/insight-studio/rehearsal/rc50.sqlite"
~~~

Run browser checks from Windows PowerShell with the local Playwright package and Chrome.

~~~powershell
$env:PYTHONPATH="$env:TEMP\studio-pw"
$env:BROWSER="C:\Program Files\Google\Chrome\Application\chrome.exe"
$env:STUDIO_WIZARD_LOCAL="1"
python test/rc78-walkthrough.py
python test/rc79-rules.py
python test/rc73-readiness-browser.py
python test/qualification-browser.py
~~~

The walkthrough filename predates RC.79. test/guided-services-browser.py expects a disposable local app on port 8011. test/unified.py uses a disposable server with test/verify-fixture.cjs. The prior run used WSL Node with Windows Chrome. Do not aim fixture tests at a real device.

## Production gaps and next actions

1. The original journal had 16 rows, two quarantines, zero signed decisions and no active controller reservation. Both lost-key incidents remain unresolved. The archive matched. TRUST_POLICY_MISSING was reported. A database reset, replacement keys or alternate address cannot establish past restoration. See RC58.md, RC75.md and RC76.md.
2. Only F5BIGIP1 and F5BIGIP2 are in scope. Preserve all other VMs and management networking. Use pinned scoped MCP operations. Compare the archive, VM mapping, build, provisioning, readiness and unchanged inventory before and after. RC77.md lists four allowed validation suites. Stop the affected run on any mismatch, diagnose it and retest. Keep the raw receipts private.
3. ASM/LTM exhibited software-update-status drift with no configured resolvers. APM/LTM matched its historical baseline. The cause remains unconfirmed. Preserve the raw comparison.
4. Verify actual rollback, partial transactions, interrupted controller recovery, Analytics and SSLO first use and exclusive writer controls. The previous HA trial lost five of 32 requests and observed dual-active on rejoin. Test fresh and established connections together. See RC71-PAIRED.md and RC77-HA.md.
5. Continue module coverage on the current TMOS build. Track exact positive, negative and corrected batches by profile. Distinguish attempts, unique cases, committed changes, restoration and unsupported cases. Synthetic fixtures exercise code without proving appliance behavior.
6. Customer identity lifecycle, hosted Git protections, separate-host restoration, fleet and storage failure, adapter review and security review still require evidence. Retain mandatory recovery and the production hold until qualified. No 1.0 release has been approved.

## Next session prompt

Resume from the latest local RC.80 work. Check the running build and original journal. Compare supported offline behavior with the two VEs through permitted MCP operations. Fix and retest discrepancies. Keep customer rollback and audit requirements intact. Work toward 1.0 with explicit status for unverified areas.
