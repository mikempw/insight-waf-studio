# Insight BIG-IP Studio 1.06

[Try the six-step application wizard](APPLICATIONS.md) with a new service or the built-in inventory sample.

For the connected wizard, [start Studio on Windows, Linux or Docker](STUDIO-DEPLOYMENT.md#start-studio). Windows users can extract the Windows ZIP and open **Launch Studio.cmd**. WSL is optional.

Start with the [1.06 handoff](HANDOFF-1.06.md). The offline editor verifies modeled changes. To review and deploy a supported transaction in the wizard, install the [connected operator](STUDIO-DEPLOYMENT.md). The original [fixed priority command](OPERATOR-1.0.md) is also available. See the [RC.94 handoff](HANDOFF-RC94.md) for the paired sandbox checks.

[RC.91 release notes and handoff](HANDOFF-RC91.md) cover the connected and standalone builds. The [RC.91 MCPD rerun](test/rc91-ve-merge.json) matched the 95 RC.88 validation-only merges. Those archived workflows cannot deploy.

[Standalone journal recovery](RC88-LOCAL-RECOVERY.md) runs locally on Linux or WSL. Open **Qualification > Journal recovery** for instructions. [Enterprise approvals](RC88-ADMIN.md) use a separate optional service. Existing incident locks remain in force.

[RC.88 results and handoff](HANDOFF-RC88.md) describes the validation-only checks on both BIG-IP VEs, how to repeat them and the limits on recovery. Deployment remains disabled.

Open **Qualification** and choose **Show VE reviews** for the 73 Virtual Edition cases that still require review. Hardware is outside the release scope. Choose the matching scenario for guidance or load a lab example. Editing a declaration requires fresh checks of its baseline, changes and inverse. The lab result applies only to the recorded inputs.

[RC.82 results and handoff](HANDOFF-RC82.md) covers configuration merge dry runs, VE evidence, WAF comparisons and current limitations. [RC.81 handoff](HANDOFF-RC81.md) describes the preceding installation.

Use **Try a lab-tested batch** in Change verification to replay a recorded example. A single command may need other objects to exist first. When available, **How the lab tested this command** shows those setup commands. A different command or target still requires its own verification.

On Windows, run the server in WSL or Docker with data on Linux storage. Open the interface in Windows Chrome. Native Windows Node returned EPERM on a directory sync during a write test.

## Choose a task

Select **Start guided setup** to plan a TCP service with optional client TLS, create a VLAN and self IP, switch a virtual server's pool, replace a pool monitor or change a node connection limit. Short names use /Common. An application creates one node, a single-member pool and a virtual server. Confirm routing, redundancy and monitoring separately. Network setup leaves the VLAN unassigned to interfaces and sets port lockdown to Allow None.

Select **Verify offline** to check supported commands immediately. Studio builds temporary objects for dependencies, runs the exact batch in the bundled Rust model and checks the reverse change. Review the assumed starting configuration and any warnings. **Finish offline check** closes the wizard without deploying anything.

For a rollback tied to a real configuration, expand **Optional configuration file for rollback**, choose the original bigip.conf and verify again. Studio checks this file in the browser. Only a successful replay against that file can produce its downloadable rollback. The rule check alone cannot confirm the device's current objects or authorize deployment.

To learn the flow without a device export, select **Try a sample change** on the first screen. Use **Review change**, **Verify offline**, **Approval** and **Approve simulation** to see the sample node change and its rollback. A simulation does not deploy anything. Use **Clear plan** before entering real data.

Select **Customize in advanced mode** to edit the generated objects, add modules, plan targets or configure Git. Plan-only tasks remain blocked. Closing the wizard retains entries in the current page until cleared or reloaded. Keep WAF policy creation, comparison and testing in the **WAF policies** section.


[RC.77 local qualification](RC77.md) covers transaction evidence, session revocation, HA traffic and the remaining production holds. The local app stays in preview mode.

[RC.76 approval provider](RC76.md) and [RC.75 broker](RC75.md) have been exercised with disposable identities. No live custodians were enrolled.

[RC.74 log comparison](RC74.md) and [RC.73 drift diagnosis](RC73.md) compares raw appliance state with the incident archive and checks resolver presence. This inspection cannot release a hold.

[RC.72 rollback checks](RC72.md) compare intermediate service states and both cleanup orders. The wizard and trusted comparison reject conflicting recovery evidence. Live recovery remains blocked.

[RC.71 TLS measurements](RC71.md) and [paired HA checks](RC71-PAIRED.md) correlate persistent sessions, fresh requests and device roles. Live failover remains unverified.

[RC.70 qualification](RC70.md) covers independent inverse batches, crash recovery, persistent TCP checks, first-use diagnostics and Git rollback references. Both lab write holds remain in effect.

[RC.65 authority integration](RC65.md) connects paired inspection, signed incident disposition and independent archive checks. Run `node scripts/disposition-check.mjs` on the original controller. Both live holds remain.

[RC.64 controlled requalification](RC64.md) matched both VEs to the archived baseline. Both historical holds remain in place pending signed disposition and independent review. Production writes remain blocked.

[RC.63 service qualification](RC63.md) separates MCPD transaction acceptance from applied service recovery for HTTP and TLS over IPv4 and IPv6. Production changes remain blocked.

[RC.62 recovery qualification](RC62.md) adds separate signing roles and verifies that expired authority stays expired across controller restarts.

[RC.61 qualification](RC61.md) compares both VEs with the archived baseline, checks controller and recovery evidence and reports HA continuity gaps. **Production writes remain blocked.**

[RC.60 release evidence](RC60.md) covers dual review, session revocation, audit recovery, Git receipts and HTTP/TLS validation on TMOS 17.5.1.6. **Production writes remain blocked.** Run `node scripts/release-readiness.mjs` with Node 24 for the outstanding gates.

**[RC.45 safety restrictions](RC45.md)** supersede earlier write instructions. Production deployment, real fleet staging, direct inactive policy writes and new live source capture are disabled. Preview, simulation, inspection and emergency cleanup remain available.

See [RC.29 LTM qualification](RC29.md) and [RC.28 capabilities and test findings](RC28.md). **Configure a BIG-IP** now orders prerequisites and supports selected network, TLS listener and LTM changes. On Review choose Open verifier, load your baseline, run the offline checks and return to Configure a BIG-IP to review rollback. Simulation sign-off cannot authorize deployment.

The attended lab test on 17.5.1.6 build 0.0.25 validated a node, pool and TLS virtual server in one interactive transaction and discarded it. The Studio key-based path requires a dedicated account and verified host pin. Stop if the probe cannot establish batch isolation. The monitor walkthrough requires an existing pool. Older release descriptions describe their original scope.

This is an evaluation build for Ubuntu 24.04 x86-64 in WSL2. The first goal is to compare one reversible, non-production LTM transaction against your isolated lab appliance. The [current lab observations](test/rc54-live.json) cover TMOS 17.5.1.6 build 0.0.25. See the [recovery limits](RC52.md) before using a sandbox. The packaged launcher keeps inactive imports, active deployment, controller management and fleet writes off.

## Start from GitHub source

Use Node 24, npm and a Rust toolchain with Cargo. From the repository root on Linux x86-64, run the following commands. The dependency installation and builds need network access or local caches. The source includes the browser worker. Runtime binaries, local credentials and appliance data are excluded.

~~~bash
npm ci --ignore-scripts
npm ci --prefix delivery --ignore-scripts
node scripts/prepare-temporal.mjs
node scripts/prepare-postgres.mjs
cargo build --release --locked --manifest-path offline/Cargo.toml --bin bigip-offline
install -Dm755 offline/target/release/bigip-offline offline/bin/linux-x86_64/bigip-offline
cargo build --release --locked --manifest-path replay/Cargo.toml
install -Dm755 replay/target/release/insight-replay replay/bin/insight-replay-linux-x86_64
node --test test/*.test.mjs
bash start-wsl.sh
~~~

To enable validation later, stop the server and follow the isolated comparison steps below. The launcher reads the single address from the dedicated host file. Check the address and fingerprints before continuing.

## Reproduce the RC.55 release checks

After building both binaries above, stop the local server and run these checks in the source directory. The ASM integration test needs its own release example binary. No appliance access is required.

~~~bash
cargo test --locked --manifest-path offline/Cargo.toml
cargo test --locked --manifest-path replay/Cargo.toml
cargo build --release --locked --manifest-path offline/Cargo.toml --example asm_lab_recovery
node --test test/*.test.mjs
node --test test/*integration.mjs
offline/bin/linux-x86_64/bigip-offline synthetic 10000
~~~

RC.55 consolidates the development history through RC.54. The release checks passed 416 offline Rust tests, 41 replay Rust tests, 404 Node tests, seven integration tests and six Chrome suites. The synthetic run passed 10,000 cases. The rebuilt browser worker matched the committed bytes. Docker and WSL passed local health and readiness checks. These results do not establish production readiness. The [fault qualification report](RC52.md) describes the remaining recovery limits.

## Start from the optional bundled archive

Extract the downloaded archive into a new folder in the WSL Linux filesystem. Run these commands from the directory containing the download.

~~~bash
umask 077
mkdir -p "$HOME/insight-tests"
tar -xzf Insight-BIG-IP-Studio-RC27-WSL.tar.gz -C "$HOME/insight-tests"
cd "$HOME/insight-tests/Insight-BIG-IP-Studio-RC27"
bash start-wsl.sh
~~~

Open http://127.0.0.1:8027 in Windows. Keep this terminal open. The bundled Node 24 runtime, dependencies, replay executable, Rust CLI and embedded WebAssembly worker need no package downloads. The launcher verifies its file manifest. Use a trusted copy of the archive. The manifest is not a publisher signature. This uses separate local storage under ~/.local/share/insight-studio-rc27 and leaves prior Studio volumes alone.

1. Choose **Verify changes → Try example → Verify offline**. Expect a passing TMSH transaction, verified model rollback and a risk review. Read the generated reverse commands under **Rollback**. No live result should appear.
2. Change the last virtual server pool reference to /Common/missing and rerun. The result must block the change. Clear the example before a lab comparison.
3. Choose **Configure a BIG-IP** for multi-module planning. Search for a product or task. An optional paste of the output from **list sys provision** adds module names and annotates levels. Missing inventory is unknown, and presence alone proves neither licensing nor authorization.
4. Add as many changes as needed. LTM pool reassignment, monitor replacement and node connection limit generate bounded modify commands. For ASM, create or open the policy, finish its edits, then return to the plan. WAF checks cover selected JSON settings and exact draft recovery only. Review of an unknown or unsupported task blocks the whole plan. APM, DNS, AFM and other planning entries do not emit deployable configuration.
5. Choose the intended dry run, list target labels, and optionally include a credential-free HTTPS project URL and base branch. Export the plan for review. This file contains intent, never a deployment authorization. No remote repository is contacted. Never put credentials or configuration secrets in labels, free text or repository URLs. The plan and TMSH text are held in the current tab. Save before reload. The policy wizard has its own draft recovery.
6. Stop the server with Ctrl+C before enabling the VE option.

## First isolated comparison

Use a disposable, standalone LTM VE with a recovery snapshot, no production traffic or sync peers, an existing test pool with a member and an explicit simple monitor such as /Common/tcp. A blank VE, a missing original field, unsupported dependencies or no usable member can block the test. Do not create production objects for this test.

The lab account must have approved Bash and tmsh access, a dedicated noninteractive SSH identity and visibility of the scoped running configuration. Local SSH agents and password prompts are disabled. Supply a known_hosts file with entries for exactly one literal IPv4 address verified against the appliance through an independent trusted channel. Keep SSH files inside the Linux filesystem, owned by your account, mode 600 or 400, with simple paths. No key or pin is included. A web UI password or TLS fingerprint cannot substitute for an SSH host key.

~~~bash
bash start-wsl.sh --lab
~~~

Enter your SSH username and the local paths. The defaults are ~/.ssh/bigip_lab and ~/.ssh/bigip_lab_known_hosts. Use absolute paths if you override them. Check the displayed host key fingerprints. Stop if they differ from the trusted record. Sign in to Studio using the temporary token printed in your WSL terminal.

1. Start with a fresh Studio tab. Choose **Verify changes → Trusted VE → Inspect pinned VE**. Confirm inspection. The MCP tool requests two matching snapshots around an empty create/discard transaction and obtains a digest-matched LTM listing. This reads confidential configuration into local memory. Check the displayed build and device identity independently. The snapshot expires after ten minutes.
2. Under **Configuration**, choose a disposable test pool and **Draft monitor test**. Check the command. This proposes the standard HTTP monitor, or TCP if HTTP is already set. It never runs automatically. You can instead paste a supported batch without transaction wrappers. The Rust adapter adds the outer controls. The combined proposal and generated inverse must fit 50 statements and 32 KiB. See offline/LAB-GUIDE.md for the allowed grammar.
3. **Verify offline**. Review risk, affected objects, and the **Rollback** script. Confirm it restores the exact original monitor. A review flag remains a human decision. Stop if you cannot explain it. A risk block, missing inverse or unsupported input prevents native comparison.
4. Return to **Trusted VE** and read the exact proposal and generated inverse. Type the lab IP, select **Validate transaction only**, and confirm. The one-use session checks alignment again and requests native validation of the proposal followed by a second validation with the inverse appended. Device logs may record command text. A private temporary file is removed on normal completion. No apply, save, sync, rollback execution or failover is requested.
5. Under **Review**, expect BOTH_PASS, NATIVE_PASS and an unchanged observed snapshot. The risk label remains separate. Check the appliance independently for unchanged running configuration, no leftover temporary files and no active test transaction. Require a separate combined rehearsal pass for the exact inverse and build. It does not establish on-device rollback, traffic behavior or complete MCPD parity.
6. If SSH fails, output is unexpected, the session expires, a timeout occurs or state changes, stop and inspect the VE before any retry. Do not disable host verification or relax rollback. The comparison conservatively treats unrecognized nonempty success output as inconclusive. A fresh inspection is required for another comparison.
7. Save the JSON report privately. It can include object names, proposal details and inverse commands. For troubleshooting share only the build, result codes and sanitized error. Never share a key, token, full report or raw device configuration in chat.

## Scope

The WSL verifier uses the Studio session, a local MCP stdio process, and an allowlisted Rust tmsh adapter. The existing offline-only Rust MCP server remains separate and cannot initiate device connections. The original policy management and replay code remains in the source tree. Legacy optional deployment paths in other configurations are outside this evaluation. Do not enable them. The WSL launcher clears inherited deployment flags and does not mount a controller or inventory. This build has no direct deployment, repository authorization or all-module device support.

All checks here were run on Linux using test data. Windows port forwarding, your WSL networking and your VE remain to be checked. No live credentials were used.
