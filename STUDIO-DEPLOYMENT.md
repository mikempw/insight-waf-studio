# Deploy a verified transaction in Studio

Choose one controller for each target and keep its journal with it. Windows x64, Linux x86-64 and a Linux amd64 container can run the connected wizard. WSL is optional. The standalone HTML file and evaluation container remain offline planning tools. The original 1.0.0 archive predates this wizard.

## Start Studio

- **Windows** — Extract the entire Windows ZIP to a trusted local directory and open **Launch Studio.cmd**. The ZIP includes Node and the native verifier. Windows OpenSSH Client, Windows PowerShell and a private NTFS profile are required. Leave the console open while working. Use a standard account with an ASCII profile path.
- **Linux** — Extract the Linux operator archive. As a non-root user with Node 24, OpenSSH and a private home directory, run `node studio.mjs` in `Studio-Operator-1.06`. Both dependency trees are bundled.
- **Docker on Linux** — From the clean extracted Linux operator directory, build and run the following commands with an existing SSH agent accessible to UID 1000. Use a dedicated persistent volume and keep its contents private. The controller binds only to loopback in the host network namespace. Ordinary port publishing cannot reach a container's loopback.

```sh
docker build -f Dockerfile.controller -t insight-studio-controller .
docker run --init --stop-timeout 60 --name insight-controller --network host --cap-drop ALL \
  --security-opt no-new-privileges -v studio-controller-home:/home/node \
  -e SSH_AUTH_SOCK=/run/agent -v "$SSH_AUTH_SOCK:/run/agent:ro" insight-studio-controller
```

Open [Studio on this computer](http://127.0.0.1:8090/). Sign in with the local token stored in `.insight-studio-controller/operator.token` under your home directory. For Docker the home is `/home/node` inside the container. Read the file privately. Keep it out of logs and source control. Only an authenticated local administrator session can call the deployment tools. The local token is separate from BIG-IP authentication.

Before stopping or upgrading a controller, stop submitting changes and wait for all active operations to finish. Preserve the journal and any outstanding rollback receipts. The container health check covers application storage and audit. Use **Deployment status** in Studio to confirm **Worker ready** before a live change.

## Temporal delivery in Studio

Every connected 1.06 package includes the Temporal worker, SDK 1.28.0, Temporal Server 1.33.0, matching schema tool and PostgreSQL 17.12. No second installer or cloud account is required. After signing in, open **Deployment status**, then **Check deployment status**. Look for **Temporal delivery** and **Worker ready**. Refresh after startup. The worker runs a real, device-free workflow on startup. Status also checks the service connection. This does not establish BIG-IP reachability.

- **Windows** runs the packaged Windows service process under the signed-in account. Linux and Docker are unnecessary.
- **Linux** runs its own Linux process and persistent store. Keep the controller running after closing the browser.
- **Docker** runs the Linux controller and worker inside the same container. Use the persistent home volume shown above. Use `--init` to reap child processes. A disconnected evaluation container does not provide deployment.
- **Standalone offline editor** remains independent. It neither starts Temporal nor submits device writes.

### Selecting a service

The default service follows the [single-host Temporal deployment](https://docs.temporal.io/self-hosted-guide/small-deployment) pattern for a small workload that can tolerate downtime. Studio provides the operator interface. PostgreSQL runs in the controller's protected home with checksums, synchronous commits, full page writes and fsync. It uses SCRAM on loopback. Database traffic stays on the same host and does not use TLS. The Temporal server uses a separate database role. Frontend and internal gRPC connections require mutual TLS. No Temporal management UI or cloud account is needed.

Allow time for startup after a restart. The controller checks the previous membership heartbeat, waits for stale membership to expire and starts a probe workflow. It checks interrupted activities against the durable workflow result and receipt history before accepting writes. The local database identity and queue are bound to this controller. Keep a single writer. Do not delete state to clear a recovery hold.

This installation has one failure domain. Plan for service interruption during host maintenance or loss. Use an external service if availability across machines is required. Reserve enough storage for both databases, monitor disk capacity and the worker state, and test recovery from backups before relying on the host. The default namespace retains closed workflows for seven days. Studio's audit and receipt journals are separate.

### Backup and upgrade

1. Stop new approvals. Resolve outstanding operations and confirm the device state. Shut down Studio, wait for its database and Temporal processes to exit and take a protected, consistent backup of both `.insight-studio-controller` and `.insight-studio-live` if present. Keep the complete encrypted backup and any host identity material under customer control. Never commit these folders to Git.
2. Restore both directories together with owner-only permissions, on the same OS and architecture. Keep the original host offline, start exactly one copy and check status and service state before making a new change. A partial store, mismatched schema or unresolved write needs investigation.
3. The previous development CLI database `temporal.sqlite` is left untouched. Its history is not imported. Finish pending development workflows on the old installation first. Preserve the old package for recovery. Studio initializes only empty Temporal schemas. Plan schema and PostgreSQL major-version upgrades separately.
4. Studio generates a private local trust set in `delivery/temporal` with five-year certificates. Schedule renewal before expiry. With the controller stopped and backed up, preserve that folder securely outside the active store and restart to generate a fresh local trust set. Do not move `delivery/postgres`, the journal, or the binding file during renewal.

### Optional external service

For a production-managed Temporal service, put `service.json`, `ca.pem`, `client.pem` and `client.key` in the controller's private `.insight-studio-controller/delivery` directory while Studio is stopped. The directory is created on first launch. Use owner-only access (0700 for the directory and 0600 for the files on Linux). Set the server address and a dedicated namespace in the JSON file.

```json
{"address":"temporal.example.invalid:7233","namespace":"studio"}
```

The certificate must identify the service and the client must have permission to run workflows in that namespace. Restart Studio and confirm **Private service** and **Worker ready**. An invalid service configuration blocks writes. Studio will not fall back to local execution. Preserve the original home, delivery database and enrollment across restarts. Never switch services with pending work. External clusters and their customer-issued certificates remain customer-managed.

### Interrupted delivery

Studio submits approved wizard deployments and explicit rollbacks as workflows. The worker uses a random job identifier. Only the original controller session can dispatch the reviewed MCP operation. The device guard and existing plan adapter retain responsibility for inverse validation, cleanup, readback and service probes. The original fixed Linux command, simulations, policy authoring, Git, enrollment, reviews and offline validation do not enter this queue.

The write activity has one attempt. Its reconciliation activity can retry reads. A lost process discards unconsumed authorization. Studio compares interrupted operations with the local receipt journal after restart. It does not reconstruct a session, repeat the change or issue a new rollback from a stale approval. The deployment journal remains authoritative. An interrupted write with no confirmed outcome stays **Unconfirmed**. Check actual state and service health and preserve both journals before recovery. Successful rollback requires evidence of restoration. An unreachable appliance or damaged journal can require operator intervention.

For a source build, use Node 24 and run `npm ci --prefix delivery --ignore-scripts` followed by `node scripts/prepare-temporal.mjs` and `node scripts/prepare-postgres.mjs` before packaging. The preparation step checks the pinned archive and binary. The Linux packager uses the Git commit time for reproducible files. When building from an export without Git, set `SOURCE_DATE_EPOCH` to the source commit time in Unix seconds. Run `node --test test/delivery.test.mjs test/delivery-integration.mjs test/mcp-operator-actions.test.mjs` from a built checkout. The integration test interrupts a worker using a disposable local store and simulated device effects. Do not use a customer home for disposable enrollment tests.

## Enroll one standalone BIG-IP

The adapter checks TMOS 17.5.1.6 build 0.0.25, active standalone state and provisioned LTM. Reserve a maintenance window without competing administrators or automation. The appliance lock coordinates Studio clients only.

1. Make an approved key available to OpenSSH for an account authorized for Bash, TMSH and the root-owned guest lock. Use an SSH agent dedicated to this controller. Confirm the public host key through a trusted channel.
2. In **Configure a BIG-IP** choose **Check deployment status**. Enter the management IPv4 address, SSH username, public host key type and base64 key without a comment, and a different service IPv4 address. Keep private keys and passwords out of the form.
3. Enter the expected SHA-256 digests of known good HTTP response bodies before and after the change. Use the same digest for both when service should remain unchanged. Choose a response from the affected service.
4. Review the settings before choosing **Enroll this BIG-IP**. Enrollment stores the pin, service policy and rollback journal under `.insight-studio-live` in the controller home. It makes no device change. The first target review checks connectivity and current state. Existing enrollments cannot be overwritten. For the original Linux operator, retain its journal and add the following `plan-service.json` alongside it with mode 0600 if missing. Never initialize a second controller for a target with unresolved history.

```json
{"before":"<64 lowercase hex digits>","after":"<64 lowercase hex digits>"}
```

The operator makes 16 independent GET requests to the enrolled service IPv4 address on port 80, path `/`. Each response must be HTTP 200, complete, nonempty, at most 1 MiB and match the corresponding digest. This probe works for a stable HTTP response. It does not establish TLS handshake behavior, DNS correctness, WAF enforcement or long-lived connection continuity.

## Review, deploy and recover

- Start **Configure a BIG-IP**, enter the change and choose **Verify offline**. A file-free check can use **Check on enrolled BIG-IP** immediately. This reads the real inventory and replaces local assumptions. For a file-based check, proceed through rollback to approval. Advanced plans must select **Single device** and name the enrolled management address. A raw transaction with a generated inverse can request the same review from Change verification.
- Studio compiles the proposal again. The original transaction adapters require strict native Rust and WASM results for generated and explicit rollback. The ten additional single-operation adapters use a separate field model described below. Studio rejects blocking decisions and validates the exact forward and combined transaction with MCPD. It binds the original device and boot, hashes of running configuration and inventory, operator, service policy, proposal and rollback. The real baseline stays on the controller. A sample, browser success flag, replay record, Git approval or validation-only result cannot authorize deployment.
- Check the enrolled addresses, commands, inverse and risk warnings. **Approve and deploy** authorizes the reviewed running change once, within five minutes. Studio repeats target verification, stages the transaction, checks the running state immediately before submit, checks readback and the inverse, and tests the service. A failed readback or probe triggers rollback of a known stable post-image. Startup configuration is unchanged.
- Use **Roll back** on the result or reopen **Configure a BIG-IP** and choose **Check deployment status**. Later changes must start from the exact last retained state. Undo them newest first. Keep the original enrollment and service policy for recovery. Rollback receipts do not expire with the review window.
- If a disconnect, unexpected device change or uncertain submission leaves a pending journal entry, inspect the actual state and controller history before any further write. Never replay an uncertain transaction, remove the journal or start a second history. A successful rollback requires matching configuration and service checks.

## Single-operation changes in 1.06

Choose one of these tasks under **All modules**, add it to an otherwise empty plan and choose **Single device**. Enter the enrolled management address, skip the repository step and use **Check on enrolled BIG-IP**. The [first](evidence/extended-106-live.json) and [second](evidence/additional-106-live.json) campaigns cover standalone TMOS 17.5.1.6 build 0.0.25 with nominal LTM and either nominal ASM or nominal APM. No additional provisioned module is supported for these ten operations. Enroll a service that must return the same response before and after. Changes that require a different expected response must use their own qualified operation.

| Wizard task | Required state and limits |
| --- | --- |
| DNS profile | Create a detached profile inheriting from `/Common/dns`. Check actual DNS traffic separately. |
| Chain reference | Create a detached profile with built-in certificate, key and CA bundle references. Lab use only. Never use the default key for a customer service. |
| NTP | The current server list must be explicitly empty. Use a trusted host. Check time synchronization independently. |
| Logging | Requires an empty remote server list. The new destination uses port 514. Confirm routing, confidentiality and log receipt before relying on it. |
| Category | Create an empty custom URL category. APM also generates two empty classification objects. The guard rejects pre-existing, missing, duplicate or nonempty companion objects. |
| DNS resolvers | Replace an empty list or one IPv4 resolver with one unicast IPv4 address. Preserve the prior list, including a DHCP description when present. Check DNS reachability separately. |
| Database settings | Disable an enabled automatic URL database download schedule. Re-enabling is reserved for rollback. This does not verify license or update delivery. |
| Traffic group | Create a detached empty group with the fixed description. No failover or ownership assignment. |
| Device group | Create an empty sync-only group. No devices, trust or synchronization changes. |
| Partition | Create an empty partition with route domain zero and inherited folder defaults. On APM the guard checks both automatically created content sandboxes. No user or access assignments. |

The controller checks a scoped object listing, computes an inverse, models the expected fields and requires exact recovery of the original projection. It also binds the full configuration snapshot and verifies service health. These checks cannot establish DNS resolution, TLS handshakes, time synchronization, log delivery or category enforcement. The service probe watches the enrolled service. Use the [coverage table](TASK-LIMITS-106.md) for the other tasks.

### Detached objects on a five-module VE

The [third campaign](MCP-QUALIFICATION.md#five-module-ve-trials) covers standalone TMOS 17.5.1.6 build 0.0.25 with exactly AFM, ASM, AVR, GTM and LTM active, all nominal. Use one change per plan and a fresh live review for each. Roll back the newest change first. The enrolled HTTP service must keep returning the same response.

| Task | Limits |
| --- | --- |
| GTM Data center | Empty site with a description. No server association. |
| GTM DNS pool and Wide IP | One fallback IPv4 pool, followed by an A Wide IP referencing that pool with order zero. Confirm DNS answers independently. |
| AFM Address list, Rule list and Firewall policy | A single host address, one TCP accept rule using that list and one detached policy referencing that rule list. The network and shared address views must match. No enforcement attachment. |
| AVR Analytics profile | Inherit the built-in analytics profile. Check data collection separately. |
| Security Logging profile | Create a detached profile with a description. Delivery to a log destination is untested. |

The controller checks the actual module inventory. A missing dependency, unexpected object, changed snapshot or unknown inverse stops the operation. Inspect the device and journal before acting on an interrupted receipt. Never substitute a new baseline for a pending rollback.

## What can be checked

The transaction tool accepts up to 32 typed edits and one edit per object. It supports the editor grammar for LTM nodes, pools, virtual servers, pool monitor and default pool changes, node limits, TLS profiles and references, VLANs, self IPs, route domains and routes. It also accepts individual member priority updates with supplied object paths, ports and values. Every operation still needs a representable inverse, applicable health probe, strict coverage and a clean target validation. A supported form can be refused for a particular dependency graph, implicit default, incompatible inverse or unmodeled property. A fixed-tag VLAN requiring separate recovery remains blocked.

Arbitrary shell text, unsupported raw TMSH, declaration merges, WAF policy publication, module provisioning, Git-gated releases, persistent saves, HA, canary and fleet execution remain outside this operator. Use a dedicated adapter and relevant service checks before enabling these. No recorded lab run authorizes another device or proves all configurations in a task family.

## Evidence and operating limits

The browser session requests a local MCP tool through Studio's authenticated API. A review sends a candidate only. Deploy and rollback carry a receipt only. The enrolled operator owns SSH, validation, commit, the SQLite journal and the service probe. The checks in `scripts/release-readiness.mjs` distinguish the original fixed command from `studioTransactions`. Installation checks do not inspect a customer target.

[Paired lab observations](evidence/live-plans.json) distinguish the original exercise from the follow-up after adding profile-list recovery. The two module mixes are ASM with LTM and APM with LTM. Their presence does not qualify ASM or APM changes. The tests use the operator transaction service in an isolated lab with a dedicated HTTP client. The earlier Chrome test used real WASM and authenticated sessions with simulated operator responses. The [1.06 Chrome campaign](MCP-QUALIFICATION.md#studio-106-paired-trials) used real operator responses and a restricted lab transport.

- The first exercise creates a node and pool together, reads the retained state from a new journal handle, rejects receipt reuse and rolls back. It repeats the transaction with an injected service failure. An independent priority transaction moves the HTTP response from A to B and restores A.
- The follow-up validates the TLS attachment and exact original profile list in discarded transactions. It then creates a node, pool and virtual server together and verifies readback and rollback. HTTP checks exercise the existing lab service. No backend response or TLS handshake on the new listener is claimed.
- The [local tests in the source repository](https://github.com/mikempw/insight-waf-studio/blob/db5a5d28a02326ecd237d3daa0110ae4fc7dd21c/test/verified-plan.test.mjs) exercise all 17 modeled wizard task forms with populated synthetic baselines, the additional priority grammar, unsupported controls, and reverse-order receipt handling. These tests do not turn an untested object or feature into an appliance observation.

After a partial or uncertain transaction, a failed restoration, or an unexpected state change, the operator leaves the target on hold. Check the enrolled controller's journal and compare the actual running configuration to the reviewed plan. Never clear a hold by deleting files. A maintenance window is required because an unrelated writer or a monitor state transition can invalidate a readback.

## Rebuild the packages

Rebuild from a source checkout. For Linux, build the [pinned Rust CLI](https://github.com/mikempw/insight-waf-studio/blob/db5a5d28a02326ecd237d3daa0110ae4fc7dd21c/README.md#build-and-verification), then run `bash scripts/package-operator.sh /path/to/new-operator.tar.gz` with Node 24.18.0 and GNU tar.

For Windows x64 use a clean LF checkout, MSVC, Rust 1.92.0, Node 24.18.0 x64 and its matching upstream LICENSE. Use a private build directory with Cargo and rustup homes under it. From the repository root set `$f` to that directory. The packager checks the hashes of the runtime, license, native verifier and paired evidence. Use a new ZIP filename.

```powershell
$env:CARGO_HOME = "$f\cargo"
$env:RUSTUP_HOME = "$f\rust"
$env:CARGO_TARGET_DIR = "$f\build"
$env:RUSTFLAGS = "-C link-arg=/Brepro --remap-path-prefix=$($PWD.Path)=/studio --remap-path-prefix=$f=/toolchain"
cargo +1.92.0 build --release --locked --manifest-path offline/Cargo.toml --example studio-review
New-Item -ItemType Directory -Path offline/bin/windows-x86_64 -Force
Copy-Item "$f\build\release\examples\studio-review.exe" offline/bin/windows-x86_64/
.\scripts\package-windows.ps1 -Output "$f\Studio.zip" -NodeLicense "$f\node-license.txt"
```

The [portable transport exercise](evidence/portable-controller.json) repeated the discarded TLS review and committed three-object rollback on both sandbox VEs from Linux. Native Windows tests covered Rust and WASM, the OpenSSH configuration, permissions and browser setup. A network-isolated Docker test exercised authenticated enrollment, journal access and invalid request refusal. The [1.06 campaign](MCP-QUALIFICATION.md#studio-106-paired-trials) ran each controller against both VEs through an attended Linux transport. Customer OpenSSH enrollment on each platform remains a separate installation check.

## What the 1.06 controller checks

The [paired wizard record](evidence/wizard-controller.json) binds the adapter to both live test profiles. See [qualification notes](MCP-QUALIFICATION.md) for the exercised inputs, actual service probes and earlier recovery incidents. The operator checks the evidence digest and the installed verifier before it accepts a review. It still requires a new review on the enrolled target.

- The controller checks omitted connection limits and pool monitor defaults with a second appliance query. It waits for two stable healthy readings when adding a monitor. An unhealthy pool stops retention and requires verified restoration.
- TLS readback distinguishes an inherited chain from an explicit certificate reference. It checks each listener profile and its context. The service probe remains HTTP. This does not check certificate expiry, client trust or a handshake on a newly created listener.
- The tested port binding is an isolated, previously unused 10 Gb/s VE port in Common. Studio checks the detailed tag mode and negotiated media. Do not assume other speeds or hardware ports qualify. A local-only self IP traffic group can be projected only for the tested standalone version.
- On rollback, TMOS can advance a virtual server's last-modified timestamp. The recovery comparison excludes that exact metadata field. At review and deployment the original inventory remains bound. Existing receipts issued by an earlier build may need a fresh review. Retain the previous controller package and original journal until outstanding receipts are settled.

A successful review cannot predict every condition on a running device. A pending receipt means the controller lacks confirmation. Keep the journal and check the current state before any subsequent change.
