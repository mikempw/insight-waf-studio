# Deploy a verified transaction in Studio

Choose one controller for each target and keep its journal with it. Windows x64, Linux x86-64 and a Linux amd64 container can run the connected wizard. WSL is optional. The standalone HTML file and evaluation container remain offline planning tools. The original 1.0.0 archive predates this wizard.

## Start Studio

- **Windows** — Extract the entire Windows ZIP to a trusted local directory and open **Launch Studio.cmd**. The ZIP includes Node and the native verifier. Windows OpenSSH Client, Windows PowerShell and a private NTFS profile are required. Leave the console open while working. Use a standard account with an ASCII profile path.
- **Linux** — Extract the Linux operator archive. As a non-root user with Node 24, OpenSSH and a private home directory, run `npm ci --omit=dev --ignore-scripts --no-audit --no-fund` in `Studio-Operator-1.0`, then `node studio.mjs`.
- **Docker on Linux** — From the clean extracted Linux operator directory, build and run the following commands with an existing SSH agent accessible to UID 1000. Use a dedicated persistent volume and keep its contents private. The controller binds only to loopback in the host network namespace. Ordinary port publishing cannot reach a container's loopback.

```sh
docker build -f Dockerfile.controller -t insight-studio-controller .
docker run --name insight-controller --network host --cap-drop ALL \
  --security-opt no-new-privileges -v studio-controller-home:/home/node \
  -e SSH_AUTH_SOCK=/run/agent -v "$SSH_AUTH_SOCK:/run/agent:ro" insight-studio-controller
```

Open [Studio on this computer](http://127.0.0.1:8090/). Sign in with the local token stored in `.insight-studio-controller/operator.token` under your home directory. For Docker the home is `/home/node` inside the container. Read the file privately. Keep it out of logs and source control. Only an authenticated local administrator session can call the deployment tools. The local token is separate from BIG-IP authentication.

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
- Studio compiles the proposal again, checks strict native Rust and WASM results for both generated and explicit rollback, rejects blocking decisions and validates the exact forward and combined transaction with MCPD. It binds the original device and boot, hashes of running configuration and inventory, operator, service policy, proposal and rollback. The real baseline stays on the controller. A sample, browser success flag, replay record, Git approval or validation-only result cannot authorize deployment.
- Check the enrolled addresses, commands, inverse and risk warnings. **Approve and deploy** authorizes the reviewed running change once, within five minutes. Studio repeats target verification, stages the transaction, checks the running state immediately before submit, checks readback and the inverse, and tests the service. A failed readback or probe triggers rollback of a known stable post-image. Startup configuration is unchanged.
- Use **Roll back** on the result or reopen **Configure a BIG-IP** and choose **Check deployment status**. Later changes must start from the exact last retained state. Undo them newest first. Keep the original enrollment and service policy for recovery. Rollback receipts do not expire with the review window.
- If a disconnect, unexpected device change or uncertain submission leaves a pending journal entry, inspect the actual state and controller history before any further write. Never replay an uncertain transaction, remove the journal or start a second history. A successful rollback requires matching configuration and service checks.

## What can be checked

The transaction tool accepts up to 32 typed edits and one edit per object. It supports the editor grammar for LTM nodes, pools, virtual servers, pool monitor and default pool changes, node limits, TLS profiles and references, VLANs, self IPs, route domains and routes. It also accepts individual member priority updates with supplied object paths, ports and values. Every operation still needs a representable inverse, applicable health probe, strict coverage and a clean target validation. A supported form can be refused for a particular dependency graph, implicit default, incompatible inverse or unmodeled property. A fixed-tag VLAN requiring separate recovery remains blocked.

Arbitrary shell text, unsupported raw TMSH, declaration merges, WAF policy publication, module provisioning, Git-gated releases, persistent saves, HA, canary and fleet execution remain outside this operator. Use a dedicated adapter and relevant service checks before enabling these. No recorded lab run authorizes another device or proves all configurations in a task family.

## Evidence and operating limits

The browser session requests a local MCP tool through Studio's authenticated API. A review sends a candidate only. Deploy and rollback carry a receipt only. The enrolled operator owns SSH, validation, commit, the SQLite journal and the service probe. The checks in `scripts/release-readiness.mjs` distinguish the original fixed command from `studioTransactions`. Installation checks do not inspect a customer target.

[Paired lab observations](evidence/live-plans.json) distinguish the original exercise from the follow-up after adding profile-list recovery. The two module mixes are ASM with LTM and APM with LTM. Their presence does not qualify ASM or APM changes. The tests use the operator transaction service in an isolated lab with a dedicated HTTP client. The Chrome test uses real WASM and authenticated sessions with simulated operator responses.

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

The [portable transport exercise](evidence/portable-controller.json) repeated the discarded TLS review and committed three-object rollback on both sandbox VEs from Linux. Native Windows tests covered Rust and WASM, the OpenSSH configuration, permissions and browser setup. A network-isolated Docker test exercised authenticated enrollment, journal access and invalid request refusal. Neither packaged environment has separately repeated the live appliance exercise.

## What the 1.0 controller checks

The [paired wizard record](evidence/wizard-controller.json) binds the adapter to both live test profiles. See [qualification notes](MCP-QUALIFICATION.md) for the exercised inputs, actual service probes and earlier recovery incidents. The operator checks the evidence digest and the installed verifier before it accepts a review. It still requires a new review on the enrolled target.

- The controller checks omitted connection limits and pool monitor defaults with a second appliance query. It waits for two stable healthy readings when adding a monitor. An unhealthy pool stops retention and requires verified restoration.
- TLS readback distinguishes an inherited chain from an explicit certificate reference. It checks each listener profile and its context. The service probe remains HTTP. This does not check certificate expiry, client trust or a handshake on a newly created listener.
- The tested port binding is an isolated, previously unused 10 Gb/s VE port in Common. Studio checks the detailed tag mode and negotiated media. Do not assume other speeds or hardware ports qualify. A local-only self IP traffic group can be projected only for the tested standalone version.
- On rollback, TMOS can advance a virtual server's last-modified timestamp. The recovery comparison excludes that exact metadata field. At review and deployment the original inventory remains bound. Existing receipts issued by an earlier build may need a fresh review. Retain the previous controller package and original journal until outstanding receipts are settled.

A successful review cannot predict every condition on a running device. A pending receipt means the controller lacks confirmation. Keep the journal and check the current state before any subsequent change.
