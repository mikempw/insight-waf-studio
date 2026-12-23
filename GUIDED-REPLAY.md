# Capture and compare in the Studio wizard

**RC.59 safety notice.** The live change instructions below describe earlier releases. New live setup, capture and device replay are disabled. Inspection and scoped emergency cleanup remain available.

Studio 1.0.0-rc.14.1 and Replay 0.15.0 support one approved source virtual server and one isolated sandbox virtual server per controller. This is a lab release. Validate your exact TMOS build, device roles, API formats, capture rule, load impact, isolation and recovery using a nonproduction source before authorizing any production capture. Automated tests use HTTPS management fixtures and a simulated WAF.

## What changes on each device

| Where | What happens |
| --- | --- |
| Source BIG-IP | Studio reads the policy. **Start capture** also authorizes the controller to install and remove a temporary iRule and forwarding objects. This changes the virtual server configuration and can affect latency. The controller never applies the draft there. |
| Sandbox VE | The controller imports an XML baseline, verifies it and attaches it to the dedicated virtual. **Replay both policies** runs the original first. After a valid baseline, it imports a uniquely named JSON candidate, switches the association, runs the same cases, restores the baseline and removes the candidate. |
| Controller | Holds bounded encrypted traffic in memory and serves captured responses through isolated mTLS simulators. The persistent configuration tracks the last imported baseline. A recovery marker records uncertain device changes. |
| Studio | Sends the reviewed policy to the controller over HTTPS for replay. Receives case numbers, decisions, status codes and checks. The browser never needs the captured payloads. |

See [RC.7 comparison results](RC7.md#read-the-differences) for outcome filtering, evidence coverage and the optional sandbox rule. Existing RC.6 managed installations retain the original rule.

For shared access use the [RC.14 enterprise overlay](ENTERPRISE.md). The local Studio token steps below apply to lab mode. Keep a separate controller token in both modes.

## Provision once

For a dedicated empty VE, follow [wizard provisioning](PROVISIONING.md). Complete the network, certificate and controller steps here, then use **Set up sandbox VE** to create the replay virtual, profiles, pools and evidence path. The manual VE instructions in step 1 apply when managed provisioning is off.

1. Use the [live lab setup](replay/docs/LIVE_SETUP.md) to prepare a separate licensed VE with matching software and signatures. Point its backend pools exclusively at the controller's simulators. Deny egress to real applications. Restrict the virtual to the worker's mTLS identity. Install the sandbox evidence iRule and verify ASM events on both policies. The source needs the private encryptor network, certificate objects and an approved management account for temporary capture objects. Reserve the source rule list and lab virtual for this run. Avoid concurrent configuration changes or automatic synchronization of temporary objects.
2. Build the controller from this checkout on a Linux host with swap disabled and memory locking available. From the repository root run `cd replay && cargo build --locked --release`. Use `target/release/insight-replay serve /absolute/path/to/live.config.json` with the environment variables in the [controller launch instructions](replay/README.md#live-operation). Keep secrets outside Git. Use the matching controller for setup and readiness.
3. Start with [live.config.json](replay/examples/live.config.json) in a private writable directory. Preserve the existing owner ID and baseline on upgrades. Set the source management IPv4 and port 443, source virtual, exact host/path allowlist, sample ceiling, pool mappings, sandbox management, sandbox virtual and pinned replay target. Use the replay VIP address for the latter. Verify management and VIP identities separately. Configure the listener addresses, CA trust, client certificates, peer roles and durable recovery marker. The UI listener must be reachable from the Studio container on a restricted network. The default loopback address is local to the controller host.
4. Configure the [required safety limits, rule pins and approvals](READINESS.md). After reviewing the isolation and stateless scope, set the top-level `guided_replay`, `production.topology_reviewed` and `sandbox.stateless_reviewed` booleans to true. Restart the controller after file changes. With guided replay enabled the controller reserves live setup, ingestion and capture for the guided workflow.
5. On the Studio host put the existing Studio token in `private/operator.token`, the distinct controller operator token in `private/replay.token` and the controller CA in `private/replay-ca.pem`. Restrict these files to the deployment operator and the Studio container user (UID 1000). Use a trusted HTTPS hostname matching the controller certificate. Keep Studio on localhost. For the existing management allowlist, include `-f compose.restricted.yaml` before the sandbox overlay and retain the approved management file.

From the repository root on the Studio host, replace the example hostname and run

```sh
export REPLAY_CONTROLLER=https://replay.lab.example:8443
export ALLOW_GUIDED_REPLAY=yes
docker compose -f compose.yaml -f compose.sandbox.yaml up -d --build
```

These settings leave the separate enforcement-only test and distribution write permissions disabled by default. Remove the opt-in and recreate Studio to disable new guided requests after cleanup.

## Run a comparison

1. Open [Studio](http://localhost:8080) and choose **Connect to BIG-IP**. Sign in and select the same source management address as the controller. Choose **Declarative JSON** and open the policy directly attached to the approved virtual. A file upload alone cannot authorize capture.
2. Edit **Basics** and **Protection**. Keep the source connection open. Studio requires a self-contained recognized draft up to 4 MiB with an explicit mode and supported template. External references, unsupported fields and XML drafts require separate review. The controller checks the selected policy ID and an exact SHA-256 of a fresh JSON export. If the export changed, reopen it and review the edits again.
3. In **Test** select **Capture from BIG-IP**. Choose one approved host and path, 5–300 seconds, 1–2,000 requests and a sample rate within the administrator's ceiling. Start small. **Check readiness** runs the safety checks and displays the source, sandbox and draft digest. Type the full source virtual name and select **Start capture** within two minutes. Capture begins after baseline preparation. Send normal approved application traffic through the source during the capture window.
4. Wait for automatic stop or select **Stop and verify cleanup**. The cap limits retained cases. In-flight traffic may continue briefly. Missing evidence, gaps, failed cleanup, zero requests or less than a minute of retention prevent a new comparison. The 15-minute retention clock starts when the session is created. Cleanup and in-flight device tasks can extend the elapsed time.
5. Confirm the displayed session code and choose **Replay both policies**. The original must reproduce the observed outcomes. The candidate must round-trip as the same JSON document after substituting its temporary name and accounting for its generated full path. Added defaults, different export structures or unsupported device APIs may stop the test. Studio never falls back to testing only the enforcement mode.
6. Check each decision, HTTP status and response check. **PASS** covers the cases observed. **FAIL** indicates a confirmed difference to investigate, which can include an intentional change. **INCONCLUSIVE** includes missing block coverage or an invalid baseline. Confirm source cleanup and baseline restoration. Select **Download comparison**, then **Purge traffic**. A redacted summary remains in this tab for **Review**. Staging requires its own approval.

## Boundaries and recovery

- Use only approved, nonsensitive, request-independent routes. The capture rule samples the first HTTP/1.x request on a connection. It skips queries, common authorization and cookie headers, X-API-Key and responses containing Set-Cookie. Other headers and bodies can contain private data. There is no automatic anonymization. Unsupported framing, large bodies or storage pressure can produce gaps. This does not reproduce client IP, TLS negotiation, sessions, bot history or application writes.
- If a request times out, refresh status before attempting anything else. Return to **Test** with the same draft to resume monitoring. Closing Studio does not stop the controller. **Replay status and recovery** on Start lets you request an emergency stop or retry source recovery. **Cancel replay** requests cancellation between bounded operations. The worker attempts restoration before purge. The watchdog handles expiration and retries source cleanup while the controller runs.
- If recovery is required, stop other changes. Follow the [recovery instructions](replay/docs/LIVE_SETUP.md). Check the source rule list and temporary objects, verify the sandbox baseline and associations, and reconcile any candidate or upload left on the VE. Never clear a recovery marker just to unblock the next run. Purge removes controller traffic, not prior baseline copies, device upload files, device audit logs or locally downloaded reports. Review these separately.
- Controller inventory reads use bounded, pinned offset pagination. Inconsistent, incomplete or oversized inventories stop the run. Policy readback and association changes are separate device operations. They require an exclusive change window.
