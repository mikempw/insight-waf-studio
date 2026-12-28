# Insight BIG-IP Studio 1.06

See [wizard coverage and remaining limits](TASK-LIMITS-106.md) for the 62 additional tasks. Eighteen support live review with mandatory rollback. Ten require one of the two original standalone profiles. [Eight detached-object forms](MCP-QUALIFICATION.md#five-module-ve-trials) require nominal AFM, ASM, AVR, GTM and LTM on the same standalone device. Statistics is read-only, [41 VE changes](VE-BACKLOG-106.md) remain unqualified and two vCMP forms require hardware.

[Temporal delivery](STUDIO-DEPLOYMENT.md#temporal-delivery-in-studio) is bundled with each connected Windows, Linux and Docker controller. Check its status in Studio. The bundled single-host service uses Temporal Server, mutual TLS and a private PostgreSQL cluster. Plan for downtime if the controller host fails. The offline editor runs independently.

See the [1.06 paired qualification results](MCP-QUALIFICATION.md#studio-106-paired-trials) for Windows, Linux and Docker. Seven fixed proposals ran on both VEs from each controller. The separate Chrome workflow covers creating and rolling back a node.

Use [Studio MCP tools](MCP.md) for offline verification or scoped access to the connected controller, including review, deployment and rollback.

Start with [the application workspace](APPLICATIONS.md) to publish a service, add backends, compare local configurations and check the proposed route and rollback in Guided, Technical or Expert view.

Use **Configure a BIG-IP** to plan changes and verify modeled configuration and rollback offline. A trusted sandbox VE can provide additional MCPD evidence. The WAF builder, comparison, Git workflows and simulations do not issue live deployment approvals.

**Live deployment from Studio** is available on the [connected Windows, Linux or Docker controller](STUDIO-DEPLOYMENT.md). Use **Check on enrolled BIG-IP** for a fresh review of a typed transaction on standalone TMOS 17.5.1.6 build 0.0.25. Studio shows the target, risk and inverse before you approve. Only the local MCP operator can submit the change. The [original 1.0.0 command](OPERATOR-1.0.md) remains limited to the measured priority shift. Unsupported configurations, WAF publication, HA and fleet execution remain unavailable.

Run `node scripts/release-readiness.mjs` from a built Linux or Windows checkout for the 1.06 report. A ready release still needs a fresh target review. Use `--general` for historical incident and wider deployment checks. See the [1.06 handoff](HANDOFF-1.06.md) and [earlier HA measurements](RC94-QUALIFICATION.md).

Earlier builds and evidence

[Download RC.91](https://github.com/mikempw/insight-waf-studio/releases/tag/v1.0.0-rc.91) for the offline editor or the local Docker evaluation. See [offline review progress](RC91-REVIEWS.md), [HTTP profile checks](RC91-HTTP-PROFILES.md), [cookie persistence](RC91-COOKIE.md), [source address persistence](RC91-SOURCE-MASK.md), [DNS site failover](RC91-FAILOVER.md), [HTTP method routing and WAF fallbacks](RC91-METHODS.md), [firewall ports and service paths](RC91-FIREPORTS.md), [node and member availability](RC91-AVAILABILITY.md), [LTM priority and recorded HTTP responses](RC91-PRIORITY-TRAFFIC.md), [destination address and port edits](RC91-DNAT.md), [IPv6 gateway checks](RC91-IPV6.md), [static routes and backend paths](RC91-GATEWAYS.md), [iRule pool selection](RC91-IRULES.md), [DNS, HTTPS and WAF together](RC91-DNS-WAF.md), [profile order and TLS settings](RC91-PROFILE-ORDER.md), [staged transport transactions](RC91-TRANSPORT-TRANSACTIONS.md), [FastL4, UDP and TLS](RC91-TRANSPORT-PROFILES.md), [HTTP/2 and connection reuse](RC91-HTTP2.md), [TLS profile selection](RC91-SNI.md), [pool limits and service recovery](RC91-LIMITS.md), [monitor settings](RC91-PROBES.md) and [pool monitor rollback](RC91-HEALTH.md) for the latest paired VE results and limits.

Use the `-disabled-modules` downloads and `SHA256SUMS-disabled-modules.txt` for both RC.91 apps, the Rust merge predictor and the strict verifier. For imported configurations, check [disabled dependencies](RC91-REVIEWS.md#disabled-module-rollback) and see [checking changes when SSLO is already nominal](RC91-REVIEWS.md#files-with-sslo-already-nominal). See [TMSH setting checks](RC91-STATE.md#tmsh-setting-checks) for NTP, URL database schedules and analytics. The [73 recovery cases](RC91-RECOVERY-REVIEWS.md) list the remaining evidence needed for each original proposal.

[RC.91 release notes and handoff](HANDOFF-RC91.md) cover the connected and standalone builds. The [RC.91 MCPD rerun](test/rc91-ve-reviews-repeat.json) matched all 95 validation-only merges. Studio now verifies modeled rollback for 47 of the 73 original changes. All 47 still carry operational risks. Live deployment remains disabled.

RC.91 focused on offline prediction against paired VE observations. [Connected deployment](RC88-LIVE-DEPLOYMENT.md) has separate safety gates. The first scoped LTM pool protocol has synthetic tests. The [single-operator sandbox check](RC91-SANDBOX-RECOVERY.md#requalify-with-one-studio-operator) completed 18 validation-only batches across both original VEs. Live writes remain disabled while committed rollback and service recovery are unverified.

[Studio Offline](STUDIO-OFFLINE.md) packages the editor and verifier in one Node.js 24 file. It runs on [port 8081](http://127.0.0.1:8081/) without device or controller APIs. The connected application retains both historical write holds.

[Native Rust validation and paired VE results](RC88-NATIVE.md) cover 3,162 fresh forward checks and 633 offline recovery checks.

[RC.88 offline review results](RC88-REVIEW-RECHECK.md) cover 887 paired observations, 73 recovery entries and 3,262 fresh validation-only checks.

[First run on both VEs](RC88-VE-CHECKS.md) cover 2,706 configuration merges and 324 TMSH checks.

[Generate and check a configuration offline](RC88-OFFLINE.md) without an appliance export. See the paired MCPD results, the recorded acceptance and rejection audit, and what remains open for rollback.

[Standalone journal recovery](RC88-LOCAL-RECOVERY.md) runs locally on Linux or WSL. Open **Qualification > Journal recovery** for instructions. [Enterprise approvals](RC88-ADMIN.md) use a separate optional service. Existing incident locks remain in force.

[RC.88 results and handoff](HANDOFF-RC88.md) describes the validation-only checks on both BIG-IP VEs, how to repeat them and the limits on recovery. Deployment remains disabled.

Open **Qualification** and choose **Show VE reviews** for the 73 Virtual Edition cases that still require review. Hardware is outside the release scope. Choose the matching scenario for guidance or load a lab example. Editing a declaration requires fresh checks of its baseline, changes and inverse. The lab result applies only to the recorded inputs.

[RC.82 results and handoff](HANDOFF-RC82.md) covers configuration merge dry runs, VE evidence, WAF comparisons and current limitations. [RC.81 handoff](HANDOFF-RC81.md) describes the preceding installation.

To compare configuration state, open **Change verification** and select **Configuration merge (.conf)**. Choose the original configuration and paste or upload proposed objects. A merge preserves omitted objects. Review the state differences, findings and rollback. Use **TMSH transaction** for explicit deletions. A local check can flag incompatibilities but cannot prove a safe cutover.

In **Configure a BIG-IP**, open the module catalog. Choose **SSL profiles** to create a client or server profile using its built-in parent. Choose **Network → Interface** to create an automatically tagged VLAN on one untagged data port. Confirm that the port is free on your target. These forms do not import private keys or change devices.

Use **Try a lab-tested batch** in Change verification to replay a recorded example. A single command may need other objects to exist first. When available, **How the lab tested this command** shows those setup commands. A different command or target still requires its own verification.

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

[RC.60 release evidence](RC60.md) covers dual review, session revocation, audit recovery, Git receipts and HTTP/TLS validation on TMOS 17.5.1.6. That historical workflow remains blocked. Run `node scripts/release-readiness.mjs --general` with Node 24 for its wider requirements.

[RC.59](RC59.md) serializes controller operations in one journal and blocks live Replay changes outside emergency recovery. Production remains disabled.

[RC.58](RC58.md) compares the current device pair to the archived incidents and the expected empty service inventory. The live decision is HOLD.

[RC.57](RC57.md) adds durable lab recovery plans and signer storage. Both historic incident holds remain. Run `node scripts/release-readiness.mjs --general` for historical blockers.

[RC.56](RC56.md) tightens approval, HA observation and crash recovery checks for isolated rehearsals. Production deployment remains disabled. Start with the [WSL setup](START-HERE.md) and [qualification limits](RC52.md).

**[RC.45 safety restrictions](RC45.md)** supersede earlier write instructions. Production deployment, real fleet staging, direct inactive policy writes and new live source capture are disabled. Preview, simulation, inspection and emergency cleanup remain available.

**RC.54 targets TMOS 17.5.1.6 build 0.0.25.** The [two live VE observations](test/rc54-live.json) cover six validate-only batches per device. Each VE accepted the LTM node and pool, Analytics off-box settings and SSLO provisioning, both as a forward batch and with inverse commands appended. The harness discarded each batch and confirmed unchanged state. This does not prove runtime rollback. The [RC.52 first-use holds](RC52.md) remain in effect. The attended harness no longer offers alternate-volume switching.

RC.53 adds first-use rollback warnings for Analytics and SSLO on TMOS 17.5.1.6. A missing entry may indicate a partial export. Check the full running configuration. Restoring default settings can leave an empty entry, so a matching baseline recovery must be demonstrated separately. Existing entries still require independent verification.

[RC.52 fault qualification](RC52.md) covers interrupted transactions, controller crashes, automatic HA takeover and rolling fleet tests.

[RC.50 and RC.51 recovery qualification](RC50.md) covers authenticated review, journaled failure recovery, a two-device canary and planned HA handoff.

[RC.48 and RC.49 deployment safety](RC49.md) covers trusted verification, rehearsal approvals and tested HTTP service recovery.

[RC.47 platform recovery and initial RC.48 pool rehearsal](RC47.md) documents setting restoration, first-use residue and recovery after a partial change.

[RC.46 VE recovery qualification](RC46.md) links observed recovery, validation-only checks and provisioning remedies to the recorded cases.

[RC.44 offline recovery assurance](RC44.md) covers synthetic checkpoint recovery and drift tests across 1,066 recorded VE accepts.

[RC.41 through RC.43](RC43.md) covers two-site DNS failover, combined firewall and WAF enforcement, and how to find the tested remedy for a rejected input.

[VE qualification and RC.40 readiness review](RC40.md) covers the new appliance runs, recovery evidence and remaining production gates.

Open **Verify changes** and select **Qualification** for recorded appliance outcomes, corrective evidence and offline rollback findings. See the [RC.31 review and release gates](RC31.md).

[Open the RC.30 qualification guide](RC30.md). Run `node test/rc30-coverage.mjs` with Node.js 24 to build the local SQLite ledger and searchable offline report.

See [RC.29 LTM qualification](RC29.md) and [RC.28 capabilities and test findings](RC28.md). **Configure a BIG-IP** now orders prerequisites and supports selected network, TLS listener and LTM changes. On Review choose Open verifier, load your baseline, run the offline checks and return to Configure a BIG-IP to review rollback. Simulation sign-off cannot authorize deployment.

The attended lab test on 17.5.1.6 build 0.0.25 validated a node, pool and TLS virtual server in one interactive transaction and discarded it. The Studio key-based path requires a dedicated account and verified host pin. Stop if the probe cannot establish batch isolation. The monitor walkthrough requires an existing pool. Older release descriptions describe their original scope.

Start with [the WSL lab guide](START-HERE.md) and [the multi-module design](WORKFLOW.md). The evaluation launcher is validation-only. The earlier WAF release notes below describe separate optional device-write modes outside this test.

Release candidate for BIG-IP ASM and Advanced WAF. The Docker build includes the Node 24 service, locked schema validation dependencies and Rust 0.15.0 controller. For source tests run npm ci --ignore-scripts first. This is an independent tool. It does not require an Insight instance. Use an isolated lab for device validation. See [Release checks](RELEASE-CHECKS.md) for evidence and outstanding work.

## RC.14.1 · Resume policy creation

If you went Back or refreshed, choose **Resume policy creation** at the top of Start or the BIG-IP device screen. Check the policy name and step before resuming. A new draft starts saving in Basics, even before you choose Protection. If the device session has expired, reconnect at Review and select **Use this BIG-IP**. Always preview and confirm a deployment again.

- One unfinished new policy is kept in this tab’s session storage. It includes the initial policy, latest configuration, Basics fields, pending endpoint text, violation flags, wizard step and selected device ID. To include edits inside a dialog, finish that dialog first. A pending endpoint still needs **Add endpoint**.
- Session storage is unencrypted and limited by the browser. Use a private workstation. For long-term recovery choose **Save encrypted copy** or **Save on this browser** at Review. If storage fails, a warning explains that only the current page holds your work. Existing drafts from older releases cannot be recovered after reloading unless saved separately.
- **Discard draft**, confirmed replacement, **Start over**, signing out or verified inactive creation clears the temporary copy. Sign-in credentials, approval tickets, replay traffic and reports are excluded. A reload never submits a write. Imported policies, examples and XML keep their separate manual save workflow.

## Inactive policy previews

Administrators can use ALLOW_INACTIVE_UPDATE=yes for update previews, history and private checkpoints, and ALLOW_INACTIVE_CREATE=yes for creation previews. These settings cannot enable device changes. Earlier [update](RC14.md) and [creation](RC13.md) guides describe previous releases.

## RC.12.1 connection checks

Choose **Manage BIG-IP policies → Check connection** before entering BIG-IP credentials. Inspect the resolved address, TCP and TLS timings and certificate fingerprint. For a self-signed VE, verify and pin the exact certificate in the wizard. The [connection guide](RC12.1.md) includes the opt-in WSL2 host networking override, upgrade steps and troubleshooting.

## RC.12 appliance compatibility

Choose **Manage BIG-IP policies → Test & connect → Check compatibility**. Download a redacted report before attempting any changes. The [RC.12 lab guide](RC12.md) covers version-specific JSON schemas, active/standby registration, larger policies, staging readback and recovery boundaries. Keep live capture disabled while evaluating the read-only checks.

## RC.11 signature review

Open **CVE review** to import a scanner report. Choose **Manage BIG-IP policies**, open the JSON policy from BIG-IP, then select **Review CVE coverage** in Protection. Pick the application and deployment, read the signatures and expand a finding. Preview an eligible change, then test the local draft on an isolated VE. Only a later, explicit scanner result can mark a finding reported fixed.

See the [RC.11 walkthrough and upgrade checks](RC11.md) for optional administrator mappings, evidence limits and Kubernetes maintenance.

## Wizard and deployment

Use **Live traffic replay setup** only to check or configure a replay controller. Choose **Manage BIG-IP policies** for BIG-IP, **Open a file** for an export or **Test a policy change** for an original and a draft. Use **CVE review** to track application findings against NVD data and follow-up scan evidence.

- [Wizard, upgrade and lab testing](RC10.md)
- [Install with Helm on Kubernetes or K3s](charts/insight-waf-studio/README.md)
- [CVE review, scanner format and optional NVD sync](CVE-REVIEW.md)

## RC.9 qualification

See the [test results and upgrade guide](RC9.md) before updating the data volume. RC.9 indexes local comparisons, meters partial collector frames, and checks for storage and audit faults. The wizard warns operators when writes are blocked. Run `bash test/qualify.sh` on an isolated test host with the prerequisites in the guide. Real appliance and deployment qualification remains open.

## Enterprise access

Choose [enterprise setup](ENTERPRISE.md) for named tokens or SSO behind an authenticated HTTPS gateway. Studio enforces four server roles and provides a sealed audit history with filtered JSON and CSV exports. The existing loopback operator login remains the default. Rebuild Studio and the separate live controller from this checkout. Keep the audit key and persistent volume together across upgrades.

## Policy rules and replay comparisons

In **Protection**, expand **Request and signature rules** to edit declared settings or add explicit rules. In **Test**, filter results by outcome to investigate changes in enforcement, violations, routing or responses. Try the [guided header example](RC7.md) with [two sample requests](samples/rc7-headers.ndjson). The guide also covers the optional sandbox evidence upgrade and the release roadmap.

## Sandbox setup

Open **Start → Set up sandbox VE** or **Sandbox setup** in the live Test panel. Review the 12 planned objects, confirm the registered VE hostname and check the result. The wizard configures an existing licensed VE and can clean up an interrupted setup. Follow [one-time registration and setup](PROVISIONING.md) to enable it. Existing manual labs can continue with setup disabled.

## Readiness

Read the [readiness and recovery guide](READINESS.md) before upgrading a lab. Rebuild the controller as well as Studio and configure the new safety settings. **Test → Capture from BIG-IP → Check readiness** checks the source, isolated VE and controller before authorizing capture. **Replay status and recovery** is available on the Start screen after a refresh. Standalone sources are the default. A registered manual-sync pair requires independent peer checks and an exclusive change window. Rehearse cleanup and verify egress isolation before capture.

## First five minutes

Start Studio with Docker Compose as described below. Open [Studio](http://localhost:8080). For a practice run, choose **Try a guided example**, keep the proposed settings, and select **Run example requests** in Test. One of four requests changes when the Orders array limit drops from six items to three.

1. **Start** with a BIG-IP connection, a local JSON, XML or encrypted .iwaf file, a new policy or the example. Device access, guided capture and staging require sign-in.
2. **Basics** lets you review enforcement and name. New policies start in Transparent mode. Choose the template and optionally add methods and paths.
3. **Protection** lets you add a JSON endpoint, change profile limits, attach a schema and edit request rules, signature overrides and violation actions. Check the profile assignment and rule order before using a draft on a device. XML exposes only supported existing fields.
4. **Test** supports local replay of sanitized HAR, JSON or NDJSON files. The connected controller can report readiness and status. Live changes are disabled.
5. **Review** shows findings and draft changes. Download JSON or XML for device evaluation. **Save encrypted copy** preserves both versions for a later session. For eligible JSON drafts, **Review staging** opens a separate target selection and confirmation. Nothing activates automatically.

Use **Advanced tools** to inspect all policy fields, edit full source, undo changes or compare a different baseline. Choose **Return to wizard** to continue with the same workspace draft. The separate Quick builder and targeted BIG-IP import editors only transfer a copy when you select **Edit full policy** or open their output in the workspace.

## Change a base template

In **Basics**, new policies and the Orders example let you select Rapid Deployment, Fundamental or Comprehensive directly. Continue to Protection to keep your selection.

For a declarative JSON file, device export or restored JSON snapshot, choose **Change template**. Select a target to preview the exact field change and see which settings are explicit. **Cancel** or Escape leaves the draft unchanged. **Apply to draft** updates only the template name, creating the field if missing. Other declared values stay intact, although JSON formatting may change. Applying invalidates previous draft replay results and staging plans. Use **Advanced tools → Undo** to reverse the edit. Review shows the original and draft templates.

Studio treats the template as a [policy creation setting](https://clouddocs.f5.com/products/waf-declarative-policy/declarative_policy_v17_1.html). Declared counts exclude deletion directives and references. They cannot predict the effective configuration, inherited rules or block decisions. Confirm those on a lab BIG-IP with the target version and signatures. For XML or a referenced template, open a resolved declarative JSON export to change the template. The wizard never rewrites a device in place.

## Policy workspace

- **All policy fields** traverses arbitrary declarative objects and lists, including unknown properties. The field index uses 75 top-level properties and 105 violation names from the [17.1 declarative schema](https://clouddocs.f5.com/products/waf-declarative-policy/schema_v17_1.html) and [violation catalog](https://clouddocs.f5.com/products/waf-declarative-policy/violation_v17_1.html). Field names, types and choices guide editing. Confirm applicability and permitted flags for your version. A field index cannot establish feature parity with TMOS 21.1.
- Use **Edit full source** for the original wrapped or flat JSON or any readable policy XML. Studio checks structure. Source edits can change formatting. Structured JSON edits preserve unsupported values, envelope data and numeric tokens but can reformat the document. For byte preservation use **BIG-IP import** for targeted edits. Binary or encrypted .plc files require a readable export. Use UTF-8 up to 16 MiB. Large or deeply nested inputs can be refused. Use a current browser with Web Crypto and lossless JSON support.
- **Blocking settings** toggles explicit true, false and inherited values. The quick builder includes malformed JSON and schema violations and retains compatibility with six-row revisions. **Overview** flags selected configuration conflicts, missing links, unrestricted limits and potential gaps. It cannot infer template defaults or verify what a virtual server enforces. Lists compare by position. Change review shows the first 500 differences and Overview up to 200 findings.
- **Attach schemas** replaces a profile's schema list and disables parameter parsing. Select one main JSON file plus up to 31 supporting files, 2 MiB combined. Local filenames and JSON pointers are checked without downloading links. This does not certify schemas for the target release. Confirm schema handling, signature overrides, metacharacters and effective masking against [F5's JSON profile guide](https://techdocs.f5.com/en-us/bigip-21-1-0/big-ip-asm-implementations/adding-json-support-to-an-existing-security-policy.html). Incomplete parsing can leave sensitive fields unmasked.
- Only new wizard policies have automatic tab recovery. Save other drafts explicitly before refreshing. Snapshot encryption uses a fresh salt, PBKDF2-SHA256 (600,000 iterations) and AES-256-GCM. Use a unique, long random passphrase and store it separately. No recovery key exists. Keep exported policies, browser downloads and any local captures on trusted encrypted storage. Sign out and close the tab after use.

## Local replay

Compare the workspace original against its draft or choose two declarative JSON policies. Select one sanitized HAR, JSON array or NDJSON capture, up to 8 MiB and 2,000 requests. A line in an NDJSON file can look like this.

```json
{"method":"POST","path":"/api/orders","contentType":"application/json","body":{"items":[1,2,3]}}
```

For exact payload length, use a body string containing the original UTF-8 JSON text. A body object is serialized compactly. Requests without a scheme default to HTTPS. Filter by method and path prefix. Unsupported records remain visible for review. The disposable worker terminates after completion, cancellation or 20 seconds. No traffic is sent to a device or Studio service. The tab retains file selections until cleared. Reports contain policy SHA-256 digests, request indexes, methods, reason codes and counts. They omit hosts, paths, headers, cookies, queries, bodies and responses.

The local model covers selected explicit HTTP header, query parameter and file type rules plus straightforward explicit and wildcard URL routing, Content-Type rules, JSON syntax, selected depth and length limits, and a subset of schema validation including basic type, object, array, required, enumeration, bounds and local reference checks. Bodies above 256 KiB, ambiguous matches and unsupported checks require review. Strings use UTF-8 bytes for length estimates. Wildcards and limits may differ from TMOS. Template inheritance, signatures, behavioral rules, other parameter scopes, WebSocket frames, masking and backend behavior require appliance testing. **No finding** covers only the modeled checks. **Block flag** is an estimate. Never approve a release solely from these results.

## Optional restricted device connections

Create a private directory outside version control under the Compose folder. Provide a high-entropy operator token in private/operator.token and an approved management inventory in private/management.json. Keep both readable only by the service UID 1000 and trusted administrators. Example inventory follows.

```json
[{"host":"bigip.lab.example","addresses":["192.0.2.10"]}]
```

```sh
docker compose -f compose.yaml -f compose.restricted.yaml up -d --build
```

The overlay checks exact lowercase names and IPv4 addresses before device login, keeps the operator token out of logs and sets a 30-minute Studio session. Continue to limit network egress and verify management certificates separately. Keep the host listener on loopback. This remains a single-operator application without organizational SSO or independent approver roles.

## Optional sandbox controller

The optional controller supports inspection, previews and recovery of interrupted sessions. New live capture, VE provisioning and device replay are disabled in RC.59. Rebuild both Studio and Replay before relying on these controls. Use local replay with sanitized fixtures for offline comparisons.

Mount private/operator.token, private/replay.token and private/replay-ca.pem using the sandbox overlay. Use distinct operator and controller tokens. Set REPLAY_CONTROLLER to the fixed HTTPS origin of your trusted Rust controller.

```sh
docker compose -f compose.yaml -f compose.sandbox.yaml up -d --build
```

**Advanced tools ? Replay lab ? Check controller** retrieves current status and up to 100 redacted results. Legacy opt-ins cannot authorize a live change. A recovery marker requires inspection of the interrupted session and verification of object ownership before cleanup.


## Start locally

From this directory on a Docker host using Linux containers, run

```sh
docker compose up --build -d
docker compose logs studio
```

The earlier preassembled Linux x86-64 archive below runs rc.3. Build rc.14.1 from source for guided capture and use the matching controller.

```sh
docker load -i insight-waf-studio-1.0.0-rc.3-linux-amd64.tar.gz
docker run -d --name insight-waf -p 127.0.0.1:8080:8080 --cap-drop=ALL --security-opt=no-new-privileges --read-only --tmpfs /tmp:rw,nosuid,nodev,noexec,size=32m --ulimit memlock=8388608:8388608 --mount source=insight-waf-data,target=/data insight-waf-studio:1.0.0-rc.3
docker logs insight-waf
```

Open [localhost on port 8080](http://localhost:8080). The workspace, builder, file editor and offline replay run without a token. Select **Sign in** and paste the Studio operator token shown in the logs. The tab holds a temporary session ID for up to eight hours. Reloading the page retains that session. Sign out to clear it. The demo token changes at restart. Treat access to logs as operator access. A configured operator token file suppresses token logging.

Compose users who already loaded the image can run `docker compose up -d --no-build`. Stop with `docker compose down` or, for the standalone command, `docker stop insight-waf`. Keep the data volume. Each approach uses its own volume by default.

## Connect to BIG-IP from the app

Use the standard Compose service. Device discovery needs no scripts, extra containers or inventory files.

1. Choose **Manage BIG-IP policies** and sign in to Studio. The operator token comes from the current Studio logs, or your existing operator token file for a configured lab.
2. Use the **Add BIG-IP** form. Enter the management DNS name or IPv4 address. Optionally enter a friendly label. The device must be reachable from Docker on TCP 443.
3. Select **Check connection**. For a self-signed device, compare the full SHA-256 fingerprint with an independently trusted record before confirming it. For a private CA, expand **Advanced trust settings** and select a trusted PEM file, up to 48 KiB. Verify your trust anchor independently. Never upload a private key. When connecting by IP to a certificate issued to a DNS name, enter the matching name in **Certificate DNS name**.
4. Use a local BIG-IP account with permission to list and export ASM policies, or select **iControl REST token**. Select **Test & connect**. Studio verifies TLS and reads the policy list before saving the device.
5. Filter by policy name or partition, select XML or declarative JSON, then choose **Open in editor**. Studio requests an inline export from BIG-IP. A successful copy opens in **Basics** or, if using Advanced tools, in **Policy workspace**. Review edits and download the copy. If your release does not support the inline format, try the alternate format or a local file.
6. **Disconnect** drops this session's device token from Studio. **Reconnect** requests fresh credentials. **Forget** removes the saved profile from Studio for all operators. None of these actions deletes a policy on BIG-IP.

The service stores the name, management address, certificate DNS name and optional public CA bundle or pinned public certificate and fingerprint in the data volume. Studio does not persist device passwords, device tokens or device policy lists. The optional version store retains encrypted JSON configurations for checkpoints and recovery. Device tokens stay in server memory and are scoped to a Studio session. Reconnect after device token expiry, Studio sign-out or a server restart. Disconnecting does not revoke an externally issued token on the appliance. Sign out before leaving a shared workstation.

The **BIG-IP devices** workflow supports login, policy discovery, read-only compatibility checks, signature review and export tasks. The [admin-only creation workflow](RC13.md) can import a new inactive policy on the connected device with explicit confirmation. The [inactive update option](RC14.md) enables separate administrator access to policy history and replacement. Existing **Distribution** settings are independent. Replay lab uses independent local files or the optional sandbox controller. The swap requirement for the Rust lab does not affect BIG-IP connections.

Local lab mode accepts management destinations from the signed-in operator. Enterprise mode requires an approved inventory and an administrator to register a profile. Restrict container egress to your management networks, keep the host port on loopback, and never expose the HTTP service to a shared network. DNS connections use a pinned IPv4 address during a device session. Requests verify the certificate and never follow redirects or remote pagination links.

## Targeted edits to a BIG-IP export

1. In BIG-IP export a readable security policy. Choose declarative JSON or plain XML, UTF-8. For a binary or encrypted backup obtain a readable export from your appliance.
2. In **BIG-IP import**, open the file. For a first try use one of the synthetic fixtures in `samples/`.
3. Edit the name, description, enforcement mode or available flags. Filter the list by violation or signature ID. Review the before and after values, or use **Undo all**.
4. **Download edited copy** checks the edited document again. Preserve the original as a backup. Review and import as a new policy in an isolated BIG-IP lab first.

The file stays in the browser tab. The editor splices only changed values into the original text. Fields it cannot edit stay in the file. An unchanged UTF-8 export retains its exact bytes. The 16 MiB limit applies before decoding. Rejects DTDs, external stylesheets, duplicate JSON keys, malformed files and unsupported layouts. No external references are fetched. Inspect preserved references before using the file on a device.

| Input | Editable scope |
| --- | --- |
| Declarative JSON, wrapped or flat | Existing name when no fullPath is present, description, enforcementMode, blocking-settings violation flags and selected Boolean overrides on signatures, signature sets, URLs, file types, cookies and parameters |
| Readable policy XML | Root name attribute, plain description element, enforcement_mode in the policy or blocking section, and existing learn, alarm and block flags on blocking violations |
| Studio JSON | **Open in builder** also allows template, methods, HTTPS paths, saved revisions and managed distribution |

Compact XML works where those elements are present. Missing settings are never invented. Some BIG-IP versions use different export structures. Embedded references to a renamed policy are not automatically rewritten. The samples exercise the editor and have not been certified for appliance import.

Custom files stay outside the server revision store. Reviewing a workspace plan explicitly submits the draft to the Studio server. A direct BIG-IP export passes through the Studio server in memory. It is not stored with builder revisions.

## Generate and distribute

1. Start in **Quick builder**. The default is Transparent. Select the template and learn, alarm and block settings, methods and optional literal HTTPS paths. Check inherited settings on your target release. Template defaults and wildcard rules may allow additional paths or methods. The eight starter violation controls do not configure all signature sets or enable missing profiles.
2. Save a revision or download native JSON. Each saved document receives a SHA-256 digest. To return to a previous configuration, open it from **Revisions**, edit a copy and save it. This does not roll back a device.
3. Select a revision and one to ten devices in **Distribution**. The default fleet is simulated. Review the exact staged JSON, target list and digest. Enter the versioned policy name within five minutes and confirm. The approval is single use and bound to the selected revision and inventory. The same operator reviews and stages.
4. The simulation changes local state only. Real staging, when enabled, imports a new versioned /Common policy sequentially. Studio never calls apply-policy, attaches a virtual server or performs ConfigSync. It stops at the first error. Inspect the device before retrying. A timed-out operation may have completed. Earlier imports and uploaded files may remain.

### Preview a workspace document

Select targets and review the proposed bytes, policy name and digest. Configured inventory is preview-only. Demo inventory supports simulated staging.

### Optional staging targets

Use isolated lab devices with a compatible TMOS version and WAF license. Review the generated file on that version first. To enable inventory, create a private directory beside the Compose files. Copy `devices.example.json` to `private/devices.json`. Replace placeholders with your own device hostnames, trusted CA files, short-lived X-F5-Auth-Token files and operator token file named `operator.token` (at least 32 random non-whitespace characters). Use restrictive permissions readable by container UID 1000. Keep these files out of Git. Each HA pair must have a consistent group ID. Use one device per sync group. Restrict network egress to approved management hosts.

```sh
docker compose -f compose.yaml -f compose.lab.yaml up -d
```

The inventory remains review-only even with legacy staging flags enabled.

## Rust transport self-test

The advanced self-test in **Replay lab** starts the bundled Rust executable in demo mode on container loopback. Three synthetic requests exercise real mTLS transport and simulated WAF decisions. An unchanged run should pass. The blocked-upload, missed-block and wrong-backend scenarios should fail. Results do not validate a generated policy. The Rust runtime requires Linux, a readable /proc/swaps with no active swap, and memory locking. A host with swap can still use the other Studio functions. No host settings are changed.

To compare your complete eligible draft with its original on a licensed VE, follow the [wizard guide](GUIDED-REPLAY.md). The standalone snapshot proposal in Advanced tools remains limited to enforcement mode.

## Build and verification

The Dockerfile builds the locked Rust project from source, then copies the release executable into a Node 24 image. The offline archive uses the previously compiled Linux x86-64 binary recorded in [BUILD_INFO.txt](replay/BUILD_INFO.txt). When running locally from a Git clone, first compile Replay or set REPLAY_BIN to the absolute executable path.

```sh
(cd replay && cargo build --locked --release)
export REPLAY_BIN="$PWD/replay/target/release/insight-replay"
# Linux x86-64 or WSL, full Git history, Rust 1.92.0 and cached Cargo dependencies
bash scripts/build-recorded-cli.sh
cargo build --locked --offline --release --manifest-path offline/Cargo.toml --bin bigip-offline
install -Dm755 "${CARGO_TARGET_DIR:-offline/target}/release/bigip-offline" offline/bin/linux-x86_64/bigip-offline
node scripts/rc91-regression.mjs
sh test/smoke.sh
```

The Node regression runner includes every `test/*.test.mjs` file. It runs the approval, crash recovery and real TCP probe suites serially before the other tests. Keep this run separate from heavy builds. The probe uses real timing deadlines even with synthetic roles.

The device connection tests use Node and the OpenSSL command line to run a local HTTPS fixture. The XML unit tests use Python 3 minidom as a test adapter for the browser DOM. The application requires no Python. The smoke test uses an empty temporary data directory on port 8080. Stop any existing service on that port first.

Test coverage includes authenticated in-app connections, TLS rejection, isolated device sessions, policy listing and export, UI event handlers using DOM doubles, JSON/XML round trips and rejection cases, revision integrity, HA selection, mock import tasks, origin and token checks, simulated multi-target staging, replay and purge. The offline archive was unpacked and run in a Linux filesystem namespace with a read-only root and writable data mount. Chromium exercised the local workflow at desktop and mobile widths. The Docker daemon, Dockerfile rebuild and live TMOS imports remain unverified.

## Operating limits

Keep the HTTP listener published only on loopback and access it from a trusted workstation. Use an SSH tunnel if necessary. No multi-user identity, roles or external TLS termination are included. The volume stores builder revisions and activity in plaintext. Protect and back it up. Run one instance per volume. History is limited to 500 revisions and the last 500 activity entries. The field index and local checks do not replace appliance validation.

## Format references

- [F5 declarative WAF schema](https://clouddocs.f5.com/products/waf-declarative-policy/declarative_policy_v16_1.html)
- [F5 security policy maintenance](https://techdocs.f5.com/en-us/bigip-17-5-0/big-ip-asm-implementations/maintaining-security-policies.html)
- [F5 DevCentral import workflow](https://community.f5.com/t/advanced-waf-v16-0-declarative-api/68686)
