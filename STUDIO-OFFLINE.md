# Insight BIG-IP Studio Offline · 1.06

This build is for local configuration preparation and review on a trusted workstation. It has no HTTP API, device connector service, Git service, credential store or deployment endpoint. It serves only the bundled editor and verification assets over IPv4 loopback. It does not contact a BIG-IP, including during a dry run.

## Start the offline editor

Run `node Studio-Offline-1.06.mjs 8081` and open http://127.0.0.1:8081. Windows and WSL with Node 24.18.0 reproduced SHA-256 `2e0734fc89d178c28f12d85789e52a6f51b99a8628094440613f537c746773c0`. The generic build command below reproduces this file.

Select **Offline validation** to see the paired MCPD results and the separate warning corrections. These are recorded observations. The standalone editor has no connection to the controller or to the appliances.

Under **Change verification**, look for **Recorded module dry run** on exact held lab examples. A resource request can fail even when the file passed validation. In [RC.94](HANDOFF-RC94.md), all 12 previously rejected requests passed validation after expanding `/appdata` to 32 GiB and restarting. The lab discarded the transactions. These results cover resource checks only. The [application volume check](HANDOFF-RC93.md#why-the-previous-disk-expansion-had-no-effect) explains how to distinguish filesystem capacity from unused disk space. The [paired capacity results](HANDOFF-RC92.md#mcpd-decisions) show the same three module combinations failed on the APM + LTM profile at 113 GiB, 114 GiB and on a temporary 124 GiB copy. The [SSL comparison](RC91-SANDBOX-RECOVERY.md#result-of-the-ssl-binding-check) explains how the appliance handled a protected key. Keep credentials out of the offline editor. Editing a proposal or importing a baseline removes these lab observations.

## Check a proposed correction

On an exact lab warning with a suggested alternative, open **Compare a lab alternative**, select **Check alternative offline**, then **Simulate a client request**. The original draft stays blocked. The [paired warning comparison](RC91-REVIEWS.md#paired-warning-corrections-and-synthetic-client-checks) covers what the lab accepted and why access checks still need service verification.

## Review a blocked merge

If the findings include `MODULE_DISABLED`, confirm provisioning on the target and import its current configuration. A previous rollback download covers only the inventory used to generate it. [Check module dependencies](RC91-REVIEWS.md#disabled-module-rollback) before relying on the inverse.

In **Change verification → Configuration merge**, check the missing object and policy diagnostics before editing the input. The [review results](RC91-REVIEWS.md) explain the isolated baseline and recorded appliance evidence.

## Check HTTP settings

In **Change verification → Configuration merge → Compare HTTP, HTTP/2, OneConnect, FastL4 and TLS profiles**, open **Explore HTTP headers, redirects and chunking**. Choose a listener and select **Verify HTTP settings offline**. The [HTTP profile checks](RC91-HTTP-PROFILES.md) compare configuration acceptance and modeled rollback. Verify effective headers and redirects with your application.

## Check cookie persistence

In **Change verification → Configuration merge → Compare session persistence profiles and source masks**, select **First and returning requests with cookies**. Trace the client and origin requirements for the chosen profile. See [Cookie persistence](RC91-COOKIE.md) for exact appliance results and the rollback example.

## Compare two clients

In **Change verification → Configuration merge → Compare session persistence profiles and source masks**, select **Two clients and a source mask**. Compare /24 with /32 in the request trace. [Source address persistence](RC91-SOURCE-MASK.md) explains what the configured groups tell you about backend selection.

## Compare DNS site failover

In **Change verification → Configuration merge → Follow DNS sites to an HTTPS service and compare failover**, select **Site failover over UDP and TCP**. Verify an example, open the request trace and change the assumed health of the east and west members. Check the service on each address separately. [DNS site failover](RC91-FAILOVER.md) explains the historical comparison and its limits.

## Compare HTTP methods

Open **Change verification → Configuration merge → Check HTTP routing rules → Compare HTTP methods and WAF selection**. Compare POST and GET with the same hostname and path. Try omitting the method. A rule that depends on that missing value must remain unresolved. For WAF, also check which action applies to a request that misses the method rule. See the [paired file checks](RC91-METHODS.md).

## Trace firewall ports

Open **Change verification → Configuration merge → Compare enforced and staged firewall policies → Check source and destination ports**. Choose a service and a rule, then trace the same request with different client ports. The [paired file results](RC91-FIREPORTS.md) apply only to the original declarations. A trace models the path. Neither VE had AFM provisioned during these checks.

## Check which members remain available

In **Change verification → TMSH → Compare disabled and forced-offline members**, compare a member edit with a change on the parent node. For configuration files use **Configuration merge → Check pool member availability**. See [administrative settings](RC91-AVAILABILITY.md) for the paired results and limits.

## Compare backend selection and HTTP responses

In **Change verification → TMSH → Compare recorded HTTP traffic**, try **Fault** and select **Compare offline**. The [recorded service](RC91-PRIORITY-TRAFFIC.md) selected the expected backend but returned 503 on all 16 requests after the edit.

## Check where the listener sends a request

In **Change verification**, choose **TMSH**, then **Edit an existing pool service**. Choose **Destination translation · HTTPS**. Compare **Setup and edits** with **Edits only**. An accepted batch may contain an incorrect undo. See [destination translation](RC91-DNAT.md) to compare each member address and port before the change, after it and after an attempted restoration.

## Trace a path to each backend

In **Change verification**, choose **Configuration merge** and expand **Trace static routes and SNAT to pool members**. Select **IPv6** under **Address family** for the [IPv6 route examples](RC91-IPV6.md). Compare the standard service with one that routes only member A. Choose **Verify service offline**, then **Trace a request offline**. Check each address and the server-side VLAN. The BIG-IP can accept a declaration even if there is no matching route in the export. See [routed service checks](RC91-GATEWAYS.md).

## Compare iRule routing

In **Change verification**, choose **Configuration merge** and open **Compare iRule routing between two pools**. Preview a path or hostname example and choose **Verify service offline**. In **Trace a request offline**, change the path or hostname and compare the candidate pool. Check [iRule scope and examples](RC91-IRULES.md) before interpreting the result. The trace reads a small set of literal rules without executing Tcl.

## Check a domain and its web service

Under **Change verification**, choose configuration merge and expand **Trace a domain to HTTPS routing and WAF policies**. Pick a routing rule and service example. Use **Preview configuration** to inspect the complete proposal before selecting **Verify service offline**. For a rejected example, compare the proposed correction with the original and verify the replacement separately. See [what the VEs accepted](RC91-DNS-WAF.md).

Open **Trace a request offline** to check whether the published service lists the HTTPS endpoint. Try mismatched ports, a different hostname and a missing TLS profile. A valid declaration can still point to the wrong service.

## Verify a TMSH transaction

In **Change verification**, choose TMSH and expand **Check TCP, UDP and FastL4 transactions**. Select where TLS terminates, choose a service and preview both scripts. **Verify example offline** checks the proposed change and its separate rollback against the built-in lab configuration. Edit the rollback to test your own undo steps. A changed draft loses its exact [appliance comparison](RC91-TRANSPORT-TRANSACTIONS.md).

For profile lists, open **Compare profile order and settings**. Select the TLS sides, sequence and settings, then choose **Verify profile order**. Compare a refusal with a [corrected example](RC91-PROFILE-ORDER.md) before replacing your draft.

## Check HTTP and TLS profiles

In **Configuration merge**, open **Compare HTTP/2, OneConnect, FastL4 and TLS profiles**. Choose the TLS direction and a transport. When the appliance accepted a combination but traffic still needs review, use **Traffic comparison** to inspect a separate example. Switching UDP to TCP changes the service. Read [the transport results](RC91-TRANSPORT-PROFILES.md) before using the alternative.

Use the client TLS example to compare inherited settings, HTTP profile contexts and the router attachment. Check the proposed alternative before editing the draft. Read [the appliance comparisons](RC91-HTTP2.md) for accepted changes and their limits.

## Review monitor rules

In **Configuration merge**, open **Compare pool health checks and failover**. Choose **Monitor settings** to compare [HTTP, HTTPS and TCP probes](RC91-PROBES.md). For example, try a child monitor whose timeout is shorter than the inherited interval. Check the alternative offline before editing your original proposal. Switch to pool rules to compare requiring one successful check with requiring both. In TMSH mode, choose **Edit an existing pool service** and **Restore a monitor rule**. Compare the whole batch and its supplied rollback on the synthetic starting inventory. The [pool health report](RC91-HEALTH.md) covers the difference between an accepted batch and restoration of the original monitor.

## Check a published HTTPS service

In **Configuration merge**, open **Follow DNS to HTTPS through firewall and WAF policies**. Choose a network, a module profile and a firewall attachment. Click **Verify edge service offline**. Trace the same source through both DNS transports and the web listener, then switch sources. A recorded acceptance can coexist with an enforced drop or an unresolved dependency. See the [paired service report](RC91-EDGE.md) for observed results and limitations.

## Compare priority groups on IPv4 and IPv6

In TMSH mode, expand **Replay an HTTP service and a backend outage**. Select an IPv4 or IPv6 priority example and choose **Replay HTTP offline**. Check which candidate would handle a new request during an outage. The [priority report](RC91-DUAL.md) explains why the recorded IPv6 recovery times cannot predict when a customer service will return to the preferred backend.

## Compare source persistence and FastHTTP

In TMSH mode, open **Replay an HTTP service and a backend outage**. Choose source address persistence or FastHTTP and select **Replay HTTP offline**. Compare a rejected profile combination with an accepted alternative. The [paired results](RC91-AFFINITY.md) explain how the file parser and command diagnostics differ.

## Replay an HTTP service

In TMSH mode, expand **Replay an HTTP service and a backend outage** and click **Replay HTTP offline**. Compare the candidate backends with earlier replies. Skip a delete to see why restoring the entire configuration matters. The [HTTP service report](RC91-HTTP.md) explains how a combined transaction differs from a committed rollback.

## Trace access policies

In **Configuration merge**, select **Check access policies on an HTTPS service**. Start with standard logout and trace a request. The only configured fallback ends in Deny. Try the original modern logout declaration and compare the separately accepted configuration. The [access policy report](RC91-ACCESS.md) explains why a matching listener and a populated pool cannot guarantee access.

## Review a DNS service

In **Configuration merge**, open **Follow DNS sites to an HTTPS service**. Pick a service and a DNS configuration. **Verify DNS offline** loads a synthetic baseline and checks the proposed declarations. Try a missing data center or a transport mismatch, then compare the alternative. The [DNS service report](RC91-SITES.md) explains why an accepted publication can still send users to the wrong address.

## Edit an existing pool service

Open **Edit an existing pool service** in the TMSH editor. **Setup and edits** compares a complete transaction with paired VE results. **Edits only** uses a populated local example. Choose an incorrect undo to see why an accepted transaction can still leave the wrong configuration. The [populated service report](RC91-EDITS.md) lists observed rejections, accepted alternatives and remaining limits.

## Verify a custom service

Under **Configuration merge**, open **Compare source address translation (SNAT)** and enable **Customize object names and endpoints**. Set the prefix, listener, two nodes and ports. Preview the generated text and choose **Verify custom SNAT offline**. The request trace uses your listener. Changing the inputs removes the example's exact device match. The [service variation report](RC91-GENERALIZATION.md) explains how the predictions were tested.

## Inspect the return path

In **Configuration merge**, open **Compare source address translation (SNAT)**. Try **Missing translation pool** and choose **Verify SNAT offline**. Compare the alternative, then open **Trace a request offline**. The backend pool identifies destinations. A SNAT pool supplies possible source addresses for server connections. Automap depends on usable self IPs. When preserving the client address, check that backend replies return through the BIG-IP. [Paired source translation checks](RC91-SNAT.md) cover validation and offline recovery.

## Compare session persistence

In **Configuration merge**, open **Compare session persistence profiles**. Choose the HTTP example with a source address primary and cookie fallback. Select **Verify persistence offline**. Compare the rejection with the service using only source address persistence. In **Trace a request offline**, inspect primary, default and fallback profiles before and after the change. The trace uses no client cookies or live session data. [Paired persistence checks](RC91-PERSISTENCE.md) explain the differences between acceptance, strict verification and runtime behavior.

## Check shared address lists

In the TMSH editor, expand **Compare AFM firewall transactions**. Preview the commands and select **Verify this transaction offline**. For a supported example, open **Compare a separate configuration merge**. Check the difference between a fixed source and a shared list before switching. See the [paired results](RC91-ACL.md) for the command, syntax and MCPD outcomes.

## Compare firewall policy decisions

Under **Configuration merge**, expand **Compare enforced and staged firewall policies** and choose **Verify firewall and service offline**. Trace requests from two source addresses to see why a staged drop and an enforced drop have different effects. [Paired firewall checks](RC91-FIREWALL.md) cover validation only. Both measured profiles lacked AFM provisioning.

## Check WAF coverage

Under **Configuration merge**, open **Check WAF selection and LTM routing** and choose **Verify WAF and routing offline**. Trace a request to compare the selected policy and candidate pool for the shop and another path. The [paired WAF checks](RC91-WAF-ROUTING.md) explain the fallback requirement, review holds and limits of a policy reference.

## Follow an HTTP request

Under **Configuration merge**, open **Check HTTP routing rules** and choose **Verify HTTP routing offline**. Use **Trace a request offline** to compare which rules apply and where a matching or unmatched request could go. See [examples and observed outcomes](RC91-ROUTING.md).

## Check pool availability

Open **Configuration merge**, then **Check pool member availability** and **Verify pool offline**. Open **Trace a request offline** to see which groups would be active if the configured members were healthy. Compare [availability and connection limits](RC91-POOLS.md) against the paired validation results.

## Compare listeners

Select **Configuration merge** and **Compare two virtual servers**. After verification, use **Trace a request offline** to compare the modeled listener and pool before and after a change. See [listener examples and limits](RC91-SELECTION.md). A trace sends no packets.

## Compare profiles and service references

In **Build an HTTPS service with policies**, select **Try a missing dependency** to choose a single reference, or **Compare profile attachments** to check the direction of TCP and HTTP and the HTTP requirement for Web Security. Open **Compare a lab alternative** on matching rejections to test the repair separately. **Qualification** lists measured TMM traffic in a separate archive. See [scope and results](RC91-SERVICE-CHECKS.md).

## Check recovery order

For a matching [linked HTTPS example](RC91-ORDER.md), read **Recovery scope** in the TMSH result. Even when both devices accepted the transaction, check that cleanup removes every new object. Undo separate steps in dependency order.

## Check three modules together

In **Configuration merge**, open **Check a three-module example** and choose one of 816 combinations. Use up to three family filters. Check the listed objects before verifying. For instance, the APM example contains a URL filter. Compare the standard example with its negative control. The guidance explains when the alternative changes the design. Check licensing and TMM behavior separately.

For a two-module example containing SSLO, **Check component only** offers a separate draft without provisioning. It replaces your draft only after confirmation and starts a new check. A pass applies only to that smaller draft.

## Compare a service correction

Choose **Configuration merge** and **Compare a lab example with a correction**. Choose a lab profile and check the original, suggested change and rejected example separately. Use **Rehearse rollback offline** to exercise the original review. Studio keeps the original blocked even if a different version passes. See the [paired results and rehearsal limits](RC91-REHEARSAL.md).

## RC.91 multi-module examples

Use [TLS profile comparison](RC91-SNI.md) to inspect client and server defaults and test TLS names independently of the HTTP hostname. No keys or certificates are needed for the examples.

See [pool limits and service recovery](RC91-LIMITS.md) to compare member, node and listener limits and test incomplete rollback scripts.

The earlier `Studio-Offline-RC91-disabled-modules.mjs` build introduced the [paired configuration checks](RC91-SERVICE-CHECKS.md). The multi-module source bundle has SHA-256 `524f7fb90a0e13411ae8d3f8505bebac3ec0de95f3dfe0dad15c6dccd59780b0`. In configuration dry run, choose **Configuration merge**. Use **Build a two-module example** to check two declarations together or **Build an HTTPS service with policies** to test references on one virtual server. A missing dependency variation demonstrates the failure and a corrected draft. Both use synthetic baselines. A modeled module selection cannot provision a device.

For a three-family SSLO example, preview the smaller pair only when you intend to omit provisioning. Choose **Check the two components only** and confirm to replace the lab draft. The results apply to that pair. Never use its rollback to undo provisioning.

For an NTP, URL schedule or analytics setting, load an isolated excerpt with the original version header and exact previous fields. Empty and absent settings are different from explicitly recorded defaults. See [settings with an explicit prior](RC91-REVIEWS.md#settings-with-an-explicit-prior).

For a held merge example, choose **Rehearse rollback offline**. Open **Synthetic inventory · Deployment blocked** when available. Check the missing module and service risk before revising the draft. A successful rehearsal on that inventory leaves the selected profile blocked.

For an attached firewall policy, choose **Open request trace**. Compare two clients and check which action is staged and which is enforced. A candidate WAF pool does not establish that the access policy can admit the request. See [firewall attachment and access](RC91-REVIEWS.md#firewall-attachment-and-access).

For an accepted DNS file, review [DNS answer risks](RC91-REVIEWS.md#dns-answer-risks). Check whether the pools supply members or only fallback addresses. A working DNS service requires testing the expected responses and failover on an appropriate GTM sandbox.

For a monitor timing warning, review the interval and inherited timeout. Verify the corrected service again. Keep creation and rollback in separate transactions. The [paired results](RC91-REVIEWS.md#monitor-timing-and-removal) explain why even a corrected service can fail when combined with its inverse.

For a protocol mismatch, choose **Compare TCP and UDP**, then generate a UDP listener with a TCP profile. Use **Use TCP and verify offline** to compare the corrected version. This action changes the transport. Keep UDP if your service needs datagrams and choose compatible profiles instead.

## Earlier RC.91 MCPD comparison build

The earlier MCPD build used `Studio-Offline-RC91-mcpd.mjs`. Windows and WSL reproduced SHA-256 `98525ef18265fa84f37a27faeff24a9694c4d60abce0dc5e7258bc99253d421e`.

Open change verification and select **Try LTM validation**. The example shows an accepted pool configuration with a traffic warning. Choose **Review tested alternative** to run the corrected draft. Both results refer to the paired lab VEs. Editing names or values removes the recorded result. For a self-contained batch that creates nodes, a pool and a virtual server, Studio can still run the offline model without a configuration file. Load the original configuration for dependency conflicts and rollback. The offline prediction never grants live verification.

For a recorded SNAT or persistence refusal, open **Compare a lab alternative** and select **Check alternative offline**. This leaves your draft unchanged. For a combined service with an empty access policy, use **Rehearse rollback offline** to inspect both the access and translation or affinity warnings. See [what these checks cover](RC91-REVIEWS.md#translation-and-persistence-comparisons).

## Run the packaged application

Use Node.js 24. The standalone file needs no npm installation, registry access, Docker, WSL, administrative privileges or appliance credentials. Check its SHA-256 against the digest from a trusted build. Start it from a terminal.

~~~sh
node Studio-Offline-1.06.mjs 8081
~~~

Open [Studio Offline](http://127.0.0.1:8081/). Leave the terminal open. Stop it with Ctrl+C. To use another port, pass the number as the last argument. Keep the same browser profile, host and port for browser-saved drafts. The connected Studio installation is separate. Its sessions and data do not migrate automatically.

The packaged UI uses the same browser modules as Studio. Connected features are unavailable. Use a trusted browser profile without untrusted extensions. Imported policies, configuration exports and reports may contain sensitive details. Keep them in protected local storage. The editor can retain tab drafts and encrypted browser saves. Download an encrypted copy before switching profiles or clearing browser storage.

## Review a change

1. Open **Start guided setup** or the offline verifier. Try the built-in example first. A generated model can check rules without a customer export.
2. Use the actual current baseline for an object-specific rollback. A model cannot establish the state of an unseen device. Editing a proposal or replacing the baseline invalidates its previous verification.
3. Review all warnings and unresolved references. Treat an unsupported operation, an advisory acceptance or a missing recovery proof as a hold. A successful modeled rollback covers the exact inputs checked.
4. For WAF, create a policy or open JSON or XML. Check the diff and export. Use JSON for the policy verifier. XML editing does not establish MCPD or WAF enforcement compatibility. Local traffic replay estimates the explicit rules it models.
5. Keep the proposed change, review and inverse together. Nothing in the package applies a change. A new baseline or a changed target needs fresh verification.

## Qualification boundary

Chrome covered 80 wizard entries on desktop and phone widths. Seventeen had executable offline checks, 62 were planning-only and one opened the WAF editor. Those counts describe workflow coverage. An executable check can correctly reject a proposal. All 73 historical recovery cases remain held.

The [native evidence](RC88-NATIVE.md) compares 3,162 forward observations against TMOS 17.5.1.6 build 0.0.25. The new unseen-input tests are synthetic. The package does not establish universal appliance compatibility, service continuity or safe deployment. The [recovery status](RC88-VM-BACKUP.md) remains separate. Skipping licensed recovery for this distribution grants no device authority.

## Build and check

Run at the repository root with Node 24.18.0. Use a new output path. Store the artifact outside the repository. The builder checks an explicit asset list and normalizes line endings. The startup digest checks asset integrity. It does not authenticate the publisher.

~~~sh
node scripts/rc88-offline-build.mjs ../Studio-Offline-1.06.mjs
node --test test/rc88-offline-distribution.test.mjs test/rc88-unseen-offline.test.mjs
~~~

Compare the builder's SHA-256 with the [Studio 1.06 digest](#start-the-offline-editor). From the repository root, run `node ../Studio-Offline-1.06.mjs 8081` and open another terminal for the checks.

With the package running on port 8081, Python Playwright installed and BROWSER pointing to Chrome, run the three browser suites below. In PowerShell set `$env:STUDIO_OFFLINE_TEST='1'` instead of the export command.

~~~sh
export STUDIO_OFFLINE_TEST=1
python test/rc88-packaged-browser.py
python test/rc78-walkthrough.py
python test/rc88-waf-offline-browser.py
~~~

Run `python test/waf-readback-browser.py` to check the WAF mode warning at desktop and mobile widths. This separate regression starts its own local server from the source checkout and uses recorded VE evidence.

In **Change verification** choose **Qualification** then **Show VE reviews**. Open one of the LTM service cases and expand **Check an alternative TMSH batch**. The local worker generates the inverse for the fixed example only. Customizing a name or address hides the sample result. The built-in HTTPS monitor option changes health check behavior. Confirm that its settings fit the service.

Do not create and delete the same HTTPS monitor in one transaction. The Studio editor and trusted comparison service warn on this pattern. The rebuilt Rust CLI and browser verifier check forward and rollback transactions individually on TMOS 17.5.1.6. The archived binaries predate this check.

## Historical RC.91 checksums

| Archived build | SHA-256 |
| --- | --- |
| `Studio-Offline-RC91-engine.mjs` with the monitor checks | `88b29e4cf51905e43d8eee6fa87e1ba8dd13e54b06a5ff7331e2d7c4e5f24edd` |
| RC.91 sandbox workflow with 18 recorded validation checks | `85fd580749ea3219d0504268aba8e8843957fb9ca07698edec3484626dfb580b` |
