# BIG-IP Offline RC.26

An independent Rust preflight tool for selected BIG-IP LTM, SSL, network and ASM configuration changes. Use the browser app or Linux CLI with local text files. A BIG-IP license, VE, account, server and network connection are unnecessary for the offline checks. This prototype models selected configuration rules. It does not run MCPD or emulate the complete BIG-IP control plane.

## Quick start for RC.26

This release includes RC.13 through RC.26 in one codebase. Rollback remains mandatory for every net configuration change. There is no apply, sync, failover or deployment command.

1. Save **BIG-IP-Offline-RC26.html** and open it from disk in a desktop browser. The embedded Rust engine runs in a local Web Worker. No local service is required.
2. Under **Configuration**, select **Redundancy & rollback** and click **Try example**. Inspect the rollback evidence, the two regression paths and the reason for human review.
3. Open **View change report** if collapsed. Select **Build protected package**. Save the package and retain its SHA-256 pin independently in the change record. Use **Check fresh export** to continue in the same tab.
4. Under **Change lifecycle**, load the current export. **Before change** checks for intervening edits. **After change** checks the observed model and replays the reverse commands on that export. Each of the nine views has a stand-alone **Try example**.
5. Use **Export JSON** to keep the evidence. Each view works on its own copy of the selected inputs. Clear both the lab and configuration or close the tab when finished.

The generated package contains the full proposal, reverse commands, supplied test cases and review details. A complete replacement can contain the entire revised configuration. Protect these files as configuration backups. The pin detects changes only when the original pin is independently trusted. The package is unencrypted. Sign its pin through the optional detached approval workflow.

## RC.26 lab readiness

Read [LAB-GUIDE.md](LAB-GUIDE.md) before any device contact. The lab adapter now requires a pinned, standalone LTM profile and an exact running export. A saved bigip.conf continues to work offline. Existing CLI send examples from earlier builds require the new profile flags. Engine pins are version-specific. Regenerate older plans and recheck their rollback.

- Open **Change lifecycle → Replay recording → Try example** for the offline accuracy dashboard. It splits merge and transaction results by TMOS target. Synthetic cases never count as appliance results.
- Run **bin/linux-x86_64/bigip-offline synthetic 10000** for the deterministic local regression set. The included **scripts/synthetic-check.py** also denies socket creation while it exercises the generator, preview and replay.
- Optional enrollment checks standalone state, version, build, LTM provisioning, selected permissions and running configuration fingerprints. Single comparisons and benchmarks share the same native allowlist and before/after checks. Nonconforming inputs are withheld.
- Benchmark recordings support offline replay without storing raw configurations in the recording. Keep the original manifest separately. No lab was contacted during development.

## RC.19 through RC.25

Keep the previous package if you need to reproduce an older review. The engine version is part of the pin. Rebuild RC.18 plans from the original inputs and obtain new signatures before using RC.25.

Open **Change lifecycle → Recovery → Try example**. Two edits succeed, then the virtual server references a missing pool. The proposal is blocked. Review the two verified inverse commands for the successful portion. Change the execution model to **Atomic transaction** and rerun to see the staged edits discarded.

For the CLI examples below, start at the extracted directory and set the following shell variable.

~~~sh
tool=./bin/linux-x86_64/bigip-offline
"$tool" review examples/jobs/recovery.json
"$tool" review examples/jobs/resilience.json
"$tool" benchmark examples/benchmark.json --dry-run
~~~

The examples intentionally exit 1, 2 and 2 respectively. The first detects an invalid change. The other two need review.

### RC.19 · Recovery after an interruption

**Configuration → TMSH transaction** models one staged batch and always checks rollback for a net edit. **Change lifecycle → Recovery** adds two execution models. Paste the batch or use **Use configuration**. Recovery generates its own inverses. Validate any custom rollback separately under Configuration. The recovery report alone never approves a change.

- **Individual commands** validates the graph after each statement. A standalone edit must restore its immediate predecessor using a generated inverse. No-ops need no inverse. The combined inverse for the successful prefix runs again in reverse order and must exactly reproduce the original model. The first unresolved step stops the simulation. If inverse generation or replay fails, the recovery download is withheld.
- **Atomic transaction** models discarding staged changes before submission. A successful net change must pass the full-batch rollback gate. Use this mode for create/submit transaction wrappers.
- **Stop before statement** is 1-based and optional. It models an interruption before that command runs. A real device might have completed the command before a disconnect. Check a fresh export before considering any recovery script. Never use the prefix recovery for an unknown live state.
- Recovery accepts up to 256 statements and 128 MiB of combined input multiplied by statement count. The original batch checker retains its 2,000-statement limit. Larger checks need separate, independently validated stages with accurate starting exports.

### RC.20 · Diagnostics

Findings include remediation for selected dependencies, listener collisions, transaction errors, addresses, service ports, SNI and rollback failures. Duplicate and missing object diagnostics carry analogous native IDs 01020066 and 01020036. These are predictions. A native rejection is counted only when the trusted wrapper identifies a supported message ID. A generic 01070734 configuration error is classified as a rejection without inferring a specific cause. See [F5 14.1 release notes](https://techdocs.f5.com/kb/en-us/products/big-ip_ltm/releasenotes/related/relnote-supplement-bigip-14-1-0.html), [F5 17.5.1.8 release notes](https://techdocs.f5.com/kb/en-us/products/big-ip_ltm/releasenotes/related/relnote-supplement-bigip-17-5-1-8.html) and [F5 14.0.0.2 release notes](https://techdocs.f5.com/kb/en-us/products/big-ip_ltm/releasenotes/related/relnote-supplement-bigip-14-0-0-2.html).

### RC.21 · Pool outage and route selection

Use **Pool outage** to trace a request on an exported configuration. Supply a JSON request, optional network file and one pool name or comma-separated member endpoints. The engine resolves the listener and supported policy path, filters administratively disabled candidates, applies the hypothetical outage and compares eligible counts. It checks up to 128 members. A reduced count requires review. A pool with zero eligible members fails the scenario.

The route column selects the longest matching exported connected self-IP subnet or static gateway/interface route in the same address family and route domain. Missing routes, ties, unsupported routes and selected priority thresholds need review. This is a configured path model. Dynamic routing, next-hop reachability, monitor state, actual member choice, persistence and fallback are unknown. For proposal regression use the existing before/after/rollback flow or suite.

### RC.22 · Read a UCS locally

Use **Import UCS** or run the CLI below. The destination must be new. Per-file discovery results appear in the inventory or CLI JSON.

~~~sh
"$tool" ucs snapshot.ucs private-export
"$tool" inventory private-export/bigip.conf --network private-export/bigip_base.conf
~~~

Omit the network argument when no companion was found. Input must be an unencrypted TAR or gzip-compressed TAR, up to 128 MiB compressed and expanded, 50,000 entries and 512 selected files. The text budget is just under 32 MiB in total. Gzip requires DecompressionStream in the browser or /usr/bin/gzip in the Linux CLI. Only config/bigip.conf, config/bigip_base.conf and their config/partitions/NAME equivalents are selected. The root bigip.conf must exist. Use fully qualified object names. The reader preserves object paths, combines text by file role and checks for duplicate declarations, conflicting headers and misplaced absolute partition names. It never extracts arbitrary archive paths. Unsupported formats, ambiguous headers, unsafe paths and selected links are rejected. Some UCS layouts require plain exports instead. The import is for analysis and cannot restore an appliance.

Keep the archive, combined configuration, proposed changes, rollback text, receipts and job files in controlled storage. Selected configuration text can contain secrets. Never send a UCS as a change fragment.

### RC.23 · Trusted VE benchmark

RC.26 updates this workflow. Use **examples/benchmark.json** with **benchmark MANIFEST --dry-run** to preview two merges and one transaction. Follow [LAB-GUIDE.md](LAB-GUIDE.md) for live and replay options. The supplied manifest is synthetic and does not represent your VE.

### RC.24 · Two-person review

A detached Ed25519 receipt binds the package pin, ticket, public trust list, identity, action, Unix time and preceding event digest. The author submits and a different reviewer approves or rejects. The tool accepts a maximum of two ordered events, with a seven-day window from submission. This is a local workflow. It relies on separately trusted keys, accurate time and independent retention of the latest receipt. An earlier valid receipt can be replayed if the latest record is lost. There is no central account directory, revocation server or append-only service.

1. Each person runs the key command privately. Share only the public_key value. Keep the unencrypted private PKCS#8 key in owner-only storage on a protected local filesystem. The following commands illustrate separate accounts.

~~~sh
umask 077
"$tool" new-review-key author.key
"$tool" new-review-key reviewer.key
~~~

2. Create a separate **trust.json** from independently authenticated public keys. Each id must be distinct. Example public-key placeholders must be replaced.

~~~json
{
  "author": {"id":"operator-a","public_key":"AUTHOR_BASE64"},
  "reviewer": {"id":"reviewer-b","public_key":"REVIEWER_BASE64"}
}
~~~

3. Create a protected package under Configuration. Retain the pin separately. In **Change lifecycle → Approvals**, select the original and fresh exports, matching companions, package and trusted public keys. Enter the ticket and pin. Inspect the commands, rollback and risk, then save the signing request. A draft needs no receipt. The offline demo uses example public keys with no corresponding private files.
4. The author checks the request against the approved change record and signs locally. The CLI refuses an existing output file. Submission returns REVIEW with exit 2.

~~~sh
"$tool" review-signatures signing-request.json trust.json submit author.key --out submitted.json
~~~

5. The reviewer independently reloads the verified inputs and public trust file in Approvals, adds the submitted receipt and checks the ticket and pin. Save this updated request as reviewer-request.json. Inspect the proposal, then run one decision on the reviewer's own machine. Replace approve with reject for a rejection.

~~~sh
"$tool" review-signatures reviewer-request.json trust.json approve reviewer.key --out decided.json
~~~

6. Load the decided receipt in Approvals to verify the history and rerun preflight. A CLI-only user can put the receipt object in the request's receipt field and run the verification below. Store the receipt and its head in the change record. A signed rejection blocks. Approval preserves technical REVIEW conditions. Drift, altered packages, failed rollback, mismatched keys and invalid signatures prevent approval.

~~~sh
"$tool" review-signatures final-request.json trust.json
~~~

The CLI signing request contains the approval operation, ticket, pin, inner package, original and fresh text, optional companions and optional receipt. Pass trust separately. The generic inline approval job includes trust for verification only. No signing keys are accepted by the browser, MCP, REST or JSON operation.

### RC.25 · Release checks

See **RELEASE-CHECKS.md** for test coverage, scope and limitations. **dependencies.json** lists locked Rust packages and their declared licenses. **SHA256SUMS** covers the extracted files. Treat the archive and standalone app as release candidates. A real, aligned VE comparison and independent security assessment remain outstanding before a production claim.

### RC.13 · Drift and rollback protection

The builder requires passing combined checks, a nonempty modeled change, a complete dependency map and a replayed rollback. Blocking risk prevents packaging. A package carrying REVIEW is for human assessment. Reuse requires the original baseline and network companion. Supply a fresh companion whenever one was used. The release, manifest, target, test cases and rollback are bound to the package. Use the exact original input text processed by the engine, including line endings.

The simulator reproduces the proposal against the original export. It computes object-level fingerprints for the original, proposed and observed models. The comparison considers the selected dependency graph in both directions from changed objects and includes objects touched by intermediate commands. A protected conflict, an observed version change, a conflicting target override, or an inverse that cannot restore the expected state blocks reuse. A missing TMOS header limits release verification. For unrelated drift, review and repackage against a new baseline. The preflight also checks whether a complete-file replacement would remove unrelated additions. The post-change check preserves unrelated objects while testing rollback. Up to 200 differences are displayed. The model ignores comments and selected formatting. Native defaults, unmodeled references and normalized appliance exports can cause differences. No files are modified.

### RC.14 and RC.15 · Releases and rule analysis

**TMOS versions** accepts up to eight comma-separated numeric releases. Audit a baseline, add a TMSH proposal, or choose **Use configuration** to copy the configuration tab's inputs. For file-mode proposals use the JSON job. Compare finding codes across all targets. A distinct code is absent from at least one other release. Whole-object coverage, static review advisories and the rollback requirement still apply. The view includes up to 60 findings per release and derives its code sets from the first 500 retained findings.

New checks cover selected pool settings (service-down-action, min-active-members, slow-ramp-time and reselect-tries), member priority groups and ratios, monitor cadence and selected HTTP command release thresholds. Static iRule checks identify repeated response commands, collection or header operations after a response, repeated collection within a block and selected indirect Tcl constructs. The policy analyzer checks explicit first-match ordinals, earlier catch-all rules, simple literal HTTP path equality or prefix overlap, and multiple forwarding decisions. It does not execute Tcl, infer arbitrary branch conditions or compile policies. Unsupported constructs remain review items. Use examples/versions.conf for an intentionally problematic sample.

### RC.16 · HA and synchronization evidence

**HA & sync** reads a local and optional peer configuration, each with an optional companion. Include the CM declarations from each device. The check looks for a unique self-device, duplicate sync IPs, missing group references, multiple failover memberships, sync-only groups, preferred order and floating resource assignments. It compares selected LTM and ASM declarations, traffic and device groups and explicitly floating self IPs. Device-local definitions are excluded where identified. Inspect the first 200 object differences to distinguish real edits from local settings or list order. A missing peer yields REVIEW. MATCHING_SELECTION describes only these modeled declarations. Live ConfigSync state, device trust, active ownership, availability, health scores and failover behavior remain unknown.

### RC.17 · CLI, CI, REST and MCP

From the extracted folder on x86-64 Linux or WSL, run the bundled static binary. Run one example per command. The HA, compatibility and parity fixtures intentionally return REVIEW (exit 2).

~~~sh
chmod +x bin/linux-x86_64/bigip-offline scripts/ci-review.sh
tool=./bin/linux-x86_64/bigip-offline
"$tool" review examples/jobs/verify.json
"$tool" review examples/jobs/package.json > plan-envelope.json
"$tool" review examples/jobs/compatibility.json
"$tool" review examples/jobs/ha.json
"$tool" review examples/jobs/parity.json
scripts/ci-review.sh transaction examples/risk.conf examples/risk.tmsh \
    --rollback examples/risk-rollback.tmsh --suite examples/risk.csv
~~~

The CI wrapper uses the change decision exit codes and accepts the same arguments as the underlying verification command. An approval pipeline should retain the exact tested inverse, pin and decision evidence and explicitly require verified rollback. Use umask 077 before redirecting output in the calling shell. No command deploys the proposal.

Use **review -** to supply a job on stdin. All inputs are inline UTF-8 text, except booleans, the fail_before integer, the package, trust, receipt, manifest and report objects and the cases array. The JSON document limit is 32 MiB. The inner package limit is 16 MiB. Duplicate keys and unexpected top-level arguments are rejected. Local file paths are never opened by the JSON operations. Each operation uses the same Rust engine in the browser, CLI and transports.

| Operation | Required arguments | Optional arguments |
|---|---|---|
| verify | base, mode, change for proposals | network, target, strict, rollback, flow or suite |
| package | base, mode, change | network, target, strict, rollback, flow or suite |
| preflight, postchange | base, current, package, pin | network, current_network |
| compatibility | base, targets as a comma-separated string | mode, change, network, strict, rollback, flow or suite |
| ha | base | peer, network, peer_network |
| parity | cases array | See RC.18 |
| playback | manifest and report JSON objects | Offline replay only |
| recovery | base, change, execution (atomic or sequential) | fail_before, network, strict, target |
| resilience | base, flow (JSON text) | network, down |
| approval | base, current, ticket, pin, package, trust | receipt, network, current_network |

For preflight and postchange, pass the inner **package** object from the CLI envelope or saved browser package. Retrieve the **pin** independently. The CLI envelope includes the pin to allow initial storage. Recomputing a pin from an untrusted package defeats the check. This example uses the original and fresh text inline.

~~~json
{
  "operation": "preflight",
  "base": "original configuration text",
  "current": "fresh export text",
  "package": {},
  "pin": "replace with the value from the trusted change record"
}
~~~

#### Local REST interface

Start explicitly with **bigip-offline serve 8787** after setting **BIGIP_OFFLINE_TOKEN** to a random secret of 32–256 visible ASCII characters in the process environment. The listener accepts HTTP/1.1 on 127.0.0.1 only. Use that literal Host with port, a bearer token and application/json with Content-Length. No browser Origin, CORS, chunked transfer, persistent connections or device operations are supported. This is a single-request-at-a-time local integration, with no TLS termination. Do not expose it through a public proxy. Stop it with Ctrl+C.

- GET /healthz returns the engine version.
- POST /v1/verify, /v1/package, /v1/preflight, /v1/postchange, /v1/compatibility, /v1/ha, /v1/recovery, /v1/resilience, /v1/approval, /v1/playback and /v1/parity take the job arguments **without** the operation field. The URL supplies it.
- Read the JSON status and decision. A completed verification with failures can still return HTTP 200. Invalid requests return 4xx.

~~~python
import json, os, urllib.request
job = json.load(open("examples/jobs/verify.json"))
url = "http://127.0.0.1:8787/v1/" + job.pop("operation")
headers = {"Content-Type": "application/json",
           "Authorization": "Bearer " + os.environ["BIGIP_OFFLINE_TOKEN"]}
request = urllib.request.Request(url, json.dumps(job).encode(), headers)
with urllib.request.urlopen(request, timeout=90) as response:
    print(json.load(response)["rollback_gate"])
~~~

#### MCP over standard input and output

Point a local MCP client to an absolute executable path. Replace the example location with the extraction path. The server implements initialization, ping, tools/list and tools/call using newline-delimited JSON-RPC, targeting protocol 2025-11-25. It accepts 2025-06-18 and 2025-03-26 initialization requests. The eleven tool names are the operation names prefixed with **bigip_**. Arguments omit operation. Responses include structuredContent. Large responses use short text summaries and results over 4 MiB require the CLI. The server never reads a model-supplied filesystem path or opens SSH. An external model client may transmit whatever it receives. Use an approved local client for confidential configurations.

~~~json
{"mcpServers":{"bigip-offline":{"command":"/opt/bigip-offline/bin/linux-x86_64/bigip-offline","args":["mcp"]}}}
~~~

### RC.18 · Native parity and accuracy measurement

**No live-device accuracy estimate ships with this release.** The included cases are synthetic fixtures for testing the scoring logic. They never contribute to device results. A missing denominator appears as null or Unmeasured. Native comparison accepts selected merge fragments and allowlisted TMSH transactions through the optional CLI. It never sends the baseline, suite or rollback to the appliance. A native pass cannot override a local rollback failure.

1. On a trusted, isolated VE, independently ensure the running configuration, network companion and release correspond to the original exports. Only when authorized, use the documented **compare-on-trusted-device** command with the explicit send flag, pinned SSH trust and a numeric target. Save its JSON output. The new observation field records the reported result and local input fingerprints. The target and baseline alignment are operator assertions.
2. Create a local manifest like the example below. Use a separate case ID for each pair. Set alignment_confirmed to true only after checking the baseline, companion, candidate and exact release. Include a network filename if one was supplied. Paths are relative to the manifest directory.
3. Run **python3 scripts/paired-cases.py manifest.json new-job.json**. This helper reads local files and refuses to overwrite an existing output. For the browser, use a new output name and add **--browser** to produce the array accepted by **Native parity**.
4. Run **bigip-offline review new-job.json** or load the array in the browser. Keep the paired files protected. Only the metric output omits the raw configurations.

~~~json
[{"id":"pool-01","base":"bigip.conf","change":"change.conf","target":"17.5.1.6","report":"comparison.json","alignment_confirmed":false}]
~~~

The engine re-evaluates the **forward proposal** for each case, separately from the rollback gate. Per release, it counts agreements, false passes (local pass and recognized native rejection), false rejections, reviews, exclusions and matching rejection message IDs. The 17 recognized rejection IDs and their categories are listed in src/messages.rs. An unclassified nonzero return is inconclusive. Unconfirmed alignment, mismatched fingerprints, input errors and repeated pairs are excluded. A batch accepts 1–200 cases with unique IDs. Source labels and alignment assertions are supplied by the operator. Records are not authenticated by the offline scorer.

Agreement divides matching decisions by decisive pairs. Decision coverage divides decisive pairs by decisive pairs plus local reviews. False-pass rate divides false passes by decided native rejections. Report all denominators. A disagreement yields FAIL, and excluded cases, reviews or a fixture-only report yield REVIEW. These metrics cannot establish conformance outside the tested cases. No live SSH, production configuration or native MCPD run was used for the bundled tests.

### RC.18 reference material

- [F5 LTM pool reference](https://clouddocs.f5.com/cli/tmsh-reference/v16/modules/ltm/ltm_pool.html) and [HTTP monitor reference](https://clouddocs.f5.com/cli/tmsh-reference/latest/modules/ltm/ltm_monitor_http.html)
- [F5 HTTP::has_responded](https://clouddocs.f5.com/api/irules/HTTP__has_responded.html), [HTTP::uri](https://clouddocs.f5.com/api/irules/HTTP__uri.html), [HTTP::query](https://clouddocs.f5.com/api/irules/HTTP__query.html), [HTTP::respond](https://clouddocs.f5.com/api/irules/HTTP__respond.html) and [HTTP::collect](https://clouddocs.f5.com/api/irules/HTTP__collect.html)
- [F5 device groups](https://clouddocs.f5.com/cli/tmsh-reference/v15/modules/cm/cm_device-group.html) and [traffic groups](https://clouddocs.f5.com/cli/tmsh-reference/v16/modules/cm/cm_traffic-group.html)
- [MCP lifecycle](https://modelcontextprotocol.io/specification/2025-11-25/basic/lifecycle) and [tool protocol](https://modelcontextprotocol.io/specification/2025-11-25/server/tools)

## Required rollback and risk assessment

**Rollback is mandatory for every net change.** This applies to TMSH transactions, merge fragments and complete revised files in the browser and CLI. There is no bypass switch. Inventory and baseline audits have no proposed changes. The standalone certificate, policy and iRule inspectors and optional native syntax checks do not establish rollback readiness.

Open **BIG-IP-Offline-RC26.html** from disk. Choose **Redundancy & rollback** and click **Try example**. The two commands remove orders-b from the orders pool and change the monitor. Both virtual servers still reach their expected pool. Both test requests return to their original modeled paths during rollback. The score is 60 because two applications share the pool and its configured backend count drops from two addresses to one. The change needs human review even though its rollback works.

1. Remove the second line from the rollback editor and run **Verify transaction** again. Restoring only the monitor leaves a member missing. The change is blocked even though the generated alternative would work.
2. Restore that line or choose the generated plan by clearing **Use my rollback commands instead of the generated plan**. Rerun verification. Selection always chooses a plan to verify. It never disables rollback.
3. For your own files, load bigip.conf, add an optional network companion, enter the changes and choose a plan. A generated inverse is the default. Supply your own TMSH commands when needed. If neither approach can prove restoration, the change cannot pass.
4. Open **View change report**. Enter the change ID, owner and reviewer if useful. Export the review as JSON or save a printable HTML file. Open that file locally and print to paper or PDF. The optional fields appear in those two exports. Editing verification inputs clears the review. Save any needed report first.

### Mandatory replay and verdicts

The engine validates the forward proposal and runs the selected reverse commands against a separate copy of the proposed configuration. A verified rollback must complete without error, cancellation or review findings and restore every modeled object and field. The original configuration files stay untouched. The in-memory transaction journal is an additional check. A successful journal undo alone cannot satisfy this requirement.

| Rollback gate | Consequence |
|---|---|
| VERIFIED | The selected replay passed and matched the parsed baseline. Other findings can still prevent a pass. |
| BLOCKED | The selected plan could not be proved. An otherwise passing change becomes FAIL with ROLLBACK_REQUIRED. Existing review or input errors remain non-passing. The change report blocks approval. |
| NOT_RUN | Staging stopped or was cancelled. No partial proposal receives a score. A parse error can prevent report creation altogether. |
| NO_CHANGE | No modeled differences remain and no reverse script was supplied. A supplied script must still pass if present. |

A supplied script takes precedence. An invalid, incomplete, cancelled or validate-only reverse batch cannot be replaced silently by a generated one. A missing explicit value in the baseline may make it impossible to recreate the original model, even with a reasonable device default. This release deliberately blocks such proposals. Strict mode adds coverage checks to the rollback validation.

Use **rollback_gate** for enforcement, **forward_status** for the original configuration checks and **status** for combined verification. The **change_report** adds a separate change-control recommendation. No recommendation approves, applies or sends a change. If a live change is eventually scheduled, independently verify current device configuration, operational health, HA state, backups and device-specific recovery procedures.

### CLI examples

From the extracted folder on x86-64 Linux or WSL, run these examples. All use the local Rust binary.

~~~sh
chmod +x bin/linux-x86_64/bigip-offline
tool=./bin/linux-x86_64/bigip-offline

# Automatic inverse, replay and new-file export
"$tool" transaction examples/risk.conf examples/risk.tmsh \
  --suite examples/risk.csv --write-rollback tested-rollback.tmsh > verification.json

# Review evidence for a valid but high-risk change, expected exit 2
"$tool" transaction examples/risk.conf examples/risk.tmsh \
  --rollback examples/risk-rollback.tmsh --suite examples/risk.csv \
  --change-report > review.json

# Incomplete manual rollback, expected exit 1
"$tool" transaction examples/risk.conf examples/risk.tmsh \
  --rollback examples/risk-incomplete.tmsh > blocked.json

# Merge mode uses the same mandatory replay
"$tool" merge examples/bigip.conf examples/change.conf \
  --write-rollback merge-rollback.tmsh > merge.json
~~~

Without **--change-report**, exit codes follow the combined verification status. With **--change-report**, the CLI emits just the review evidence and signals the **decision**. BLOCK exits 1, REVIEW exits 2, READY_FOR_REVIEW and NO_CHANGE exit 0. Input errors exit 3. A successful technical check can still have a high-risk recommendation. In a pipeline, require a complete review record and a VERIFIED rollback for net changes. Keep the human decision separate.

### How policy v1 scores risk

These weights are project defaults for review priority. They have no statistical calibration or appliance certification. The engine adds the factors below, takes only the highest indicator in each row, and caps the total at 100. Bands are low 0–19, moderate 20–39, high 40–74 and critical 75–100.

| Factor | Points |
|---|---|
| Rollback | 80 for missing proof on a changed proposal or an unsuccessful selected replay |
| Verification | 80 for failed forward checks or suite assertions, 20 for an unresolved review |
| Listener changes | 80 for removal or disabling of an active virtual, 50 for losing its default pool, 45 for altered matching scope, 20 for another deletion, 15 for switching pools |
| Pool capacity | 80 for no configured enabled address, 50 for dropping from multiple to one, 40 for unresolved entries, 25 for a single address, 15 for other reductions |
| Tested path loss | 80 when a tested route stops reaching a pool, including an intentional rejection |
| Application impact | 40 for unavailable mapping, 20 for five or more groups, 10 for two through four groups |
| Request evidence | 10 for any impacted virtual with no matching test request |
| Coverage | 15 for gaps in the modeled scope |

Any 80-point factor, failed verification, input error or incomplete rollback proof blocks the recommendation. A verification review, 20 or more points, missing request coverage or modeled coverage gaps require review for a net change. A critical total can arise from several smaller indicators. Check the decision and its reasons alongside the score.

Capacity checks walk proposed local dependencies of changed objects and impacted virtual servers. Counts use distinct resolved IP address and route-domain pairs. Multiple ports on one address contribute once. Administratively disabled members and nodes are excluded. Unresolved entries are shown separately. Different addresses can share hardware or failure domains. Runtime health, DNS resolution, active priority groups, failover, persistence and physical redundancy are outside this model. A matched request only establishes that the virtual appeared in a tested trace.

Evidence lists show up to 100 entries per category, with highest-risk indicators first for pool and change lists. Finding code counts use the findings retained in the full report. The abbreviated export excludes configuration bodies, command text and request details. It contains names, operational relationships and SHA-256 fingerprints of the baseline, proposal, optional network file and selected rollback as processed. Browser text decoding and newline normalization may change hashes relative to raw files. These fingerprints help match inputs and do not authenticate an approver. Store exports securely.

## Application dependency map

Open **BIG-IP-Offline-RC26.html** from disk in a browser with WebAssembly and Web Workers. Choose **Shared node impact** and click **Try example**. The transaction reduces the connection limit on core01 from 2,000 to 800 and moves accounts to a private pool. The example includes a separate rollback script.

1. In **Application dependency map**, select core01. **Before** shows two pools and three virtual servers. The shop and shop-api virtuals have the same application service. Accounts counts as its own application.
2. Select **Proposed**. Two shop virtuals still use core01. The old accounts pool still references the node, but accounts has moved. **Before only** preserves its previous path for review. The status virtual stays outside this change.
3. Select a pool, then **Depends on** to inspect its dependencies or **Used by** to find its consumers. **Back** returns to the previous selection. The diagram shows up to three levels at once. Each level pages through five objects at a time. Follow a node to explore deeper links.
4. Switch from **Changes** to **Shared objects**, **Applications** or **All objects** and search by name. **Export map** saves the entire map, including objects outside the current view. Treat exported names and relationships as sensitive.
5. For your own review, load bigip.conf and optionally bigip_base.conf. Expand the map to explore the baseline. Paste multiple commands in transaction mode and choose **Verify transaction** to compare the fully staged configuration. You can also merge a fragment or compare a complete replacement. Editing the inputs clears the previous comparison.

### Read the impact counts

| Measure | Meaning |
|---|---|
| Application | Virtuals with the same valid, absolute app-service path form one group. A virtual without an unambiguous path gets its own fully qualified label. Service ownership is inferred from metadata. Strict mode can still flag that field for review. |
| Shared object | Two or more distinct virtuals reach this object by modeled references in the same snapshot. Sharing across applications requires two or more distinct groups. |
| Affected | The union of consumers before and after each net change. A consumer appears only once in the total even if several edits reach it. Changing application ownership can include both groups. |
| Direct and indirect | A directly affected virtual has its own net edit. An indirectly affected virtual reaches another changed object through references. Direct edits take precedence in the totals. |
| Paths | The map shows a shortest modeled path per reachable virtual for each snapshot. Repeated paths and cycles count once. A very long trail abbreviates the middle in the browser. |

The map describes potential configuration impact. It cannot predict an outage or discover every application. Built-ins without local definitions, implicit objects, dynamic iRule behavior, unsupported references and missing files can leave gaps. Use strict mode to review coverage and a traffic regression suite to test specific modeled requests. Suite application labels are supplied by the request data and can differ from the groups on the map. Rollback verification runs independently of the before and proposed views. No live traffic or device access is used for mapping.

### CLI and report format

From the extracted package on x86-64 Linux or WSL, run the following commands.

~~~sh
chmod +x bin/linux-x86_64/bigip-offline
tool=./bin/linux-x86_64/bigip-offline
"$tool" inventory examples/map.conf > inventory.json
"$tool" transaction examples/map.conf examples/map.tmsh \
    --rollback examples/map-rollback.tmsh > change-review.json
~~~

The full JSON report includes a **dependency_map** field. **Export map** in the browser saves that field alone. IDs are zero-based indexes local to one report. Use the names when comparing independent reports.

- **objects** and **applications** are the name tables shared between snapshots.
- **before** and **after** contain a dependencies array indexed by object ID. An entry lists dependency IDs, an empty array marks a present object without local dependencies, and null means absent. The owners table maps each virtual object ID to its application ID. The shared list gives consumer counts by object. External links count references outside the supplied objects, including defaults.
- **changes** lists each net object edit, its union counts and the virtual and application IDs for each side. The example_path runs from the edited object toward a consumer. Use the full dependencies arrays for additional paths. The top-level affected_virtuals and affected_applications arrays are deduplicated.
- **BASELINE** applies to inventory or audit. **COMPARED** means both snapshots were analyzed. Always check the overall verification verdict. A failed candidate can still have a diagnostic graph. Stopped and cancelled transactions return **NOT_RUN**. Parse failures can prevent creation of a graph entirely.
- **LIMIT** omits the map and supplies a reason when the union exceeds 100,000 objects or a snapshot exceeds 300,000 local links, 250,000 changed-object and virtual pairs, or 8 million traversal steps including example paths. Check this field independently of the configuration verdict. Missing counts mean unknown impact.

## Regression suite walkthrough

Open **BIG-IP-Offline-RC26.html** from disk in a desktop browser. Choose **Traffic regression** and click **Try example**. This example deliberately fails. Two commands attach a checkout policy and move the status listener from port 80 to 8080. The configuration checks pass, but a client still using port 80 loses its path.

| Case | Result | What happened |
|---|---|---|
| health | FAIL | The status endpoint on port 80 has no matching listener after the change. |
| receipt | REVIEW | The new rule switches the request to the payments pool without an expected pool. |
| cart | PASS | The new payments pool matches the declared expectation. |
| home | PASS | The store homepage stays on the expected web pool. |
| browse | PASS | The catalog request follows its original route. |

The sample affects two of three applications. Its manual rollback restores all five modeled paths. To see a passing suite, remove the second forward command so the status endpoint stays on port 80. Add `/Common/payments` after the final comma in the receipt row if that switch is intended. Run **Verify transaction** again with strict mode off. Keep the supplied rollback for this exercise. Its port restoration is redundant after that edit.

### Run your own suite

1. Load the baseline and optional network companion. Choose merge, complete revised file or TMSH transaction. Add your proposed changes and use a generated or supplied rollback.
2. Check **Run a regression suite**. Load a local CSV or JSON file, paste requests, or download either example from the form. Suite and single-flow modes are mutually exclusive.
3. Click the verification button. **Audit baseline** tests the original configuration alone. Expectations apply to the proposed side for changes and to the original side for audit.
4. Filter by result or application, or search for a case ID, hostname, URI path, destination, virtual or pool. Expand a case to compare the modeled decisions, up to three member endpoints, SNAT mode, warnings and rollback differences. **Export report** saves all cases in JSON regardless of the filters.

### CLI and automation

Run from the extracted package root on x86-64 Linux or WSL. The first command below that executes the tool intentionally returns exit code 1.

~~~sh
chmod +x bin/linux-x86_64/bigip-offline
tool=./bin/linux-x86_64/bigip-offline
"$tool" transaction examples/regression.conf examples/regression.tmsh \
    --rollback examples/regression-rollback.tmsh \
    --suite examples/requests.csv > regression-report.json
"$tool" audit examples/regression.conf --suite examples/requests.json
~~~

Both formats work with `--suite` on audit, merge, compare and transaction. The suite is parsed once. The simulator builds the original and staged configurations once and looks up candidate listeners for each request. Network masks, address lists and other complex listeners remain subject to the single-request matching checks. The selected rollback is evaluated on a separate copy. The suite runs locally and is unavailable to trusted-device commands.

For automation, use the overall status and process exit code. PASS exits 0, FAIL exits 1, REVIEW exits 2 and ERROR exits 3. An otherwise valid configuration can fail the suite. Passing request paths cannot clear strict-mode, configuration or rollback findings. Saving a verified rollback file requires a passing combined verdict. Request comparison uses the same limited model as **Trace a traffic flow**.

### Suite format

The limit is 5,000 requests and 8 MiB of UTF-8 per suite. CSV uses a header, comma separators, optional double quotes and doubled quotes for embedded quotation marks. JSON uses an array of flat objects. Header and key names are case-sensitive. Omit optional fields or use empty strings. Invalid records, unknown columns, duplicate IDs, invalid expectation combinations and duplicate JSON keys reject the suite before simulation. Record numbers start at 1 for JSON objects and 2 for CSV data after the header. A JSON syntax error uses the source line number.

| Field | Meaning |
|---|---|
| source, destination | Required IP literals in one family and route domain. Append the same %N suffix to both for a nonzero domain. |
| port, protocol | Required destination port from 1 through 65535, numeric in JSON. Use tcp, udp or sctp. |
| method | Optional on TCP. Use GET, POST, HEAD, OPTIONS, PUT, PATCH, DELETE, QATEST or REPORT. Omit the JSON key for an unspecified method. A method check cannot establish traffic delivery. |
| hostname, uri, vlan | Optional TCP hostname and request target. The optional ingress VLAN takes an absolute path for any protocol. |
| id | Optional unique case label up to 128 bytes. Defaults to case-1, case-2 and so on. |
| application | Optional grouping label up to 256 bytes. Defaults to lowercase hostname, then destination, route domain, protocol and port. |
| expected_pool, expected_virtual | Optional absolute object paths, matched exactly. A pool switch needs an explicit expected_pool to be accepted automatically. |
| expected_outcome | Optional POOL, NO_MATCH, REJECT, DISABLED, EMPTY_POOL, NO_CANDIDATES or NO_POOL. Use an explicit outcome for an intentional rejection or removal. |

### Reading regression results

- **FAIL** covers loss of a previously modeled pool route without an explicit matching outcome, an unmet assertion or a different modeled path after rollback. An intentionally changed port needs new requests for the new endpoint as well as tests for the old one.
- **REVIEW** covers uncertain routing, an unplanned pool switch, a missing route without a matching assertion, an uncertain rollback or a changed trace without assertions. An iRule, unsupported policy or ambiguous listener can prevent a definitive result.
- **PASS** means supplied assertions matched or a comparable path remained unchanged. Assertions check only the fields you specify. Inspect changed_fields even when the expected pool matched. The simulator does not choose a live backend or confirm that traffic succeeds.
- **NOT_RUN** means the proposed batch failed or was cancelled. No partial candidate is tested. Per-case rollback shows NOT_RUN if no inverse was needed or the rollback could not be traced. Automatic in-memory undo is independent of your rollback script.
- **suite.verification_status** preserves the prior verification verdict. **suite.summary**, **suite.applications** and **suite.cases** hold counts and per-request results. Affected applications have at least one changed, failed or review case. Counts can overlap. For example, a planned pool switch counts as changed and can pass. The pool_changes count includes transitions to or from an absent pool. The unexpected_pools count identifies the UNEXPECTED_POOL category. The result column describes the forward decision and rollback has its own comparison.
- Exports omit query values from the request summary. IDs, application labels, hostnames, paths, addresses, object names and the underlying verification report may contain sensitive information. Use synthetic requests and protect the resulting files.

## Single-request simulation


Open **BIG-IP-Offline-RC26.html** locally in a desktop browser. Choose **Checkout traffic flow** and click **Try example**. The request for `shop.example.invalid/checkout/cart` reaches the store virtual on TCP port 80. The staged command attaches a policy. The report compares the original pool `/Common/web` with the proposed pool `/Common/payments` and its two configured member endpoints. The supplied rollback detaches the policy. The report checks the restored path and the full model separately.

Try changing the URI to `/products` and verify again. The new policy remains attached, but its path condition no longer matches. Both sides use the web pool. Expand **Listener and policy decisions** to see how the host and path tests differed. Change the port to 81 to see a missing listener.

### Run a request against your files

1. Load **bigip.conf** and, if needed, **bigip_base.conf**. Turn on **Trace a traffic flow**.
2. Enter a source IP, destination IP, destination port and protocol. Add HTTP fields for a policy that depends on them. Supply an ingress VLAN when listener filters require one.
3. Choose **Audit baseline** for a single trace. For a comparison, paste a merge fragment, load a complete revised file, or paste a TMSH transaction and click the verify button. Add rollback commands to trace the state they produce.
4. Inspect the before and proposed columns, any warnings, and the reason for each decision. Export JSON to retain the result. Editing any request field clears outdated results.

The Linux and WSL CLI uses the same Rust implementation. From the extracted ZIP, run the following commands.

~~~sh
chmod +x bin/linux-x86_64/bigip-offline
tool=./bin/linux-x86_64/bigip-offline
"$tool" audit examples/flow.conf --flow examples/request.json
"$tool" transaction examples/flow.conf examples/flow.tmsh \
    --rollback examples/flow-rollback.tmsh --flow examples/request.json
~~~

The audit includes an LTM policy and therefore returns REVIEW for incomplete policy coverage. The supplied transaction returns PASS in standard mode. Add `--strict` to see the coverage review. The same `--flow` option works with merge and compare. It is unavailable on trusted-device operations. Requests are never sent to an appliance or application.

~~~json
{
  "source": "203.0.113.25",
  "destination": "198.51.100.10",
  "port": 80,
  "protocol": "tcp",
  "hostname": "shop.example.invalid",
  "uri": "/checkout/cart"
}
~~~

Supply one JSON object up to 16 KiB. The first four keys are required. Use specific IP addresses in the same family and numeric route domain. Append `%8` to both IPs for domain 8. The default is 0. The integer destination port must be 1–65535. Protocol accepts tcp, udp and sctp. Optional `vlan` takes a full path such as `/Common/frontend`. Optional TCP fields `hostname` and `uri` take a DNS hostname without a port and a slash-prefixed request target up to 4096 bytes. These fields describe an HTTP request available to the policy engine. They do not trigger DNS, TLS or an HTTP request. Missing inputs required by a rule lead to uncertainty.

For [a two-site DNS scenario](../RC91-FAILOVER.md), use a single UDP or TCP flow on port 53 and add `dns_query` with the literal Wide IP name and assumed health keyed by the two full pool member names. A missing or unknown state leaves the choice unresolved. This optional diagnostic is unavailable in bulk suites. It cannot predict live monitor state, cached answers, reachability or a successful request.

For [HTTP method policies](../RC91-METHODS.md), add `"method":"POST"` to the flow request. Run it again with GET and compare the matched rule and pool. Leave the field out to see whether the selected rule needs it. The simulator does not assume GET. A configured WAF action cannot establish enforcement. An unsupported method value or an explicit empty method in JSON is an input error.

Use synthetic inputs. Reports include IPs, method when supplied, hostname, URI path, VLAN and configuration names. URI query values are used locally when matching the full target and omitted from the request summary. Paths and configuration identifiers may still contain sensitive text. Protect exported reports and original request files.

### Interpreting a trace

| JSON field | Meaning |
|---|---|
| flow.before, flow.after | Separate traces of the baseline and the final proposed model. A failed or cancelled forward batch has no proposed trace. A valid batch with an invalid rollback can still show a proposed path. |
| flow.status | BASELINE for audit, NOT_RUN for a skipped comparison, INDETERMINATE for uncertain decisions, or CHANGED and UNCHANGED for differences in modeled stages. |
| flow.changed_fields, flow.pool_changed | A policy or profile attachment can change while the selected pool stays the same. Check the outcome and warnings before interpreting a pool name. |
| flow.review | Flags uncertainty or a rejected or unmatched request on the proposed side, or baseline for an audit. This raises an otherwise passing verdict to REVIEW, with the original configuration verdict in configuration_status. Review may be expected for a deliberate rejection. |
| flow.rollback | When the selected rollback commands can be evaluated, the report compares their modeled path with the original. A matching path alone cannot prove complete rollback. Check manual_rollback.matches_baseline and rollback.matches_baseline as well. |

### Modeling boundaries

- The simulator models one new connection. It filters listeners by IP family, explicit route domain, protocol, source and destination prefixes, VLAN scope and service. It ranks by longest destination prefix, longest source prefix, then exact port. An unresolved overlapping listener or tie produces an ambiguous result. The simulator never picks a winner alphabetically. It supports contiguous masks and selected literal virtual addresses. Complex address lists, inherited route domains, VLAN groups and runtime fallback may require review.
- A single explicit first-match LTM policy can select a literal pool using ordered request rules. Supported conditions include HTTP host, full URI and path, with equals, starts-with, ends-with, contains, case options, negation and literal value lists. Conditions within a rule must all match. Path comparisons exclude the query. Unsupported actions, ambiguous order, draft status, multiple attached policies or missing inputs can prevent selection. This is a narrow request interpreter. No Tcl, URI normalization, redirects or application code run.
- Attached iRules can change the displayed static path. They produce uncertainty. The trace shows configured member candidates, administrative disables, destination address and port translation, virtual SNAT settings, persistence attachments and selected load-balancing configuration. It cannot choose a live member, establish monitor health, predict persistence records, allocate an automap address, evaluate firewall or WAF decisions, negotiate TLS or guarantee delivery. Forwarding and switching need runtime tables.
- Each trace shows up to eight tied and eight unresolved listener names, 64 policy decisions, 64 entries per modeled attachment list and 128 pool members. The policy interpreter limits processing to 512 rules, 32 conditions per evaluated rule and 4096 value comparisons. Incomplete data or unsupported syntax can cause missed or extra findings. The optional VE workflow verifies merge syntax against a trusted system separately and cannot replay a request.

## SNAT and persistence example


Open **BIG-IP-Offline-RC26.html** from disk in a desktop browser. Select **SNAT & persistence** and click **Try example**. The sample creates a SNAT pool and a source address persistence profile, then changes the shop virtual server. Expand **Review commands** to see the inverse that was replayed locally. The example explicitly sets the baseline to `persist none` so the generator can restore it.

Turn on **Strict mode** and run the same transaction again. Standard mode returns PASS. Strict mode returns REVIEW because the shop virtual uses an iRule. Expand the coverage details to see **IRULE_STATIC** and the original line. The automatic rollback still restores the modeled baseline. The unrelated global settings remain visible in baseline coverage.

For your own change, load **bigip.conf** and optionally **bigip_base.conf**. Select **TMSH transaction**, paste the commands and choose a generated or supplied rollback. Choose **Verify transaction**. Everything in this workflow stays on your machine. The optional SSH comparison is a separate CLI workflow for merge fragments.

~~~sh
tool=./bin/linux-x86_64/bigip-offline
"$tool" inventory examples/bigip.conf
"$tool" transaction examples/bigip.conf examples/traffic.tmsh
"$tool" transaction examples/bigip.conf examples/traffic.tmsh --strict
"$tool" transaction examples/bigip.conf examples/switch.tmsh --rollback examples/rollback.tmsh --strict
~~~

### Reading coverage

| Report field | Meaning |
|---|---|
| coverage.in_scope | Distinct local objects counted once. Inventory and audit cover the supplied files. A change includes touched objects, known consumers and their dependencies in the original and proposed graphs. A comparison uses differences. |
| coverage.clear | Objects without a known coverage gap or object finding under the implemented checks. Removed objects use the original declaration. Other objects use their resulting declaration. |
| coverage.percent | 100 × clear ÷ in_scope, rounded down to one decimal. A scope with no objects has a null percentage. |
| coverage.gap_count, indexed_only, by_kind | Counts for all gaps, the subset indexed without a model, and all gaps grouped by object family. |
| coverage.gaps | Up to 500 objects with reason codes and the first known location. Field names give context for that line and can include neighboring settings. The truncated flag identifies a longer list. |
| manual_rollback.coverage | Independent analysis of the supplied undo commands, when replayed. |

In the SNAT example, **6 of 7 objects** clear the checks, or **85.7%**. This measures objects in the modeled scope. It cannot estimate MCPD acceptance, the fraction of all TMOS syntax supported or the chance of a successful deployment. Missing declarations, implicit built-ins, dynamically selected targets and references inside opaque bodies can be absent from the graph. Global findings and input errors can block the verdict independently of the percentage. The baseline panel reflects the file header at load time. Audit again to check an overridden target version.

**Strict mode** is optional. Use `--strict` with audit, merge, compare or transaction. It changes an otherwise passing check with relevant gaps to REVIEW with code STRICT_COVERAGE and exit code 2. FAIL and ERROR keep their severity. Strict transaction mode withholds generated scripts unless the combined verdict passes. Automatic undo still runs on staged state. A supplied rollback can restore the baseline and still require review.

### Additional checks in RC.8

- SNAT pools support flat member lists with add, delete and replace-all-with. Standalone SNAT checks include origin prefixes, VLAN references and the selection of a pool, translation or automap. The simulator checks selected translation addresses, route domains and idle timeouts. It cannot predict port exhaustion or source address selection.
- Cookie and source address persistence checks include parent profiles, selected flags, timeouts, methods, attachment defaults and fallback references. Use `persist replace-all-with { /Common/sticky { default yes } }` or `persist none`. A missing explicit setting in your original file can prevent the simulator from generating a reliable inverse.
- Virtual server checks flag selected combinations of forwarding, destination translation, pools and persistence. Earlier unresolved virtual server references to pools, SNAT pools or persistence profiles can remain visible when a later command overwrites the setting.
- LTM policies receive checks for rule structure, order fields, action and condition entries, selected forwarding targets, ASM associations and draft attachments. Complete condition coverage and published behavior still require review.
- The static iRule checker follows additional literal references including selected data group commands, SSL profiles and pool status or member queries. Use the iRules tab for raw event bodies or merge a named rule stanza. The transaction editor does not execute or edit Tcl bodies. The iRule and LTM policy models always require review in strict scope.

## Other example scenarios

| Scenario | What to verify |
|---|---|
| Listener conflict | A second listener conflicts with the shop virtual. Change the proposed port to 8443 and run again. |
| Inherited SNI defaults | Two client SSL profiles inherit the same default flag. Expand **Effective SSL settings** to see the parent. Append the command below and verify again. |
| HTTP/2 gateway | The example targets 17.5.1.6. Enter 17.5.1.10 under **Target TMOS** and run it again to compare the advisory. A version override changes the model only. |

~~~text
modify ltm profile client-ssl shop-two sni-default false
~~~

### Reading listener, SNI and version findings

A local FAIL identifies a modeled constraint. A REVIEW flags ambiguous scope, limited coverage or a version advisory. F5 reference numbers appear as metadata in the JSON and browser. The simulator never presents them as messages received from an appliance. The optional trusted-device command reports its own observed_message_id separately.

- LISTENER_CONFLICT references F5 message 01070333. The engine groups literal IPv4 and IPv6 destinations by numeric route domain and service, normalizes supported service aliases, and compares source prefixes, protocol and VLAN scope. Identical, fully qualified host listeners with a common VLAN scope can fail. Disjoint sources or explicitly disjoint VLAN scopes separate listeners. Prefix precedence, differing wildcard protocol scope, ambiguous exclusions, non-host masks and unqualified destinations can require review. The engine does not solve arbitrary wildcard port overlaps, traffic matching criteria, VLAN groups or inherited partition route domains. The pair comparison limit is 250,000 per check.
- SNI_MISSING_DEFAULT references F5 message 0107149c. The engine checks client and server SSL profiles separately. It looks for missing or multiple defaults, mixed SNI requirements, repeated literal server names, inherited cipher selection conflicts and one-sided proxy SSL settings. A changed parent can trigger a finding on an unchanged virtual. The browser traces explicitly configured flags to their originating profiles. An unspecified flag is modeled as off. Missing parents, cycles and chains over 64 profiles need review. The JSON summarizes up to 500 distinct attached SSL profiles. The browser shows up to 50.
- VERSION_SNI_GATEWAY references F5 issue 2199469. This advisory requires an explicitly clientside HTTP/2 profile, HTTP on the server side or both sides, and serverssl-use-sni enabled on the virtual. The checker matches an embedded list of affected builds, including 17.5.1.6. The F5 record lists fixes in 17.1.3.6, 17.5.1.10 and 21.1.0. Absence of a finding on an unlisted build does not establish compatibility.
- HTTP and TCP profile objects accept create, modify and delete. Modeled HTTP settings include X-Forwarded-For insertion, redirect rewriting, OneConnect transformations, proxy type and request chunking. TCP checks include idle timeouts, retransmission thresholds, Nagle mode, selected flags and overlapping attachment contexts. The rollback generator can restore supported explicit edits to existing HTTP and TCP profiles. Recreating deleted profiles and restoring implicit defaults can require your own rollback.

### Compare an offline proposal with an isolated VE

Use the profile-bound CLI workflow in [LAB-GUIDE.md](LAB-GUIDE.md). Single-case comparisons require a passing forward check, verified rollback and matching running export. Profile inspection never sends a candidate. A benchmark agreement never authorizes a change.

## Generated rollback and impact analysis

Open **BIG-IP-Offline-RC26.html** locally. Under **Configuration**, select **TMSH + rollback** and click **Try example**. Expand **Review commands** to inspect the generated rollback. **Load into editor** lets you edit and verify a copy. **Save rollback.tmsh** downloads the locally replayed draft when the combined verdict passes. Select **Pool member impact** for an example of an indirect virtual server dependency.

### Three separate checks

1. Automatic undo restores prior object snapshots in memory, including the staged prefix on a command failure.
2. Generated rollback derives a proposed command list from the net differences. It recreates missing dependencies, restores modified fields and deletes newly created objects in dependency order. It reparses the actual text, replays it on a separate copy, rechecks the restored configuration and compares the model with the baseline. A full script appears only after this replay passes.
3. Your rollback runs independently on another copy. A passing generated plan cannot clear a failure in your rollback. You can load the proposed correction into the rollback editor and run a fresh check.

| generated_rollback.status | Interpretation |
|---|---|
| PASS | The rendered commands restored the baseline model on replay. The report includes the command count and script. |
| UNAVAILABLE | The change needs an implicit default, unsupported field or object, or the generated text failed replay. The report gives a reason. |
| NO_CHANGES | The proposed final state matches the baseline. |
| NOT_RUN | Forward verification failed, needed review or was cancelled, or automatic undo failed. |

The generator covers selected changes to virtual servers, pools, nodes, VLANs, SNAT pools, translations, HTTP, TCP and persistence profiles. A newly created standalone SNAT can also be deleted on rollback. It supports explicit routing values, selected flags, monitors, simple member or attachment lists and selected numeric settings. It omits scripts requiring free-text descriptions, complex unmodeled settings or credentials. Adding a field absent from the baseline can make generation unavailable because removing that field may depend on native defaults. If generation fails, a supplied rollback must prove exact restoration before the change can pass.

### Export a rollback on Linux or WSL

~~~sh
tool=./bin/linux-x86_64/bigip-offline
"$tool" transaction examples/bigip.conf examples/switch.tmsh --write-rollback proposed-rollback.tmsh
"$tool" transaction examples/bigip.conf examples/switch.tmsh --rollback proposed-rollback.tmsh
~~~

With --write-rollback the CLI writes the verified selected script to a new path only on a combined PASS. If you supplied a rollback, the output preserves your input text. A missing plan for a net change blocks the change. A no-op with no script returns REVIEW when file export is requested. Existing files are never overwritten. Unix outputs use owner-only permissions. A file creation or write error exits 3.

The saved text is a draft for the exact modeled proposal. The simulator processes it as a single batch. Generated plans contain individual TMSH commands without transaction controls. Supplied plans retain their original text. It does not apply, submit, save or send configuration to an appliance. Check for changes since the snapshot before using a draft. Collection replacements can overwrite concurrent edits. A successful replay cannot establish native ordering, privileges, built-in defaults, live traffic behavior or device acceptance.

### Virtual server impact

The transaction, merge and compare reports include virtual_impact. The simulator walks dependencies from the net changed objects in both snapshots. Direct edits include virtual server creation and deletion. Indirect impact means the virtual references a changed object through a modeled path. A shared pool can affect many virtual servers. The browser shows destinations and default pools and lets you filter by virtual, address, pool or dependency.

The counts cover all reached virtual servers. Reports show up to 2,000 servers and one representative path per snapshot per server. Paths longer than 32 objects are shortened and flagged. A path may have only the virtual itself when it was directly edited. For failed batches, the impact corresponds to whatever was staged before undo. Computed Tcl references, external files and runtime traffic can introduce dependencies outside the model.

## Verify a TMSH transaction and its rollback

1. Load your local bigip.conf. Add the companion bigip_base.conf if the batch uses network objects from that file.
2. Choose **TMSH transaction** under **Proposed changes**. Paste the whole forward batch or load a text file. An optional tmsh prefix is accepted on each line. The app also recognizes common command prefixes when pasted into **Merge fragment**.
3. Automatic undo runs after every batch that staged at least one edit. To test a rollback you plan to use, select **Use my rollback commands instead of the generated plan** and paste the separate reverse batch.
4. Select **Verify transaction**. Check the forward verdict, automatic rollback and your rollback independently. Click a line number to select the command. Expand **Automatic undo** to inspect reverse order. Export JSON for the complete step list.

Try **TMSH + rollback** with **Try example**. The example creates a node and a green pool and switches the shop virtual server from blue to green. Remove the last rollback command and verify again. The report should flag the remaining app02 node, even though the virtual points back to blue. **Failed transaction** shows two staged edits, a duplicate create and a skipped deletion.

### CLI examples

From the extracted package directory on Linux x86-64 or WSL, run these local simulations. The second command intentionally fails with exit code 1.

~~~sh
tool=./bin/linux-x86_64/bigip-offline
"$tool" transaction examples/bigip.conf examples/switch.tmsh --rollback examples/rollback.tmsh
"$tool" transaction examples/bigip.conf examples/fail.tmsh
"$tool" transaction examples/bigip.conf - <<'BATCH'
create ltm pool /Common/green monitor tcp
modify ltm virtual /Common/shop pool /Common/green
BATCH
~~~

For a local CI run, pass your own files and check the process exit code as well as the JSON.

~~~sh
"$tool" transaction bigip.conf change.tmsh --rollback rollback.tmsh --network bigip_base.conf --target 17.5.1.6 > result.json
~~~

### How to interpret the report

| JSON field | Meaning |
|---|---|
| forward_status and steps | Each edit is checked against earlier edits. The first staging failure stops the batch. Later commands are marked SKIPPED. Final dependency checks can still fail after all commands were staged. |
| changes and result_objects | Net differences and modeled object count at the end of staging, including a partial prefix on failure. No staged change is written. |
| rollback | Automatic undo replays saved prior objects in reverse and compares the result with the original parsed model. NOT_RUN means no edits reached the journal. |
| manual_rollback | The supplied commands run on a separate copy of the proposed state. FAIL includes errors or objects still different, listed in residual_objects. Forward failure or cancellation skips this check. |
| status | Combined verdict. A successful automatic undo cannot override a forward failure, an incorrect custom rollback or a review finding. |
| applied and native_verified | Both are false for transaction simulations. |

The comparison includes object identity, parsed field values and nested token order. It ignores comments, source locations and ordering of top-level fields. A missing field and an explicitly specified default can differ. Reordering members can also leave a difference. Automatic rollback tests the in-memory undo mechanism. Your own rollback test separately checks whether the supplied commands recover the modeled configuration. Neither verifies runtime traffic, connection state, persistence records, external files or HA synchronization.

### Command coverage

- A bare batch represents one transaction. Explicit create /cli transaction, list /cli transaction and submit /cli transaction with optional validate-only are recognized. Delete /cli transaction cancels the batch and produces a non-passing result. Nested transactions, multiple submissions, unfinished wrappers and commands after a control that closes a transaction are rejected.
- Separate commands with new lines or top-level semicolons. Braced lists can span lines. The parser handles double-quoted values, comments, line continuations and a single outer tmsh -c wrapper with a single-quoted batch. It does not interpret arbitrary shell syntax, change directories, expand variables, run Tcl or invoke tmsh.
- Create, modify and delete target one literal name. Use full /Partition/folder/name paths. Short names assume /Common. The selected object families are LTM nodes, pools, virtual servers, SNATs, SNAT pools, SNAT translations, cookie and source address persistence profiles, policies, HTTP/HTTPS/TCP monitors, HTTP, TCP and client/server SSL profiles, cipher rules and groups, ASM policies, VLANs, route domains, self IPs and SSL certificate/key file metadata.
- The simulator models selected scalar settings, flags, monitor expressions, and add, delete, replace-all-with and none operations for pool members and selected virtual attachments. Member modify supports session, state, description, priority-group, ratio and connection-limit on existing members with simple settings. Example input follows.

~~~text
modify ltm pool /Common/blue members modify {
    /Common/app01:8080 { session user-disabled state user-down }
}
~~~

- Object existence and selected local constraints are checked while staging. Cross-object references use the final staged configuration. A reference can therefore resolve to a later create. A device can impose additional ordering and version rules. Missing pools and detected removed dependencies fail transaction checks. Other unresolved or unmodeled cases can produce REVIEW. The selected checks cannot guarantee every intermediate command is valid in native TMSH.
- Each batch is limited to 2 MiB and 2,000 statements including transaction controls. A separate limit on total command and prior-object tokens bounds history growth. Oversize inputs are rejected. Reports contain names and selected routing values. Treat exports as sensitive.
- The optional command-line lab workflow accepts only the explicit RC.26 subset. The browser never sends changes or rollback commands to a device.

## First configuration check

Open **BIG-IP-Offline-RC26.html** from disk in a desktop browser with WebAssembly and Web Workers. The compiled Rust engine is embedded. No installation or server is needed. If a file preview blocks scripts, save the HTML and open the local copy in a browser.

1. Choose **Pool switch** and click **Try example**. The virtual server moves from the blue pool to the green pool. The new pool uses one existing node and one member with an inline address.
2. Load **examples/broken.conf** as the change file and select **Verify offline**. The unresolved pool should produce REVIEW at candidate line 2.
3. Choose **Reset**, then **Load bigip.conf** and select your baseline. For a short change use **Merge fragment**. For a full edited copy use **Complete revised file**. Review any suggested deletions carefully.
4. Paste or load the proposed configuration and select **Verify offline**. Export the JSON report if needed. **Audit baseline** checks the input separately and will flag opaque objects for review.

### Network and WAF walkthrough

Select **Network & WAF** and click **Try example**. This loads a baseline and companion network file. The change creates an HTTPS monitor, updates a pool, adds a node in route domain 3 and creates an inactive ASM policy without a virtual server. Remove the network file and run verification again. The missing route domain will need review. Choose **Broken settings** to examine conflicting settings and unresolved references. **Go to line** selects the relevant candidate text.

To check your own network references, load bigip.conf first and then use **Add bigip_base.conf**. Loading a new baseline clears the network input and target override. The file header supplies the default target, if available. Enter a numeric **Target TMOS** value to override it. The version setting selects limited compatibility checks. It cannot emulate a point release.

No offline check writes to the source files. The browser uses a local worker, does not use web storage, and has a content security policy that blocks network connections. Use a trusted browser profile for sensitive configurations. Close the tab to discard the session. Reports can include names, addresses, routes, field labels and references. Treat them and any saved candidate files as sensitive.

## Other offline tools

Use the tabs above Configuration review. Each tab has a separate example, report and reset button. Switching tabs retains inputs in memory for the current session. No tool automatically sends its inputs to a device. The CLI commands below assume the package root on Linux or WSL. The browser runs the same Rust code on your desktop without the CLI.

### Certificates

Enter the expected DNS name or IP address and select the public server certificate in PEM format followed by intermediate certificates in the same file. Select a separate trusted CA bundle that you obtained independently. Optionally load the expected public key as a PEM PUBLIC KEY block containing DER SubjectPublicKeyInfo. Keep private keys outside this tool. To check a key pair, supply the public part exported independently from the intended key. Exporting the public key from the certificate under test cannot establish that it matches the intended private key.

~~~sh
./bin/linux-x86_64/bigip-offline certificate shop.example.invalid examples/tls/chain.pem examples/tls/root.pem --public-key examples/tls/expected.pub
~~~

The public example chain uses an isolated test CA. Never install this CA in a trust store. It should pass between January 2025 and early December 2036. Try a different server name to see the mismatch. The demo includes no private keys.

The Rust validator uses rustls-webpki and ring for server path and name verification. It checks a path from the leaf through supplied intermediates to a supplied anchor, including server authentication usage and validity against the local clock. It repeats the path check at 30 days to identify upcoming renewal issues. The optional public key comparison uses exact DER SPKI bytes. Root choices are caller trust decisions. No operating-system roots, external fetching, revocation, live TLS handshake, private key possession check or appliance selection is performed. Trust-anchor validity is not checked like leaf validity. Unsupported algorithms or constraints may be rejected by this validator even when another implementation accepts them. Check the entire result, including hostname and public key fields. A passing public certificate test is independent of the file references in bigip.conf.

Inputs are strict PEM blocks without comments or bag attributes. Limits are 4 MiB per file, 16 certificates in the server bundle, 512 trust anchors and one optional public key. The input hostname must omit schemes and ports.

### WAF policy

Load or paste a BIG-IP declarative policy JSON document and optionally load the previous version. The root must contain a policy object. Each JSON file can be up to 16 MiB. A policy can be checked without a virtual server or an appliance.

~~~sh
./bin/linux-x86_64/bigip-offline waf examples/waf/baseline.json
./bin/linux-x86_64/bigip-offline waf examples/waf/proposed.json --previous examples/waf/baseline.json
~~~

The first sample passes the selected checks. The second returns REVIEW for a move to transparent mode, a URL in staging, one explicitly disabled block and one omitted override. Omission can restore template behavior. The comparison lists changes to explicit true violation blocks, with up to 500 entries. It does not compute all effective changes after inheritance. Previous-file findings also count toward review status.

The validator rejects duplicate JSON keys and checks selected field types, enforcement mode, named templates, violation entries, staging, URL selectors and signature overrides. It distinguishes numeric string IDs in some exported files from malformed IDs. Additional sections, external references and disabled or staged signatures need review. Remote resources are never fetched. This is a curated subset of declarative policy checks. It does not run a vendor schema compiler, test signature existence, determine actual blocking or import, apply or publish a policy.

### iRules

Paste a raw rule body starting with a when event. Optionally select a local bigip.conf to resolve literal object paths. Use the Configuration tab for a named ltm rule stanza and to check rule attachments to virtual servers.

~~~sh
./bin/linux-x86_64/bigip-offline irule examples/shop.tcl --config examples/bigip.conf
~~~

The example reports the missing pool at line 5. Static checks include event priorities, potential bracket mismatches, dynamic and relative references, selected literal class match, exists and lookup data groups, pool, SNAT pool, SSL profile, ASM and virtual references. For named configuration changes the engine also checks for selected HTTP and client/server SSL events without matching attached profiles. A standalone rule always requires at least REVIEW. The checker never executes Tcl and does not compile an iRule. Quotes, regular expressions, nested Tcl substitutions, dynamic dispatch and inheritance can cause missed or extra findings.

## Linux and WSL x86-64 CLI

The included static executable is in bin/linux-x86_64. Run these from the extracted package root.

~~~sh
chmod +x bin/linux-x86_64/bigip-offline
tool=./bin/linux-x86_64/bigip-offline
"$tool" inventory examples/bigip.conf
"$tool" merge examples/bigip.conf examples/change.conf
"$tool" merge examples/bigip.conf examples/broken.conf
"$tool" merge examples/bigip.conf examples/conflict.conf
"$tool" audit examples/bigip.conf
"$tool" compare examples/bigip.conf examples/bigip.conf
~~~

For your own files, supply the baseline first and redirect standard output to capture the report.

~~~sh
./bin/linux-x86_64/bigip-offline merge bigip.conf proposed.conf > report.json
~~~

Add --network and --target after the positional input files for inventory, audit, merge, compare and transaction.

~~~sh
"$tool" merge examples/bigip.conf examples/extended.conf --network examples/bigip_base.conf --target 17.5.1.6
"$tool" merge examples/bigip.conf examples/extended-errors.conf --network examples/bigip_base.conf
"$tool" merge examples/bigip.conf examples/version.conf --target 17.5.0
"$tool" merge examples/bigip.conf examples/version.conf --target 17.5.1.6
~~~

The four expected local results are PASS, FAIL, REVIEW and PASS. The last two exercise a single version threshold. Use the baseline and companion from the same snapshot. Supplying the same object in both files is an input error. In compare mode the companion remains unchanged. To compare edits to both files, join the two original files with a newline and do the same for the revised pair, then compare the two combined files without --network. A fragment can modify network objects loaded from the companion.

| Command | Behavior |
|---|---|
| inventory | Parse the file and count stanzas by type. LOADED does not mean validated. |
| audit | Evaluate the full baseline within the modeled subset. Unmodeled object bodies need review. |
| merge | Overlay supplied top-level fields on a copy of existing objects, keyed by type and absolute path. Other objects remain in memory. |
| compare | Treat the second file as a complete replacement snapshot and check differences, including deleted references. Missing stanzas count as deletions. |
| transaction | Stage a batch, check references, verify the selected rollback and reverse the journal locally. |
| verify-on-trusted-device | Legacy alias for a single profile-bound merge comparison. Also requires --profile and --base. |

| Exit | Result | Meaning |
|---|---|---|
| 0 | PASS | No findings in the offline checks performed. Unchanged and opaque baseline content can still have problems. |
| 0 | LOADED | Inventory completed. |
| 1 | FAIL | A modeled constraint failed. Review all returned findings. |
| 2 | REVIEW | Unresolved dependencies, ambiguous behavior or unmodeled settings require review. |
| 3 | ERROR | Input, parsing, usage or trusted transport failure. No verdict. |
| 4 | NATIVE_NONZERO | Unclassified native nonzero result. An inconclusive warning requires review. |

For CI, check both the exit value and the expected command and status. All offline results carry native_verified=false. A report lists up to 500 findings. Very large transaction results can be truncated. The browser shows the first 100 findings and first 150 entries in each change and impact list. Download the JSON for more. The affected_via map gives one predecessor for each reached object so you can trace a change through a pool or LTM policy to a virtual server. The affected list names other objects reached by modeled reverse references. Directly changed objects appear in changes. A no-op merge can still check attached dependencies.

## Coverage

Supply plain UTF-8 bigip.conf-style stanzas. Use full object paths and ordinary BIG-IP multiline formatting. Each file is limited to 32 MiB, 1.5 million tokens and 96 nesting levels. Very large files may need the CLI. Use Import UCS for supported archives and companion discovery. AS3 declarations, iControl requests and automatic command discovery are unsupported. Use transaction mode for tmsh batches.

| Area | Offline model |
|---|---|
| Structure | Nested blocks, comments, quoted strings, duplicate headers, malformed input and line numbers. Tcl is never executed. |
| Nodes | IPv4 and IPv6 literals, numeric route-domain suffixes, name and address consistency, explicit and inline addresses. |
| Pools | Member and port checks, duplicate members, selected balancing modes, simple, conjunctive and minimum-count monitor expressions and node references. |
| Virtual servers | Destination and protocol, potential listener overlaps, conflicting modes, pool and last-hop pool references, attachments, profile context and selected SNAT settings. |
| SSL profiles | Client and server profile context, selected enums, defaults-from cycles, cert-key-chain structure and certificate, key, CA and cipher group references. |
| Certificate files | POSIX expiration-date metadata compared to the local clock. An expired certificate or one with 30 days or less remaining gets REVIEW. Only supplied metadata is used. No private key is required. |
| Health monitors | Selected HTTP, HTTPS and TCP fields, timing, reverse and recv-disable combinations, and server SSL references. |
| Network | VLAN tags including special handling for 4096, interface tag conflicts, route-domain ID uniqueness and immutability, parent cycles, VLAN links, self IP prefixes and numeric route domain references. |
| iRules | Balanced blocks, selected event priority checks, duplicate events, simple literal pool, virtual, SNAT pool and ASM references. Dynamic Tcl references and changed rules need review. |
| ASM and Advanced WAF | Selected asm policy fields, parent type, activation, blocking, potentially destructive encoding/template changes, and selected LTM policy actions. An inactive draft can exist independently. |
| Other stanzas | Object identity and reference lookups for named profiles, monitors, rules, policies, virtual addresses, SNAT pools and VLANs. A short list of common built-in profiles and monitors is assumed. Their availability depends on target provisioning. |
| Changes | Field names, selected old and new routing values, inferred creates, updates, unchanged objects and complete-file deletions. |

A fragment uses top-level field replacement. Existing member, origin, rule, profile, persistence, policy, interface, certificate chain, options, cipher rule and VLAN collection edits get REVIEW because native merge behavior may differ. Changes are analyzed after indexing all declarations, so forward references can resolve. Missing references may exist in other partitions or files. A removed pool still referenced by a virtual is flagged as a failure. Complete-file deletions receive review because hidden references can remain.

Standard change verdicts focus on edited objects, selected relationships and detected conflicts. Coverage also examines linked objects. Strict mode uses known gaps in that scope to gate PASS. Missing companion files, device-specific defaults, name resolution, masks, overlapping routing contexts, inherited settings, complex monitor expressions, FQDN nodes, escaped Tcl constructs and unusual formatting can lead to missed findings or false positives. The Configuration tab alone does not inspect certificate bytes, establish key matching or trust, compile Tcl, parse WAF signature databases, publish policies, emulate HA or reproduce live traffic. New or changed unsupported bodies receive REVIEW. Existing objects outside the focused checks may contain errors. Examples use synthetic data. Never infer full native acceptance from a local PASS.

## Target version checks

The CLI and browser use the numeric target override first, then the baseline #TMSH-VERSION header. The proposed file does not change the target. The JSON target_source distinguishes override, header and unknown. These are selected checks against documented releases. A recognized number does not imply full support. Version findings are advisories, not tests of negotiated TLS or appliance capabilities.

| Setting | Check |
|---|---|
| TCP hardware-syn-cookie | Review the deprecation from 13.0 onward. |
| Client SSL proxy-ca-cert or proxy-ca-key | Review the deprecation from 14.0 onward. |
| HTTP/2 gateway with serverssl-use-sni | Review documented affected releases for F5 ID 2199469. |
| HTTPS monitor cert, key, cipherlist or compatibility | Review legacy fields from 13.1 onward. |
| Explicit no-tlsv1.3 profile option | Review on targets before 14.0 when inspecting the profile. |
| X25519_Kyber768 in a cipher rule | Review before 17.5.0. |
| X25519MLKEM768 in a cipher rule | Review before 17.5.1. |
| SecP384r1MLKEM1024 or SecP256r1MLKEM768 in a cipher rule | Review before 21.1. |

Named group thresholds and legacy HTTPS monitor fields can also flag unchanged objects during a version comparison. Without a usable version, recognized hybrid groups receive VERSION_UNKNOWN. Availability after earlier releases, later removals, platform support, client/server differences, inherited settings and complete cipher expressions require separate confirmation.

## Optional verification on a trusted device

The CLI provides a probe, constrained single comparisons and batch tests for an isolated lab. See [LAB-GUIDE.md](LAB-GUIDE.md) for prerequisites, private local file handling, supported syntax and stop conditions. The browser cannot establish an SSH session. Results from native verification remain unmeasured until a real lab run.

## Rebuild without a network

The ZIP includes pinned dependencies in vendor, Cargo.lock and .cargo/config.toml. Use an installed Rust toolchain with the desired targets. The release was built with Rust 1.100.1. Use a native C toolchain for tests and the native build. For the supplied cross-compilation wrappers, install Zig 0.14.1 on PATH before an offline rebuild. Install both Rust targets ahead of time. The wrappers use Zig for C compilation and archiving of the ring dependency. The CLI and HTML work without developer tools. Run commands from the extracted root so Cargo uses the local source directory.

~~~sh
cargo test --locked --offline
cargo build --release --locked --offline --bin bigip-offline
chmod +x scripts/wasm-cc scripts/musl-cc scripts/zig-ar
. scripts/toolchain.sh
cargo build --release --locked --offline --target x86_64-unknown-linux-musl --bin bigip-offline
cargo build --release --locked --offline --target wasm32-unknown-unknown --lib
python3 web/build.py
~~~

The musl build may warn that cdylib is unsupported. The native CLI links the Rust library as an rlib. The WebAssembly target uses cdylib. Python assembles the self-contained HTML, runs additional tests and prepares paired input jobs. No Python code performs configuration verification. Dependency sources and their licenses are in vendor. SHA256SUMS covers the package files other than the checksum file. Run sha256sum -c SHA256SUMS to check extraction integrity.

## Validation record

380 Rust tests passed, including a local shell stub for the optional verification script, byte counts, error paths and cleanup. Offline Chromium tests checked example loading, local file import, result exports, complete-file comparison, audit and malformed input. Browser JSON matched the native CLI for the pass, review and fail examples, the network and WAF scenarios, and two release targets. Linux inventory, audit, merge, compare, certificate, waf and irule ran under a filter that denied socket creation. The certificate example was also checked using OpenSSL. New-tool browser comparisons include certificate success and name mismatch, WAF review and rule reference findings. A generated baseline of 10,000 nodes, 10,000 pools and 10,000 virtual servers was checked with one change and both downstream dependencies were found. The CLI also simulated 1,000 forward edits and 1,000 rollback commands on that 30,000-object baseline with sockets blocked. The browser and CLI produced matching transaction reports for success and failure. RC.6 tests exercised generated rollback replay, missing defaults, safe handling of unsupported fields, file creation and overwrite refusal, and virtual server dependency paths. Browser tests checked script downloads, reloading the script, searching virtual servers and paging through a shared pool. RC.7 added checks for listener scope, effective SNI flags, parent changes, proxy settings, version advisories, HTTP and TCP fields and optional comparison outcomes. A local shell stub exercised message extraction. RC.8 added 25 tests for strict mode, scope, inventory limits, traffic settings, policies, iRule references and rollback. Offline browser checks also compared standard and strict JSON reports and checked that a strict review prevents a script download. RC.9 added 25 Rust tests covering route selection, request validation, policy evaluation, missing dependencies, masked destinations, IPv6, VLANs, translation and rollback. The checkout example was compared in the browser and native CLI. The large synthetic transaction included a flow trace with sockets blocked. RC.10 added 24 Rust tests. The CSV and JSON examples produced identical reports. Browser tests covered a 1,000-case import, filtering, search, paging and export. With sockets blocked, the Linux CLI compared 5,000 requests across 100 synthetic applications on the 30,000-object fixture. It identified 1,000 planned pool changes across 20 applications and confirmed 5,000 restored paths. RC.11 added 21 tests covering graph traversal, ownership, sharing, deletion, creation, cancellation, rollback and the fan-out limit. The offline browser map export matched the Linux CLI. On the synthetic 30,000-object configuration, 1,000 edits reached 1,000 individually grouped virtuals and created two shared objects. RC.12 added 24 tests for mandatory rollback, incomplete and cancelled batches, backend counting, evidence handling and decision exit codes. Browser checks exercised rollback in all three change modes, failed and generated inverse paths, printable output and parity with the CLI. RC.13 through RC.25 added drift, target checks, policy analysis, HA comparisons, authenticated loopback and MCP tests, and separate fixture and device scoring tests. The test suite uses synthetic data. No production configuration, live SSH session or appliance conformance testing was used.

For an optional developer smoke test, run python3 scripts/browser_smoke.py from the extracted package root in a Linux environment with Playwright and Chromium already installed. Set BROWSER to a local Chromium executable if necessary. The developer smoke test is separate from the app and its Rust tests.

## References

- [F5 K14800, virtual server matching precedence](https://my.f5.com/manage/s/article/K14800)

- [F5 SNAT pools](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/ltm/ltm_snatpool/)
- [F5 standalone SNAT](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/ltm/ltm_snat/)
- [F5 SNAT translations](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/ltm/ltm_snat-translation/)
- [F5 cookie persistence](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/ltm/ltm_persistence_cookie/)
- [F5 source address persistence](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/ltm/ltm_persistence_source-addr/)
- [iRule class](https://clouddocs.f5.com/api/irules/class.html)
- [iRule LB::status](https://clouddocs.f5.com/api/irules/LB__status.html)
- [iRule SSL::profile](https://clouddocs.f5.com/api/irules/SSL__profile.html)
- [iRule active_members](https://clouddocs.f5.com/api/irules/active_members.html)

- [F5 K000164107, virtual server conflict](https://my.f5.com/manage/s/article/K000164107)
- [F5 Log Messages Reference, 0107149c](https://techdocs.f5.com/kb/en-us/products/big-ip_ltm/releasenotes/related/log-messages.html)
- [F5 SNI default selection](https://techdocs.f5.com/en-us/bigip-17-0-0/big-ip-system-ssl-administration/additional-ssl-profile-configuration-options.html)
- [F5 parent profiles](https://techdocs.f5.com/kb/en-us/products/big-ip_ltm/manuals/product/ltm-profiles-reference-11-6-0/2.html)
- [F5 issue 2199469](https://cdn.f5.com/product/bugtracker/ID2199469.html)
- [F5 HTTP profile options](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/ltm/ltm_profile_http/)
- [F5 TCP profile options](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/ltm/ltm_profile_tcp/)
- [F5 CLI transactions](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/cli/cli_transaction/)
- [F5 sys config verification](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/sys/sys_config/)
- [F5 virtual server reference](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/ltm/ltm_virtual/)
- [F5 pool reference](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/ltm/ltm_pool/)
- [OpenSSH client configuration](https://man.openbsd.org/ssh_config)

- [F5 client SSL profiles](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/ltm/ltm_profile_client-ssl/)
- [F5 certificate file metadata](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/sys/sys_file_ssl-cert/)
- [F5 HTTP monitor properties](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/ltm/ltm_monitor_http/)
- [F5 HTTPS monitors and deprecated settings](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/ltm/ltm_monitor_https/)
- [F5 VLAN tags](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/net/net_vlan/)
- [F5 route domains](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/net/net_route-domain/)
- [F5 iRule priority](https://clouddocs.f5.com/api/irules/priority.html)
- [F5 ASM policy lifecycle](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/asm/asm_policy/)
- [F5 LTM policy actions](https://docs.f5.com/cli/tmsh-reference/17.0.0/modules/ltm/ltm_policy/)
- [F5 TLS 1.3 introduction](https://my.f5.com/manage/s/article/K10251520)
- [F5 BIG-IP 17.5.0 release notes](https://techdocs.f5.com/en-us/bigip-17-5-0/big-ip-release-notes/big-ip-new-features.html)
- [F5 named group version guidance](https://my.f5.com/manage/s/article/K000164490)

- [F5 declarative WAF policy fields](https://clouddocs.f5.com/products/waf-declarative-policy/declarative_policy_v17_1.html)
- [F5 declarative policy overview](https://techdocs.f5.com/en-us/bigip-16-1-0/big-ip-declarative-security-policy/declarative-policy-getting-started.html)
- [F5 export issue 2258301 for numeric signature IDs](https://cdn.f5.com/product/bugtracker/ID2258301.html)
- [F5 HTTP_REQUEST](https://clouddocs.f5.com/api/irules/HTTP_REQUEST.html)
- [F5 CLIENTSSL_HANDSHAKE](https://clouddocs.f5.com/api/irules/CLIENTSSL_HANDSHAKE.html)
- [WebPKI server certificate verification API](https://docs.rs/rustls-webpki/latest/webpki/struct.EndEntityCert.html)
