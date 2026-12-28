# Studio 1.06 remaining VE wizard tasks

This is a work list for **TMOS 17.5.1.6 build 0.0.25**. The two standalone survey profiles were **A** (ASM + LTM) and **B** (APM + LTM). Results below refer to recorded tests. One form is a read-only measurement, which passed in the recorded trials. The remaining 49 involve changes with unverified deployment or recovery.

The [wizard catalog](public/change-wizard.mjs) contains 79 forms. Set aside the [17 original forms](MCP-QUALIFICATION.md), [five earlier single-operation forms](evidence/extended-106-live.json), [five additional qualified operations](evidence/additional-106-live.json) and the two hardware-only vCMP forms. The additional operations are DNS resolvers, Database settings, Traffic group, Device group and Partition. Setting them aside for separate tracking gives **50 VE forms**. The priority edit is a separate operation outside the 79. Aliases count as forms, even when the command is identical.

### Reading the matrix

- **P** marks one of 26 [typed command previews](public/extended-operations.mjs). **C** marks one of 24 [local comparisons](public/task-comparison.mjs). Neither UI action writes to an appliance. **Statistics** is the one inherently read-only task here. The other comparisons assess potential configuration or operational changes. An offline comparison gives no authority to change the device.
- **I** refers to the [initial survey](evidence/extended-106-initial.json) and **F** to the [follow-up](evidence/extended-106-corrections.json). The names after these letters are the [fixed vector IDs](test/extended106-trial.mjs). **Both** means A and B. A **stage** result stopped before MCPD validation. **Inconclusive** gives no verdict. A rejection code applies only to the indicated command and phase.
- A **clean pair** means the forward and the combined forward-plus-inverse validations were clean on that profile. These transactions were discarded. A merge receipt for another declaration or provisioning profile is supporting evidence only. Compare [namespace observations](test/rc91-ve-shared.json) and the actual module allocation before retrying a staged command.
- For each change, check the exact dependencies and prior state, reproduce the accepted case and a negative control, and compare the offline decision with MCPD. Resolve any disagreement before commit. Verify the inverse against the resulting state. Then use an isolated, recoverable test to compare committed readback, service behavior, restored configuration, untouched siblings and cleanup on both VEs under the required profile. Record Windows, Linux and Docker separately. Restore the original provisioning after any temporary profile change. The last column gives the additional check specific to each form.

## Counters and exact restoration on the original profiles

| # | Module | Task | Form | Existing evidence | What closes the gap |
|---:|---|---|:---:|---|---|
| 1 | analytics | Statistics | C | [12 measured intervals](evidence/idle-106-http.json) matched 384 HTTP requests and 384 connections across both VEs and all three controllers. The [comparison](public/reporting-task-review.mjs) checks supplied request and failure counts. | Completed as a read-only comparison. The wizard shows recorded lab results and accepts local readings. No customer telemetry stream, configuration change, counter reset or inverse is involved. |
| 2 | analytics | Telemetry export | P | I `telemetry` clean pair on both. [Earlier reads](test/rc91-ve-prior-transactions.json) showed absent analytics stanzas with matching effective values. [Scoped model](lib/scoped-model106.mjs) excludes this form. | Compare physical and effective state independently. Establish an exact inverse for first use or restrict the model to a proven explicit baseline. Verify delivery to a controlled receiver and cessation after undo. |
| 3 | ltm-dns | Cache | P | I `cache` forward clean on both. Both combined validations returned `01020036:3`. | Separate transparent-cache creation and removal checks using a real post-create inventory. Resolve the combined failure and verify controlled cache hit, expiry and cleanup. |
| 4 | ltm-dns | Resolver | P | I `resolver` forward clean on both. Both combined validations returned `01020036:3`. | Test the resolver cache and its references, independently validate removal, then check forwarding and upstream failure on an isolated zone. The system resolver candidate uses a different object. |
| 5 | app | Template | C | F `template` was inconclusive on both for a description-only declaration. | Capture a conclusive validation using a pinned test template and bounded parameters. Compare generated objects and ownership through uninstall and restoration. |
| 6 | app | Application service | P | F `app` with `template none` passed forward on both. Both combined validations returned `01020036:3`. | Inspect the resulting service and folder ownership. Establish the exact inverse for the untemplated service and check removal leaves no generated objects. Qualify populated templates separately. |

## Fixed rule grammar and listener dependencies

| # | Module | Task | Form | Existing evidence | What closes the gap |
|---:|---|---|:---:|---|---|
| 7 | ltm | iRule | P | I `irule` and F `irule-body` stopped at stage on both. [Earlier merge](test/rc29-historical.json) included an HTTP listener. | Compare the fixed return-only HTTP event as a declaration and as the exact typed proposal. Identify the staging diagnostic and prove clean removal of the detached rule. |
| 8 | irules | Rule reference | P | Same creation command as row 7 in the [rule forms](public/ltm-operations.mjs). No second independent verdict. | Reuse the exact creation result only where the command matches. Verify partition-qualified lookup, missing references, collisions and the rule body before deletion. |
| 9 | irules | Rule attachment | P | The [paired merge controls](test/rc91-ve-matrix-accessfix.json) include [hook-fix-default](public/rc91-accessfix-examples.mjs). They create a listener with a rule. This form modifies an existing listener. | Test a TCP and HTTP virtual with the required empty rule list. Check missing-profile rejection, order and actual request behavior. Restore the original list and retain the pre-existing rule. |

## ASM, shared security and DoS dependencies

| # | Module | Task | Form | Existing evidence | What closes the gap |
|---:|---|---|:---:|---|---|
| 10 | asm | WAF policy | C | [ASM lifecycle](MCP-QUALIFICATION.md#waf-declarations-and-applied-state) covered identity and mode on A and a temporary ASM copy of B. | Use a populated policy. Compare the imported, published and active revisions, request outcomes and the full restored policy. |
| 11 | asm | Policy attachment | C | [Fixture 44](MCP-QUALIFICATION.md#waf-declarations-and-applied-state) requested disabled enforcement and read back enabled and blocking. | Keep that mismatch blocked. Compare the virtual, policy identity, effective mode and allowed and denied requests after binding and after restoring the original attachment. |
| 12 | asm | Signature settings | C | [Builder tests](test/waf-builder-scope.test.mjs) cover synthetic policy edits. | Bind the comparison to installed signature revisions. Exercise staged and enforced signatures with controlled traffic and recover the exact prior overrides. |
| 13 | security | Logging profile | P | I `logging` clean pair on A, stage on B. This is a description-only security profile. | Check ASM and LTM provisioning on both. Read back the detached profile, then separately verify event routing and cleanup with a controlled sink. System syslog is a separate form. |
| 14 | security | Bot defense | C | F `bot-defense` returned `01020036:3` forward on A and stage on B. | Inventory the actual parent profiles and prerequisites before retrying the bounded child profile. Check challenge, exemption and restoration behavior on a test application. |
| 15 | afm | DoS profile | P | I `dos` forward clean on A, combined `01070295:3` on A, stage on B. [The form requires DoS](public/afm-operations.mjs). | Confirm DoS allocation. Resolve detached profile creation and removal, observe any dependencies and verify the listener retains its earlier configuration. |
| 16 | security | DoS protection | P | [Alias of row 15](public/shared-operations.mjs). The same description-only receipt contains no traffic measurement. | Bind both forms to the same exact profile evidence. Before claiming protection, verify attachment, configured thresholds and availability using controlled test traffic, then restore the prior binding. |

## Session, directory and web gateway prerequisites

| # | Module | Task | Form | Existing evidence | What closes the gap |
|---:|---|---|:---:|---|---|
| 17 | apm | Access policy | P | I `access-policy` stage on A, forward `01071c08:3` on B. [Complete merge controls](test/rc29-access.json) include an associated profile. | Validate a dependency-complete policy and profile together. Exercise allow, deny and timeout paths. Resolve the [paired inverse hold](public/access-operations.mjs) before removing the policy. |
| 18 | apm | Access profile | P | I `access` omitted the wizard policy binding. It stopped at stage on A and returned `01071146:3` on B. The [paired model](public/access-operations.mjs) records combined recovery hold `01070295`. | Check the policy and log-setting references, test the actual bound form and verify profile removal before policy removal. Confirm sign-in, sign-out and the original listener after undo. |
| 19 | apm | AAA server | C | F `access-ldap` stopped at stage on both. [LDAP control 10](test/rc29-apm-controls.json) used a temporary bind value and a different declaration. | Use an isolated directory and protected runtime credentials. Validate single-server settings, accepted and denied binds, failure handling and credential cleanup. |
| 20 | apm | Per-request policy | C | F `per-request` stopped at stage on both. [Session fixture](test/rc29-apm-session.conf) covers a separate session policy. | Confirm supported policy syntax and attach to a test session. Verify successive requests take the expected branches and restore the session policy without orphaned references. |
| 21 | swg | URL filter | P | I `url-filter` stage on A, clean pair on B. The [typed form](public/access-operations.mjs) requires APM, ASM, LTM and SWG. | Verify the required allocation first. Check filter membership, category handling and fallback on a controlled gateway. Restore the old filter and category references. |
| 22 | swg | Access profile | C | F `swg-profile` stage on A, forward `01071146:3` on B. | Check SWG provisioning and required profile associations. Exercise authenticated and denied requests and confirm the previous gateway attachment after cleanup. |

## Firewall and DNS object graphs

| # | Module | Task | Form | Existing evidence | What closes the gap |
|---:|---|---|:---:|---|---|
| 23 | afm | Address list | P | I `address-list` clean pair on A, stage on B. The wizard requires AFM. | Confirm AFM allocation and read back the one-address list. Verify a referencing rule, refuse unsafe deletion and remove the reference before undo. |
| 24 | afm | Rule list | P | F `rule-list` description-only control stopped at stage on both. [AFM retests](test/rc30-afm-retests.json) used linked rules. | Use the exact TCP rule with its source address list and explicit placement. Check rule order, traffic selection and inverse order under AFM. |
| 25 | afm | Firewall policy | P | F `policy` description-only control stopped at stage on both. The [wizard](public/afm-operations.mjs) references a rule list. | Validate the policy against the actual list and check missing-list refusal. Test enforcement on an isolated listener and restore the previous policy before deleting dependencies. |
| 26 | gtm | Data center | P | I `datacenter` stopped at stage on both. [Earlier DNS merge](test/rc29-dns.json) used ASM, GTM and LTM. | Verify allocation and namespace, then detached creation and removal. Verify any server links and site status before claiming site failover. |
| 27 | gtm | DNS pool | P | I `gtm-pool` fallback-IP form stopped at stage on both. [Earlier A pool](test/rc29-dns.mjs) used a different fixture. | Check the exact fallback address and selection mode, query the pool through a test Wide IP, and verify recovery when members return. Remove the Wide IP reference before the pool. |
| 28 | gtm | Wide IP | P | [DNS controls](RC29.md) on one GTM VE include missing-pool rejection and a clean merge with the pool present. No exact 1.06 survey vector. | Bind the typed A record to the correct existing pool and order. Compare healthy and unavailable responses and verify that removal restores the original zone behavior. |
| 29 | gtm | DNS listener | P | [Listener transaction](test/rc29-dns-transaction.json) validated and was discarded after a distinct merge syntax failure. | Verify the actual VLAN and DNS and UDP profiles. Check address conflicts, UDP answers, restoration and any separately declared TCP listener. |
| 30 | lc | Link | P | F `link` stopped at stage on both. [LC merge](test/rc41-link.json) included a data center and router address. | Confirm LC provisioning, data center and gateway reachability. Check link monitoring and reverse the link before deleting its data center. |
| 31 | lc | Inbound load balancing | C | The [link fixture](test/rc29-module-groups.mjs) declares a router. It does not measure inbound selection. | Use a controlled multi-link service. Verify selection, withdrawal, recovery and original routing after removal. |

## Additional provisioned services and endpoints

The [earlier provisioning groups](test/rc29-module-groups.mjs) and [module history](RC29.md) identify separate test environments. Check the licensed allocation and visible object types for each group. Do not infer a missing license or an MCPD decision from a stage result.

| # | Module | Task | Form | Existing evidence | What closes the gap |
|---:|---|---|:---:|---|---|
| 32 | pem | Enforcement policy | P | I `pem` stopped at stage on both. The prior PEM fixture defined a gate rule. | Validate the exact rule precedence and enabled state with PEM active. Confirm matching and fallback sessions and removal of the test rule. |
| 33 | pem | Subscriber profile | C | The prior policy fixture contains no subscriber lifecycle proof. | Verify identity lookup, matched and unmatched subscribers, expiration, fallback and removal of the test association. |
| 34 | cgnat | LSN pool | P | I `lsn` stopped at stage on both. It included translation settings beyond this members-only form. | Test the members-only pool separately with CGNAT active. Check address overlap, assigned defaults, references and safe removal after sessions drain. |
| 35 | cgnat | Translation settings | P | I `lsn` is the NAPT variant. [Prior fixture](test/rc29-module-groups.mjs) set a port range and connection limit. | Verify the exact NAPT scope, forward and reverse mappings, bounded capacity and expiry. Confirm no test mappings remain after cleanup. |
| 36 | sslo | Topology | C | [Prior SSLO work](RC29.md) covered provisioning and package visibility. | Establish a test topology with controlled interception boundaries. Inventory every generated object and verify full recovery of the prior topology. |
| 37 | sslo | Service chain | C | [Component controls](test/rc91-sslo-components.test.mjs) model provisioning. | Attach isolated inspection services, check service order and configured failure behavior, then remove the chain and verify the original path. |
| 38 | sslo | Security policy | C | [Repeated declaration results](test/rc91-ve-sslo-triples-repeat.json) cover validation only. | Check the intended topology and trust references. Verify inspect and bypass decisions, then undo policy bindings and compare all generated configuration. |
| 39 | fps | Protection profile | P | I `fps` stopped at stage on both. The request only sets a description. | Confirm FPS allocation. Test detached creation and removal before separately qualifying listener attachment, detection and exclusions. |
| 40 | fps | Alert settings | C | [Historical profile example](public/task-evidence.mjs) supplies no alert delivery evidence. | Route a controlled, redacted test alert to a receiver. Confirm clean traffic stays quiet and verify the original notification path after undo. |
| 41 | avr | Analytics profile | P | I `analytics` stopped at stage on both. This form requires AVR and LTM. | Check the actual analytics parent and inherited settings. Measure reporting from a controlled listener and verify removal restores previous collection. |
| 42 | avr | Reporting settings | C | The prior AVR fixture inherited a profile. It contains no reporting measurements. | Compare sampling, retention, destination access and receipt counts over a known interval. Restore previous reporting settings and confirm delivery. |

## Control plane recovery and HA

| # | Module | Task | Form | Existing evidence | What closes the gap |
|---:|---|---|:---:|---|---|
| 43 | sys | Provisioning | C | [RC.94 record](HANDOFF-RC94.md) reports 12 corrected controls on B and six controls on A, all discarded. | Check license, memory and disk against the actual request. Verify startup, active levels, module services and return to original provisioning for each switch. |
| 44 | sys | Management settings | C | [Management reservation](RC91-STUDIO-POLICY.md) concerned access control. | Establish a tested recovery console. Verify address and return route reachability, interrupted-session recovery and restoration of the previous management connection. |
| 45 | auth | User role | C | [Authentication inventory](MODULE-TESTS.md) establishes reads only. | Use a disposable identity. Verify permitted and denied operations in the intended partition, revoke the grant and confirm administrative access remains available. |
| 46 | auth | Authentication provider | C | [Source discovery](MODULE-TESTS.md) did not switch the provider. | Verify a fallback sign-in first. Test provider mapping and outage behavior, restore the original source and check no test credentials remain. |
| 47 | cm | Config sync | C | [HA exercise](RC94-QUALIFICATION.md#ha-measurements) covered a fixed service and removal. | Compare pending changes and select the authoritative peer. Verify sync direction, divergent-state refusal and both original configurations after recovery. |
| 48 | cm | Failover | C | [Repeat measurements](RC94-QUALIFICATION.md#repeat-measurement-and-release-criteria) recorded planned mirrored continuity. Automatic takeover missed six of 120 new requests and showed uncertain roles on rejoin. | Treat reconnect without mirroring as expected. Measure new and established connections separately. Require a single confirmed owner and synchronized peers before resuming changes. |

## External workspace state

| # | Module | Task | Form | Existing evidence | What closes the gap |
|---:|---|---|:---:|---|---|
| 49 | ilx | Workspace | C | [Workspace lifecycle](test/rc29-ilx-lifecycle.json) found two generated archives after deletion. | Keep automated replay disabled. Demonstrate isolated restoration of both workspace files and archives, compare inventory before and after and verify cleanup. |
| 50 | ilx | Plugin | C | [Plugin trial](MODULE-TESTS.md) recorded an exception and a quarantined case. The workspace trial had no plugins. | Keep that fixture out of replay. Establish workspace recovery first. Test a known package in isolation and verify activation, removal, package inventory and restored workspace. |
