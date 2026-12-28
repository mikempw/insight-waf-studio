# Studio 1.06 VE task matrix

**41 VE changes remain open** on TMOS 17.5.1.6 build 0.0.25. The [79-task wizard](public/change-wizard.mjs) has 17 original forms and 62 additional forms. Among the 62, 18 single-change forms have paired deployment and rollback evidence, one task is read-only, 41 need further qualification and two require vCMP hardware. The pool priority edit is separate from the 79. Counts include aliases.

This matrix keeps the original 50 row numbers so earlier references still work. The [first five forms](evidence/extended-106-live.json) and [next five forms](evidence/additional-106-live.json) were already tracked separately. Their original profiles were **A** (ASM + LTM) and **B** (APM + LTM). See [wizard limits](TASK-LIMITS-106.md) for those ten qualifications and the two hardware exclusions.

### Reading the matrix

- **Q** marks the eight forms qualified for a detached object on the five-module profile below. **R** marks the completed read-only Statistics check. The open changes consist of **18 P** [command previews](public/extended-operations.mjs) and **23 C** [local comparisons](public/task-comparison.mjs). A preview or comparison cannot authorize deployment.
- **I** refers to the [initial survey](evidence/extended-106-initial.json) and **F** to the [follow-up](evidence/extended-106-corrections.json). Together they covered 41 fixed examples on each original profile. The names after these letters are [vector IDs](test/extended106-trial.mjs). In these surveys “both” means A and B. A stage failure stopped before MCPD validation. An inconclusive result gives no verdict.
- A **clean pair** means MCPD accepted the proposed change and also accepted the change together with its inverse. The tests discarded both transactions. A merge receipt for another declaration or provisioning profile supplies context only. Compare [namespace observations](test/rc91-ve-shared.json) and the actual module allocation before retrying a staged command.
- For open changes, check dependencies and prior state, reproduce accepted and negative controls and compare the offline decisions with MCPD. Resolve disagreements before commit. Check the inverse against the resulting state. In an isolated, recoverable lab compare committed readback, service behavior, original configuration, untouched siblings and cleanup on both VEs. Record Windows, Linux and Docker separately. Restore the original provisioning after temporary profile changes.

### Stage 8 qualification and its limits

[Stage 8](evidence/module-106-live.json) used isolated copies of both VEs operating **Standalone on TMOS 17.5.1.6 build 0.0.25 with only AFM, ASM, AVR, GTM and LTM active, all at nominal level**. Three groups on two copies from three controller platforms produced 18 runs and 48 individual deployments with rollback. All 18 runs recorded matching baselines and restored management access. The independent HTTP service provided a continuity check. DNS answers, active firewall enforcement and reporting delivery require separate tests.

The [global and firewall groups](test/qa106.mjs) used separate requests. Each prerequisite remained present until its dependent was removed. The reporting group restored each object immediately. These results cover the exact detached forms in rows 13, 23–28 and 41. Neither a multi-command batch nor attachment to customer traffic is qualified by these runs.

The separate [15-case survey](evidence/module-106-survey.json) ran on each five-module copy using [fixed validation-only proposals](test/module106-survey.mjs). Both copies accepted all 15 forward proposals and 11 combined transactions. The same four combined transactions failed on each copy. Keep these forms held while checking separate restoration.

| Fixed case | Rows | Combined MCPD result on each copy | Required next check |
| --- | --- | --- | --- |
| Transparent cache | 3 | `01020036:3` | Verify removal from the exact post-create cache inventory. |
| Resolver cache | 4 | `01020036:3` | Verify resolver references and removal separately from creation. |
| Empty application service | 6 | `01020036:3` | Confirm object path and folder ownership, then compare removal with the original state. |
| Detached DoS profile | 15 and 16 | `01070295:3` | Confirm DoS allocation and test restoration separately. The two forms share a single command. |

The [name checks](evidence/recovery-106-names.json) repeated these four cases on the two original profiles. Each used all four combinations of absolute and relative names for creation and deletion in `/Common`. On both VEs all 12 cache, resolver and application service proposals passed forward validation, then failed combined validation with `01020036:3`. On A all four DoS proposals passed forward and failed combined validation with `01070295:3`. On B all four stopped during staging. Changing the name spelling did not fix a single combined failure. No object was committed. Both management connections returned and the before and after checks matched.

The [diagnostic controls](test/module106-diagnostics.mjs) distinguish a missing object, name spelling in `/Common` and an independently existing object. They contain no commit path. The code alone does not establish why MCPD rejected a combined transaction or whether a post-commit undo would work.

### Staging results on the original profiles

The [14 fixed controls](evidence/stage-106-controls.json) on each original VE distinguish terminal errors from TMSH syntax messages. Of 28 forward attempts, **22 produced a syntax error**, four reached validation without a conclusive verdict and two passed both discarded checks. No commit was attempted. Both management connections and the original baseline checks matched after the survey.

| Rows | F5BIGIP1 with ASM | F5BIGIP2 with APM |
| --- | --- | --- |
| 7–8, iRule | TMSH reported unexpected syntax for the original, body-only and compact spellings. Quoted body inconclusive. | Same |
| 5, template | Inconclusive | Inconclusive |
| 14, bot defense without the named parent | Both checks clean | Unexpected syntax |
| 19, LDAP | Unexpected syntax | Syntax error |
| 20, per-request policy | Both type names produced unexpected syntax | Both type names invalid |
| 21, URL filter | Unexpected syntax | Both checks clean |
| 32, 34–35 and 39, PEM, both CGNAT forms and FPS | Unexpected syntax | Same |

These observations apply to the recorded provisioning. A staging error does not establish how a different module profile would respond. The quoted rule and template have no usable MCPD verdict. Neither clean control proves restoration after a commit.

## Counters and exact restoration on the original profiles

| # | Module | Task | Form | Existing evidence | Scope and next check |
|---:|---|---|:---:|---|---|
| 1 | analytics | Statistics | R | [Stage 7](evidence/idle-106-http.json) matched 384 requests and connections in 12 intervals. [Stage 8](evidence/module-106-http.json) matched 576 of each in 18 more intervals. | Read-only. The [comparison](public/reporting-task-review.mjs) checks supplied request and failure counts and rejects resets. It does not sample customer devices, write configuration or reset counters. |
| 2 | analytics | Telemetry export | P | I `telemetry` clean pair on both. [Earlier reads](test/rc91-ve-prior-transactions.json) showed absent analytics stanzas with matching effective values. [Scoped model](lib/scoped-model106.mjs) excludes this form. | Compare physical and effective state independently. Establish an exact inverse for first use or restrict the model to a proven explicit baseline. Verify delivery to a controlled receiver and cessation after undo. |
| 3 | ltm-dns | Cache | P | I `cache` and the five-module survey recorded clean creation and `01020036:3` combined on each VE. | Separate transparent-cache creation and removal using a real post-create inventory. Resolve the combined failure and verify cache hit, expiry and cleanup. |
| 4 | ltm-dns | Resolver | P | I `resolver` and the five-module survey recorded clean creation and `01020036:3` combined on each VE. | Check references and removal independently, then test forwarding and upstream failure on an isolated zone. The stage 7 system resolver is a different setting. |
| 5 | app | Template | C | F `template` was inconclusive on both for a description-only declaration. | Capture a conclusive validation using a pinned test template and bounded parameters. Compare generated objects and ownership through uninstall and restoration. |
| 6 | app | Application service | P | F `app` and the five-module survey accepted `template none` creation and returned `01020036:3` combined on each VE. The [older recovery record](test/rc46-recovery.json) used [a merge and separate removal](test/rc46-lab.mjs). | Inspect service and folder ownership. Establish the exact inverse for the current transaction and check no generated objects remain. Verify populated templates separately. |

## Fixed rule grammar and listener dependencies

| # | Module | Task | Form | Existing evidence | Scope and next check |
|---:|---|---|:---:|---|---|
| 7 | ltm | iRule | P | I `irule` and F `irule-body` stopped at stage on both. [Earlier merge](test/rc29-historical.json) included an HTTP listener. | Compare the fixed return-only HTTP event as a declaration and as the exact typed proposal. Identify the staging diagnostic and prove clean removal of the detached rule. |
| 8 | irules | Rule reference | P | Same creation command as row 7 in the [rule forms](public/ltm-operations.mjs). No second independent verdict. | Reuse the exact creation result only where the command matches. Verify partition-qualified lookup, missing references, collisions and the rule body before deletion. |
| 9 | irules | Rule attachment | P | The [paired merge controls](test/rc91-ve-matrix-accessfix.json) include [hook-fix-default](public/rc91-accessfix-examples.mjs). They create a listener with a rule. This form modifies an existing listener. | Test a TCP and HTTP virtual with the required empty rule list. Check missing-profile rejection, order and actual request behavior. Restore the original list and retain the pre-existing rule. |

## ASM, shared security and DoS dependencies

| # | Module | Task | Form | Existing evidence | Scope and next check |
|---:|---|---|:---:|---|---|
| 10 | asm | WAF policy | C | [ASM lifecycle](MCP-QUALIFICATION.md#waf-declarations-and-applied-state) covered identity and mode on A and a temporary ASM copy of B. | Use a populated policy. Compare the imported, published and active revisions, request outcomes and the full restored policy. |
| 11 | asm | Policy attachment | C | [Fixture 44](MCP-QUALIFICATION.md#waf-declarations-and-applied-state) requested disabled enforcement and read back enabled and blocking. | Keep that mismatch blocked. Compare the virtual, policy identity, effective mode and allowed and denied requests after binding and after restoring the original attachment. |
| 12 | asm | Signature settings | C | [Builder tests](test/waf-builder-scope.test.mjs) cover synthetic policy edits. | Bind the comparison to installed signature revisions. Exercise staged and enforced signatures with controlled traffic and recover the exact prior overrides. |
| 13 | security | Logging profile | Q | I `logging` clean pair on A, stage on B. Stage 8 created and removed the [detached security profile](lib/profiles-model106.mjs) with one description. | Check stock profiles and name collisions. Verify event routing separately with a controlled receiver. System syslog is a separate form. |
| 14 | security | Bot defense | C | F `bot-defense` returned `01020036:3` forward on A and stage on B. In the later survey, `bot-strict` passed a clean pair on both copies with strict API mitigation disabled. | The alternative omitted the named parent. Inspect the actual parent and prerequisites, then test challenges, exemptions and committed restoration on a controlled application. |
| 15 | afm | DoS profile | P | I `dos` passed forward on A, returned `01070295:3` combined on A and stopped at stage on B. Both five-module copies accepted creation and rejected the combined case with the same code. | Confirm [DoS provisioning](public/afm-operations.mjs). It was absent from the five-module profile. Verify separate removal, dependencies and restoration of the original listener. |
| 16 | security | DoS protection | P | [Alias of row 15](public/shared-operations.mjs). The same description-only receipt contains no traffic measurement. | Bind both forms to the same exact profile evidence. Before claiming protection, verify attachment, configured thresholds and availability using controlled test traffic, then restore the prior binding. |

## Session, directory and web gateway prerequisites

| # | Module | Task | Form | Existing evidence | Scope and next check |
|---:|---|---|:---:|---|---|
| 17 | apm | Access policy | P | I `access-policy` stage on A, forward `01071c08:3` on B. [Complete merge controls](test/rc29-access.json) include an associated profile. | Validate a dependency-complete policy and profile together. Exercise allow, deny and timeout paths. Resolve the [paired inverse hold](public/access-operations.mjs) before removing the policy. |
| 18 | apm | Access profile | P | I `access` omitted the wizard policy binding. It stopped at stage on A and returned `01071146:3` on B. The [paired model](public/access-operations.mjs) records combined recovery hold `01070295`. | Check the policy and log-setting references, test the actual bound form and verify profile removal before policy removal. Confirm sign-in, sign-out and the original listener after undo. |
| 19 | apm | AAA server | C | F `access-ldap` stopped at stage on both. [LDAP control 10](test/rc29-apm-controls.json) used a temporary bind value and a different declaration. | Use an isolated directory and protected runtime credentials. Validate single-server settings, accepted and denied binds, failure handling and credential cleanup. |
| 20 | apm | Per-request policy | C | F `per-request` stopped at stage on both. [Session fixture](test/rc29-apm-session.conf) covers a separate session policy. | Confirm supported policy syntax and attach to a test session. Verify successive requests take the expected branches and restore the session policy without orphaned references. |
| 21 | swg | URL filter | P | I `url-filter` stage on A, clean pair on B. The [typed form](public/access-operations.mjs) requires APM, ASM, LTM and SWG. | Verify the required allocation first. Check filter membership, category handling and fallback on a controlled gateway. Restore the old filter and category references. |
| 22 | swg | Access profile | C | F `swg-profile` stage on A, forward `01071146:3` on B. | Check SWG provisioning and required profile associations. Exercise authenticated and denied requests and confirm the previous gateway attachment after cleanup. |

## Firewall and DNS object graphs

| # | Module | Task | Form | Existing evidence | Scope and next check |
|---:|---|---|:---:|---|---|
| 23 | afm | Address list | Q | I `address-list` clean pair on A, stage on B. Stage 8 created and restored [one IPv4 address list](lib/afm-model106.mjs). | Verify the exact address. Keep the list while any rule references it and remove it last. No firewall enforcement was measured. |
| 24 | afm | Rule list | Q | F `rule-list` stopped at stage on both for a description-only example. Stage 8 retained the populated TCP accept rule referencing row 23. [Earlier AFM tests](test/rc30-afm-retests.json) used different linked rules. | Check the source address list and explicit rule placement. Remove the policy first and check traffic selection separately before enforcing the list. |
| 25 | afm | Firewall policy | Q | F `policy` stopped at stage on both for a description-only example. Stage 8 created and removed a [detached policy](public/afm-operations.mjs) referencing row 24. | Require the eligible rule list and its address list. Undo the policy before the list. Test allowed and denied traffic and prior policy restoration separately before attachment. |
| 26 | gtm | Data center | Q | I `datacenter` stopped at stage on both. [Earlier DNS merge](test/rc29-dns.json) used ASM, GTM and LTM. Stage 8 created and removed an empty data center with one description. | Verify the name is available. Qualify server links, prober selection and site failover separately. |
| 27 | gtm | DNS pool | Q | I `gtm-pool` stopped at stage on both. Stage 8 retained an [A pool with a fallback IPv4 address](lib/gtm-model106.mjs). The [earlier A pool](test/rc29-dns.mjs) used a different fixture. | Check the exact fallback address and selection mode. Remove the Wide IP first. Verify actual answers and behavior on member recovery separately. |
| 28 | gtm | Wide IP | Q | [Earlier DNS controls](RC29.md) include missing-pool rejection. Stage 8 created and removed a Wide IP referencing the existing A pool in row 27 at order 0. | Require exactly one eligible fallback A pool and retain it during rollback. Measure healthy and unavailable responses and restored zone behavior separately. |
| 29 | gtm | DNS listener | P | [Listener transaction](test/rc29-dns-transaction.json) validated and was discarded after a distinct merge syntax failure. | Verify the actual VLAN and DNS and UDP profiles. Check address conflicts, UDP answers, restoration and any separately declared TCP listener. |
| 30 | lc | Link | P | F `link` stopped at stage on both. [LC merge](test/rc41-link.json) included a data center and router address. | Confirm LC provisioning, data center and gateway reachability. Check link monitoring and reverse the link before deleting its data center. |
| 31 | lc | Inbound load balancing | C | The [link fixture](test/rc29-module-groups.mjs) declares a router. It does not measure inbound selection. | Use a controlled multi-link service. Verify selection, withdrawal, recovery and original routing after removal. |

## Additional provisioned services and endpoints

The [earlier provisioning groups](test/rc29-module-groups.mjs) and [module history](RC29.md) identify separate test environments. Check the licensed allocation and visible object types for each group. Do not infer a missing license or an MCPD decision from a stage result.

| # | Module | Task | Form | Existing evidence | Scope and next check |
|---:|---|---|:---:|---|---|
| 32 | pem | Enforcement policy | P | I `pem` stopped at stage on both. The prior PEM fixture defined a gate rule. | Validate the exact rule precedence and enabled state with PEM active. Confirm matching and fallback sessions and removal of the test rule. |
| 33 | pem | Subscriber profile | C | The prior policy fixture contains no subscriber lifecycle proof. | Verify identity lookup, matched and unmatched subscribers, expiration, fallback and removal of the test association. |
| 34 | cgnat | LSN pool | P | The members-only and NAPT controls both produced unexpected syntax during staging on the original profiles. | Test the members-only pool separately with CGNAT active. Check address overlap, assigned defaults, references and safe removal after sessions drain. |
| 35 | cgnat | Translation settings | P | I `lsn` is the NAPT variant. [Prior fixture](test/rc29-module-groups.mjs) set a port range and connection limit. | Verify the exact NAPT scope, forward and reverse mappings, bounded capacity and expiry. Confirm no test mappings remain after cleanup. |
| 36 | sslo | Topology | C | [Prior SSLO work](RC29.md) covered provisioning and package visibility. | Establish a test topology with controlled interception boundaries. Inventory every generated object and verify full recovery of the prior topology. |
| 37 | sslo | Service chain | C | [Component controls](test/rc91-sslo-components.test.mjs) model provisioning. | Attach isolated inspection services, check service order and configured failure behavior, then remove the chain and verify the original path. |
| 38 | sslo | Security policy | C | [Repeated declaration results](test/rc91-ve-sslo-triples-repeat.json) cover validation only. | Check the intended topology and trust references. Verify inspect and bypass decisions, then undo policy bindings and compare all generated configuration. |
| 39 | fps | Protection profile | P | I `fps` stopped at stage on both. The request only sets a description. | Confirm FPS allocation. Test detached creation and removal before separately qualifying listener attachment, detection and exclusions. |
| 40 | fps | Alert settings | C | [Historical profile example](public/task-evidence.mjs) supplies no alert delivery evidence. | Route a controlled, redacted test alert to a receiver. Confirm clean traffic stays quiet and verify the original notification path after undo. |
| 41 | avr | Analytics profile | Q | I `analytics` stopped at stage on both. Stage 8 created and removed a [detached profile](lib/profiles-model106.mjs) inheriting `/Common/analytics`. | Check the stock parent and exact inheritance. Verify collection and reporting from a controlled listener and check restoration of previous collection separately. |
| 42 | avr | Reporting settings | C | The prior AVR fixture inherited a profile. It contains no reporting measurements. | Compare sampling, retention, destination access and receipt counts over a known interval. Restore previous reporting settings and confirm delivery. |

## Control plane recovery and HA

| # | Module | Task | Form | Existing evidence | Scope and next check |
|---:|---|---|:---:|---|---|
| 43 | sys | Provisioning | C | [RC.94 record](HANDOFF-RC94.md) reports 12 corrected controls on B and six controls on A, all discarded. | Check license, memory and disk against the actual request. Verify startup, active levels, module services and return to original provisioning for each switch. |
| 44 | sys | Management settings | C | [Management reservation](RC91-STUDIO-POLICY.md) concerned access control. | Establish a tested recovery console. Verify address and return route reachability, interrupted-session recovery and restoration of the previous management connection. |
| 45 | auth | User role | C | [Authentication inventory](MODULE-TESTS.md) establishes reads only. | Use a disposable identity. Verify permitted and denied operations in the intended partition, revoke the grant and confirm administrative access remains available. |
| 46 | auth | Authentication provider | C | [Source discovery](MODULE-TESTS.md) did not switch the provider. | Verify a fallback sign-in first. Test provider mapping and outage behavior, restore the original source and check no test credentials remain. |
| 47 | cm | Config sync | C | [HA exercise](RC94-QUALIFICATION.md#ha-measurements) covered a fixed service and removal. | Compare pending changes and select the authoritative peer. Verify sync direction, divergent-state refusal and both original configurations after recovery. |
| 48 | cm | Failover | C | [Repeat measurements](RC94-QUALIFICATION.md#repeat-measurement-and-release-criteria) recorded planned mirrored continuity. Automatic takeover missed six of 120 new requests and showed uncertain roles on rejoin. | Treat reconnect without mirroring as expected. Measure new and established connections separately. Require a single confirmed owner and synchronized peers before resuming changes. |

## External workspace state

| # | Module | Task | Form | Existing evidence | Scope and next check |
|---:|---|---|:---:|---|---|
| 49 | ilx | Workspace | C | [Workspace lifecycle](test/rc29-ilx-lifecycle.json) found two generated archives after deletion. | Keep automated replay disabled. Demonstrate isolated restoration of both workspace files and archives, compare inventory before and after and verify cleanup. |
| 50 | ilx | Plugin | C | [Plugin trial](MODULE-TESTS.md) recorded an exception and a quarantined case. The workspace trial had no plugins. | Keep that fixture out of replay. Establish workspace recovery first. Test a known package in isolation and verify activation, removal, package inventory and restored workspace. |
