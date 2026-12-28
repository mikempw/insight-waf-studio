# Studio 1.06 wizard coverage

The [catalog](public/change-wizard.mjs) has 79 named tasks. Seventeen use the existing Rust and WebAssembly transaction model. Of the 62 additional tasks, 36 now have typed command previews, 24 have local settings comparisons, and two require vCMP hardware. Catalog coverage counts forms. A command preview does not prove acceptance, reversibility or service behavior.

Ten single-operation forms have paired deployment records. See the [remaining 50 VE forms](VE-BACKLOG-106.md) for individual limitations and remedies. The two hardware-only forms are separate.

## How to check a draft

Choose **Configure a BIG-IP**, open all modules and select a task. On a typed form choose **Use example values**, then **Practice inverse and readback checks offline**. **Run worked example** uses synthetic inputs. **Check draft against listings** compares the current draft with sanitized before and after snippets. Keep keys, credentials, policy exports and full appliance listings out of the examples. Editing inputs clears the result. Neither check submits a command.

On a comparison form, open **Compare settings and review recovery**. Replace the example JSON with sanitized settings and choose **Compare settings**. Review the changes, blockers, warnings and recovery requirements. The result is local to this tab. These comparisons cannot issue deployment receipts. The WAF builder can separately inspect the active draft.

## Command previews

The [first paired survey](evidence/extended-106-initial.json) and [follow-up](evidence/extended-106-corrections.json) contain 41 examples per VE. They tested discarded TMSH transactions. A staging failure or inconclusive result means that the test did not establish an MCPD verdict. Combined validation checks the forward commands with their inverses in one transaction. It does not establish restoration after a commit.

| Forms | Current boundary |
| --- | --- |
| DNS profile, Chain reference, NTP, Logging, Category | Single-operation model. See the live qualification record separately. A detached profile or empty category cannot establish traffic behavior. |
| DNS Cache and Resolver, Application service | Both VEs rejected combined rollback with `01020036:3`. The cache types are distinct from system DNS resolver settings. |
| DNS resolvers | One replacement IPv4 resolver. F5BIGIP1 restored an empty list and F5BIGIP2 restored one existing resolver. Name resolution requires separate testing. |
| Database settings | Disable automatic updates and restore the original enabled status. |
| Telemetry export | A missing original stanza can prevent exact restoration. Held before first use. |
| Partition, Traffic group, Device group | Detached empty traffic group, empty sync-only device group or empty partition. Includes APM-generated sandbox recovery. Excludes membership, trust, failover and tenant contents. |
| Access policy, Access profile | The recorded combined recovery failure `01070295` prevents an inverse preview. Both forms can compare the paired object readback. |
| Address list, Rule list, Firewall policy, DoS profile, DoS protection | The ASM profile accepted the address-list control. The DoS inverse failed there. Provisioning and dependent rules require separate evidence. |
| DNS pool, Wide IP, Data center, DNS listener, Link | Require the corresponding DNS or Link Controller allocation, dependent objects, answer checks and recovery of routing behavior. |
| iRule, Rule reference, Rule attachment | Fixed rule examples only. Inline rule staging failed. No arbitrary Tcl or activation proof. |
| Analytics profile, Logging profile, URL filter, Protection profile, Enforcement policy, LSN pool, Translation settings | Module-specific dependencies, effective behavior and paired restoration remain open. Logging profile is a security profile, distinct from system remote logging. |

## Comparison and hardware limits

The 24 [local comparisons](public/task-comparison.mjs) below cover selected settings and recovery requirements. Both vCMP entries are excluded from VE qualification.

The records cover TMOS 17.5.1.6 build 0.0.25. The [original profiles](HANDOFF-RC94.md#paired-results) were ASM + LTM and APM + LTM. [Separate provisioning groups](RC29.md#apm-session-enforcement-and-module-coverage-steps-5-and-6) allowed additional checks. SWG and URL database provisioning together failed with `01071ad3`. Switching profiles requires checking the resulting modules and restoring the original state. A discarded transaction cannot demonstrate either.

| Module | Task | Existing control and remaining qualification gap |
| --- | --- | --- |
| ASM | WAF policy | [Both ASM trials](MCP-QUALIFICATION.md#waf-declarations-and-applied-state) checked policy identity and mode. The second used a temporary disk. Verify populated JSON import, publication, full readback and restoration. |
| ASM | Policy attachment | [Fixture 44](MCP-QUALIFICATION.md#waf-declarations-and-applied-state) requested disabled enforcement but read back enabled and blocking. Keep that proposal blocked. Verify the exact binding, effective mode and traffic after attachment and undo. |
| ASM | Signature settings | [Offline builder checks](test/waf-builder-scope.test.mjs) cannot establish the installed signature set. Compare revisions, staging and overrides on the VE and replay allowed and blocked requests before and after restoration. |
| APM | AAA server | [LDAP control 10](test/rc29-apm-controls.json) passed merge with a temporary bind value. Both VEs refused to stage [the credential-free LDAP command](evidence/extended-106-corrections.json). Qualify protected binds, denial, failover and credential cleanup. |
| APM | Per-request policy | The [session policy](test/rc29-apm-session.conf) exercised login. [Neither VE staged the per-request command](evidence/extended-106-corrections.json). Verify supported syntax, request-level branches, denial and removal with an active parent session. |
| System | Provisioning | [After expanding /appdata](HANDOFF-RC94.md#paired-results), all 12 previously rejected combinations validated on F5BIGIP2 and six controls passed on F5BIGIP1. All were discarded. Each actual switch needs licensed startup, service checks and recovery of the original levels. |
| System | Management settings | The [reservation exercise](RC91-STUDIO-POLICY.md) tested controller access without changing the management route. Verify reachability through an address or route change and demonstrate recovery if the session drops. |
| HA | Config sync | [HA trials](RC94-QUALIFICATION.md#ha-measurements) synchronized the fixed service and its removal. A general sync needs source selection, checks for divergent unsaved changes and comparison of both restored peers. |
| HA | Failover | [Repeat trials](RC94-QUALIFICATION.md#repeat-measurement-and-release-criteria) passed planned mirrored handoff. Reconnect without mirroring is expected. Automatic takeover missed 6 of 120 new requests, timed out established clients and produced uncertain roles on rejoin. Confirm election before further writes. |
| Authentication | User role | [Authentication inventory](MODULE-TESTS.md) established read access. Validate an isolated role grant, permitted and denied operations, revocation and continued administrative access. |
| Authentication | Authentication provider | [Source discovery](MODULE-TESTS.md) did not switch providers. Exercise a provider outage, fallback login, role mapping and restoration of the previous source. |
| SSLO | Topology | [The VE had the SSLO package but no installed topology](RC29.md#apm-session-enforcement-and-module-coverage-steps-5-and-6). Verify interception boundaries and restoration of all generated objects. |
| SSLO | Service chain | [SSLO examples](test/rc91-sslo-components.test.mjs) model a provisioning stanza. Exercise service ordering, bypass and failure behavior with actual inspection endpoints and undo the chain. |
| SSLO | Security policy | [Repeated declarations](test/rc91-ve-sslo-triples-repeat.json) establish validation outcomes. Verify policy attachment, certificate handling and inspect or bypass decisions on a working topology. |
| PEM | Subscriber profile | The [PEM fixture](test/rc29-module-groups.mjs) defines a policy rule. Verify subscriber identification, matched and unmatched sessions, expiration and fallback after removal. |
| AVR | Reporting settings | The [AVR control](test/rc29-module-groups.mjs) inherits a profile. Measure sampling, report delivery, retention and recovery of the previous settings. |
| iRules LX | Workspace | [An empty workspace](test/rc29-ilx-lifecycle.json) left two archives after deletion. Keep dry runs disabled until source files and archive state can be compared and restored. |
| iRules LX | Plugin | [The plugin case](MODULE-TESTS.md) hit an exception and was quarantined. The [workspace trial](test/rc29-ilx-lifecycle.json) had zero plugins. Keep replay disabled pending isolated plugin installation, execution and complete recovery. |
| Link Controller | Inbound load balancing | [The link merge](test/rc41-link.json) validated a data center and router address. Test inbound selection, withdrawal on link loss, recovery and removal of the routing change. |
| SWG | Access profile | [The explicit profile](evidence/extended-106-corrections.json) failed at staging on ASM + LTM. MCPD rejected it on APM + LTM with `01071146:3`. Verify SWG provisioning, profile dependencies, authentication, category enforcement and restored attachment. |
| FPS | Alert settings | [The anti-fraud fixture](test/rc29-module-groups.mjs) set a description only. Confirm a controlled alert reaches its receiver, clean traffic stays quiet and rollback restores routing. |
| vCMP | Guest | [Merge accepted a guest declaration](test/ve-verdicts.json), but [both VEs lacked vCMP allocation](RC29.md#inventory). Guest creation and removal require a compatible host. Outside scope. |
| vCMP | Resource allocation | [First VE](test/rc29-inventory-asm.json) and [second VE](test/rc29-inventory-apm.json) reported `VE_NO_ALLOCATION`. Per-slot placement, capacity and resource reclamation require vCMP hardware. Outside scope. |
| Shared security | Bot defense | [The parent-profile command](evidence/extended-106-corrections.json) returned MCPD `01020036:3` on ASM + LTM and failed at staging on APM + LTM. Resolve the parent, then test browser challenges, API exclusions and restoration. |
| Analytics | Statistics | Read-only. [Paired HTTP measurements](evidence/idle-106-http.json) reconciled 384 requests in 12 intervals. The local comparison checks supplied readings, including resets and failure limits. There is no deployment or inverse. |
| Application services | Template | [Template creation](evidence/extended-106-corrections.json) was inconclusive on both VEs. The separate `template none` service failed combined validation with `01020036:3`. Pin the template and inputs, compare generated objects and verify ownership and removal. |

## Local comparisons from a source checkout

Use Node 24 and pass UTF-8 JSON on standard input, up to 1 MiB. These commands have no transport or deployment rights.

- `node scripts/review-106.mjs waf-example` replays the fixed detached transparent policy and its inverse through the offline worker. The second historical ASM test used a temporary copy.
- `node scripts/review-106.mjs waf-draft` compares the Studio builder's compiled JSON with that fixture's name and enforcement mode. The service merge returned blocking mode when transparent mode was requested. Full policy content, traffic, attachment and customer rollback remain unverified.
- `node scripts/review-106.mjs fixed-rule` takes an object with string fields `commands` and `before`. The only rule body is the fixed HTTP return example. For an offline readback comparison also supply `post`, `restored` and `undo`. See [sanitized inventory examples](test/fixed-rule106.test.mjs). This compares supplied listings without executing Tcl or TMSH.

A held WAF comparison exits with status 2. Invalid input exits with status 1. A completed comparison cannot authorize an appliance action.
