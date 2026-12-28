# Studio 1.06 wizard coverage

The [catalog](public/change-wizard.mjs) has 79 named tasks. Seventeen use the original Rust and WebAssembly transaction model. **18 of the 62 additional forms have paired deployment and rollback records.** Each qualified form is limited to a single operation on the measured profile. Statistics is read-only, 41 VE changes remain open and two vCMP forms require hardware.

| Status of the 62 additional forms | Count | Scope |
| --- | ---: | --- |
| Qualified change | 18 | Ten forms on the original standalone profiles and eight detached-object forms on the five-module profile |
| Read-only measurement | 1 | Statistics compares supplied samples. The lab measured one virtual server. |
| Outstanding VE change | 41 | 18 command previews and 23 local comparisons. See the [task matrix and remedies](VE-BACKLOG-106.md). |
| Outside VE scope | 2 | vCMP Guest and Resource allocation |

Counts refer to wizard forms. Two labels can share a command. A preview, a discarded transaction and an observed commit followed by rollback provide different evidence. Every actual target still needs a fresh inventory check, an exact inverse and a service check.

## How to check a draft

Choose **Configure a BIG-IP**, open all modules and select a task. On a typed form choose **Use example values**, then **Practice inverse and readback checks offline**. **Run worked example** uses synthetic inputs. **Check draft against listings** compares the current draft with sanitized before and after snippets. Keep keys, credentials, policy exports and full appliance listings out of the examples. Editing inputs clears the result. Neither check submits a command.

On a comparison form, open **Compare settings and review recovery**. Replace the example JSON with sanitized settings and choose **Compare settings**. Review the changes, blockers, warnings and recovery requirements. The result is local to this tab. These comparisons cannot issue deployment receipts. The WAF builder can separately inspect the active draft.

## Qualified single changes

The [stage 6](evidence/extended-106-live.json) and [stage 7](evidence/additional-106-live.json) trials each covered five forms in 12 runs containing 30 individual deployments and rollbacks. Both used standalone TMOS 17.5.1.6 build 0.0.25 with nominal LTM plus either ASM or APM alone. Windows, Linux and Docker each exercised both profiles.

| Stage | Forms | Measured boundary |
| --- | --- | --- |
| 6 | DNS profile, Chain reference | Detached DNS profile inheriting the default parent, or a detached client SSL profile with the built-in certificate, key and chain. Test DNS responses and TLS handshakes separately. |
| 6 | NTP, Logging, Category | One time source, one system remote log destination on port 514 or an empty URL category. Check actual clock synchronization, log delivery and URL matching separately. |
| 7 | DNS resolvers | One IPv4 replacement. F5BIGIP1 restored an empty list and F5BIGIP2 restored the existing single resolver. Check lookup and management connectivity separately. |
| 7 | Database settings | Disable automatic URL database downloads and restore the original enabled status. Enabling is available only as that inverse. |
| 7 | Partition, Traffic group, Device group | Empty partition with the default route domain, detached traffic group or empty sync-only device group. The trials covered removal of generated sandbox state. Membership, trust, failover and tenant contents remain outside scope. |

### Eight additional detached objects

The [stage 8 record](evidence/module-106-live.json) covers **only standalone TMOS 17.5.1.6 build 0.0.25 with AFM, ASM, AVR, GTM and LTM at nominal level and all other modules inactive**. The tests used isolated disposable copies of both VEs. The three groups ran on each copy from Windows, Linux and Docker. Those 18 runs contained 48 deployments followed by rollback, six per form. The records include readback, replay rejection, management restoration and matching baselines. The HTTP checks measured continuity of the independent lab service.

Each wizard request contains one creation. The tests kept prerequisite objects in place across separate requests and removed them in reverse order. The scope excludes attaching these objects to customer traffic and changing an existing object.

| Group | Qualified forms | Dependencies and limits |
| --- | --- | --- |
| [BIG-IP DNS](lib/gtm-model106.mjs) | Data center, DNS pool, Wide IP | Empty data center, fallback IPv4 A pool and one Wide IP referencing the existing eligible pool at order 0. Remove the Wide IP before the pool. No listener, DNS answer or site failover measurement. |
| [AFM](lib/afm-model106.mjs) | Address list, Rule list, Firewall policy | One IPv4 address, one TCP accept rule referencing the list and one detached policy referencing the rule list. Remove the policy first and the address list last. Firewall enforcement remains untested by this sequence. |
| [Reporting](lib/profiles-model106.mjs) | Analytics profile, Logging profile | Inherit the stock analytics profile or create a description-only security logging profile. Each was removed before the next request. Collection, sampling and delivery require separate tests. System remote logging is a different task. |

## Discarded surveys and held command previews

The [initial survey](evidence/extended-106-initial.json) and [follow-up](evidence/extended-106-corrections.json) together covered 41 examples per original VE. A stage failure or inconclusive result provides no MCPD verdict. The later [five-module survey](evidence/module-106-survey.json) ran 15 fixed cases per copy. Both copies accepted all 15 forward proposals and 11 combined proposals. The other four combined proposals failed on each copy. These tests discarded the transactions, so a combined failure describes validation of creation and deletion together. It leaves the separate post-commit inverse unresolved.

| Forms | Current boundary |
| --- | --- |
| DNS Cache, Resolver, Application service | Three paired combined failures with `01020036:3`. Verify each removal against its actual post-create inventory and compare the restored state. The cache types differ from system DNS resolver settings. |
| DoS profile, DoS protection | These forms share the fourth failing proposal. Both copies returned `01070295:3` for the combined transaction. DoS was not separately provisioned. Verify the required allocation, removal and listener recovery. |
| Telemetry export | A missing original stanza can prevent exact restoration. Held before first use. |
| Access policy, Access profile | A separate [historical APM test](test/rc88-access-live.json) returned `01070295:3` during combined reversal. Both forms can compare paired object readback. Verify profile removal before policy removal. |
| DNS listener, Link | Check DNS or Link Controller allocation, dependent objects, DNS answers and recovery of routing behavior. |
| iRule, Rule reference, Rule attachment | Fixed rule examples only. Inline rule staging failed. No arbitrary Tcl or activation proof. |
| URL filter, Protection profile, Enforcement policy, LSN pool, Translation settings | Module-specific dependencies, effective behavior and paired restoration remain open. |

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
| Shared security | Bot defense | [The parent-profile command](evidence/extended-106-corrections.json) returned MCPD `01020036:3` on ASM + LTM and stopped at staging on APM + LTM. A different [detached control](test/module106-survey.mjs) with strict API mitigation disabled passed forward and combined validation on both copies. Verify the intended parent, browser challenges, API exclusions and committed restoration. |
| Analytics | Statistics | Read-only. [Stage 7](evidence/idle-106-http.json) reconciled 384 requests and connections in 12 intervals. [Stage 8](evidence/module-106-http.json) reconciled another 576 of each in 18 intervals. The local comparison checks supplied readings, resets and failure limits. No deployment or inverse is involved. |
| Application services | Template | [Template creation](evidence/extended-106-corrections.json) was inconclusive on both VEs. The separate `template none` service failed combined validation with `01020036:3`. Pin the template and inputs, compare generated objects and verify ownership and removal. |

## Local comparisons from a source checkout

Use Node 24 and pass UTF-8 JSON on standard input, up to 1 MiB. These commands have no transport or deployment rights.

- `node scripts/review-106.mjs waf-example` replays the fixed detached transparent policy and its inverse through the offline worker. The second historical ASM test used a temporary copy.
- `node scripts/review-106.mjs waf-draft` compares the Studio builder's compiled JSON with that fixture's name and enforcement mode. The service merge returned blocking mode when transparent mode was requested. Full policy content, traffic, attachment and customer rollback remain unverified.
- `node scripts/review-106.mjs fixed-rule` takes an object with string fields `commands` and `before`. The only rule body is the fixed HTTP return example. For an offline readback comparison also supply `post`, `restored` and `undo`. See [sanitized inventory examples](test/fixed-rule106.test.mjs). This compares supplied listings without executing Tcl or TMSH.

A held WAF comparison exits with status 2. Invalid input exits with status 1. A completed comparison cannot authorize an appliance action.
