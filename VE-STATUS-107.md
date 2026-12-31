# Studio 1.07 VE status

**Twenty-one specific examples completed a committed change and rollback on both VEs.** They relate to 24 of the [41 original open forms](VE-BACKLOG-106.md) because rows 7 and 8 select the same declaration, rows 15 and 16 issue the same command and rows 17 and 18 run as a linked pair. The other 17 forms lack a paired result. The scheduled report example has a paired lab result but remains outside the 23 fixed wizard choices. None of these results grants general production deployment.

In the 1.07 development wizard, use [Add fixed configuration](VE-QUALIFICATION-107.md#deploy-a-fixed-configuration-on-an-enrolled-ve) on the 23 rows marked **Paired**. Changes to names, values, bindings or combinations still require separate qualification.

## Latest workflow checks

At `1d31bab` Linux passed 1,296 tests without skips. The serial Windows run passed 176 tests with seven skips. Two LDAP mock tests failed during a parallel run and passed together on retry. The cause was unconfirmed. The [Chrome walkthrough](test/qa-ui106.md) exercised 62 tasks, 36 typed forms and 23 fixed selections on each of Windows, Linux and Docker. Those runs used disposable controllers and simulated deployment. The attended tests below used the Linux controller on isolated copies of F5BIGIP1 and F5BIGIP2, running TMOS 17.5.1.6 build 0.0.25.

| Additional lab example | Live result on both VEs | Why it stays separate from broader deployment |
| --- | --- | --- |
| [DNS service](evidence/listener-107-live.json) | Each copy answered eight UDP and eight TCP requests. Both were silent before and after. Running and saved state matched after rollback. | The editable draft creates one listener. The lab used six commands in three commits. The [local crash tests](LISTENER-107.md#interrupted-transactions) use simulated observations. |
| Separate WAF service merge on [VE 1](evidence/waf-107-split-1.json) and [VE 2](evidence/waf-107-split-2.json) | The policy export matched across attachment and detachment. The six service objects were removed before deleting the new policy. | The original combined merge still produces the wrong mode. Traffic enforcement remains unverified. |

## What counts

- [14 browser deployments and rollbacks](evidence/ui-107-live.json) passed on one build, once per example per VE. These repeat the same seven proposals as the earlier trials. They cover Chrome and the Linux controller in an attended lab.
- At `9822dc0`, the [two DNS examples](evidence/cache-107-live.json) ran once per VE through the controller. The [two protection examples](evidence/protection-107-live.json) ran once per VE on Windows, Linux and Docker. That gives **16 verified changes and rollbacks** across four examples. The HTTP checks measured a separate service.
- The [six additional controller transactions](evidence/detached-107-live.json) covered the detached DoS profile (`1b044d7`, `756c4aa`), empty application service (`8bcedb5`, `f882040`) and linked APM pair (`f882040`). This gives **22 committed transactions with verified rollback** before the browser rerun. The [receipt checks](test/detached107-receipt.mjs) count a two-command APM transaction once.
- Those seven proposals used isolated copies with APM, ASM and LTM on TMOS 17.5.1.6 build 0.0.25. **Paired** below means the exact example was restored on both copies. A discarded check made no lasting change. A staging failure gave no MCPD verdict. The [qualification notes](VE-QUALIFICATION-107.md) cover interrupted runs and profile limits.

- [Four attended file merges and rollbacks](evidence/file-107-live.json) cover the two detached declarations on copies of the original profiles. Each ran with ASM and LTM on F5BIGIP1 and APM and LTM on F5BIGIP2. They used Studio’s lab MCP tool. The browser tests for those selections ran separately without live deployment.

- [Four additional CGNAT trials](evidence/carrier-107-live.json) committed and removed the members-only and NAPT pools separately on both VE copies. The wizard does not provision CGNAT automatically.

- [Two attended FPS trials](evidence/fps-107-live.json) created and removed the detached protection profile. Studio checked the generated fields against all three inventory views and confirmed that the two installed profiles remained unchanged.

- [Two attended iRule attachments](evidence/attachment-107-live.json) covered an existing HTTP service. Each VE returned the expected response 16 times before attachment, 16 times with the rule and 16 times after detachment. Studio checked that the rule still existed before removing the test service.

- [Two detached link trials](evidence/link-107-live.json) created the data center and its link on GTM and LTM copies with LC unprovisioned. Studio checked the generated fields, validated the inverse on the changed state and confirmed restoration of the running configuration and GTM autosave after rollback.

- [Two detached APM policy trials](evidence/request-107-live.json) checked the four declared objects and the generated customization objects on APM and LTM copies. Both restored their original inventories. The policy stayed unattached.

Of the **18 open rows** without a deployable fixed choice, one previews a `bigip.conf` declaration (32), one previews a command (2) and 16 compare inputs locally. These previews remain outside deployment.

The [first correction checks](evidence/remedy-107-controls.json) covered 34 cases per VE. The [expanded run](evidence/remedy-107-exact.json) repeated those 34 and added 12 declarations. Both VEs accepted the same 15 of 24 declarations for merge validation. No command passed the forward check in either run. [See the paired outcomes](VE-QUALIFICATION-107.md#paired-correction-checks) for the rejected and inconclusive cases. Neither run committed a change or demonstrated rollback.

## Task tracker

Numbers and names follow the original backlog. Gaps in numbering preserve its references.

| Row | Module | Task | Recorded result | Still needed |
| --- | --- | --- | --- | --- |
| 2 | analytics | Telemetry export | Both VEs accepted the TCP export and disabled defaults as separate declarations. Earlier discarded command checks also passed. A [local guard](test/telemetry107-repeat.mjs) distinguishes a repeat edit of an existing empty stanza from first use. | Restore an initially absent stanza exactly. Verify delivery starts and stops. |
| 3 | ltm-dns | Cache | **Paired** transparent cache creation and separate removal. | Test packaged delivery, profile attachment, hits and expiry. |
| 4 | ltm-dns | Resolver | **Paired** resolver creation and separate removal with default route domain. | Test packaged delivery, forwarding, DNS answers and upstream loss. |
| 5 | app | Template | **Paired** detached template with a return-only definition. The description-only declaration returned `01070734:3`. | Install a versioned template, compare generated objects and verify uninstall. |
| 6 | app | Application service | **Paired** empty service and generated folder removed via the nested service name. | Test populated templates and packaged delivery. |
| 7 | ltm | iRule | **Paired** return-only HTTP_REQUEST declaration. Both copies retained the exact body, then removed the rule. | See row 9 for attachment. Check packaged delivery. |
| 8 | irules | Rule reference | **Paired** with row 7. The separate missing-rule listener control returned `01070341:3`. | Verify partition lookup, collision handling and removal of the intended rule only. |
| 9 | irules | Rule attachment | **Paired** [existing rule on an initially empty HTTP listener](ATTACHMENT-107.md), verified detachment and 96 successful requests across both VEs. | Check other listeners, multiple rules, ordering and packaged delivery. |
| 10 | asm | WAF policy | **Paired** direct creation of one detached transparent policy. Both ASM trials checked policy identity and mode. A [detached file merge](evidence/waf-107-detached-merge.json) on F5BIGIP1 also read back blocking after requesting disabled. The exact file is blocked. Explicit TMSH creation on [F5BIGIP1](evidence/waf-107-direct-1.json) and [F5BIGIP2](evidence/waf-107-direct-2.json) preserved transparent mode. Direct deletion restored both baselines. | Publish a populated policy, verify active content and traffic, then restore the original revision. |
| 11 | asm | Policy attachment | **Paired** separate policy creation, six service objects, applied fields, transparent export and inverse checks on [VE 1](evidence/waf-107-projected-1.json) and [VE 2](evidence/waf-107-projected-2.json). | Fixture 44 still changes the requested mode and stays blocked. Verify traffic and existing bindings separately. |
| 12 | asm | Signature settings | **Paired** enabled signature 200104718 with staging off on a new detached policy. Checked export, installed revision, membership and removal on [VE 1](evidence/waf-107-signature-1.json) and [VE 2](evidence/waf-107-signature-2.json). | Existing policies, alarm and block actions and traffic remain unqualified. |
| 14 | security | Bot defense | **Paired** detached profile with strict API mitigation disabled on all three platforms. | Verify parent and listener changes, enabled mitigation, challenges, exemptions and rollback. |
| 15 | afm | DoS profile | **Paired** detached description-only profile with separate removal. | Verify DoS provisioning, dependencies, listener attachment and recovery. |
| 16 | security | DoS protection | **Paired** through the same profile as row 15. | Test thresholds and availability on controlled traffic, then restore the original binding. |
| 17 | apm | Access policy | **Paired** linked creation, all 13 generated objects confirmed, then separate reversal. | Check allow, deny and timeout branches on a listener. |
| 18 | apm | Access profile | **Paired** with row 17. The profile was removed before the policy. | Check sign-in, sign-out, logging and recovery of existing sessions. |
| 19 | apm | AAA server | **Paired** both [VE 1](evidence/ldap-107-1.json) and [VE 2](evidence/ldap-107-2.json) rejected a missing bind value with `01071176:3`. Each accepted the fixed unattached LDAP server, returned an encrypted value and restored all three inventory views after deletion. | A random placeholder has no directory account. Directory authentication, failure handling and appliance log contents were outside the trial. |
| 20 | apm | Per-request policy | **Paired** [detached reject-only policy](evidence/request-107-live.json) with both items and the explicit ending agent. MCPD rejected a missing agent with 01020036:3. | Keep the example unattached. Authentication, sessions, request behavior and editable subroutine changes remain unverified. |
| 21 | swg | URL filter | **Paired** detached APM filter with a description on all three platforms. | Provision SWG and test categories, fallback and restoration of the assigned filter. |
| 22 | swg | Access profile | The APM original rejected both standalone and linked profiles. | Confirm SWG allocation, associations and authentication. Restore the previous gateway binding. |
| 29 | gtm | DNS listener | **Paired** [standalone UDP listener](evidence/udp-107-live.json). The controller checks the generated virtual server and address. The saved GTM file must stay unchanged. Both tests validated removal after creation and restored the original VLAN state. | The [dual-protocol service](evidence/listener-107-live.json) used a different configuration. Traffic on this listener, editable settings and arbitrary VLANs remain unverified. |
| 30 | lc | Link | **Paired** [data center and detached GTM link](LC-LAB-107.md). Both VEs rejected the standalone link with `01070178:3`. The fixed file creates its data center first. Rollback removes the link first. | Verify LC entitlement, gateway reachability, monitoring and routing failover separately. |
| 31 | lc | Inbound load balancing | No measured multi-link selection. | Test selection, withdrawal and recovery. Restore the original routing. |
| 32 | pem | Enforcement policy | Both VEs accepted the gate rule declaration. The commands failed staging and the six-module copy reported an unlicensed PEM feature. | Confirm entitlement and startup, then verify rule order, session behavior and removal. |
| 33 | pem | Subscriber profile | The policy example did not exercise subscriber state. | Verify licensed identity lookup, unmatched sessions, expiry and association cleanup. |
| 34 | cgnat | LSN pool | **Paired** detached members-only pool with effective NAPT mode and disabled egress interfaces. | Test mapping, overlap and removal after sessions drain. |
| 35 | cgnat | Translation settings | **Paired** detached NAPT pool with ports `4000-5000` and client limit 100. | Verify port limits, both mapping directions, expiry and cleanup. |
| 36 | sslo | Topology | Earlier checks covered provisioning and package visibility. | Verify interception boundaries, generated objects and complete topology recovery. |
| 37 | sslo | Service chain | Only component prerequisites were modeled. | Verify service order, failure handling and restoration of the original path. |
| 38 | sslo | Security policy | Declaration checks were validation only. | Test trust references, inspection and bypass decisions. Remove bindings and compare generated state. |
| 39 | fps | Protection profile | **Paired** detached profile created from a file on FPS and LTM. Both copies returned to their exact pre-merge state. | Check listener behavior, exclusions, alert delivery and packaged execution. |
| 40 | fps | Alert settings | No measured delivery to an alert receiver. | Verify redacted delivery, quiet clean traffic and restoration of the receiver. |
| 42 | avr | Reporting settings | **Lab only** [F5BIGIP1](evidence/report-107-1.json) and [F5BIGIP2](evidence/report-107-2.json) restored the 24-hour schedule after changing it to 6 hours and removed both temporary objects. The direct query found the schedule omitted by the recursive listing. | Test retention past the next run, sampling, counts and delivery before enabling deployment. |
| 43 | sys | Provisioning | After two interrupted trials, [F5BIGIP1](evidence/level-107-1.json) returned from ASM minimum to nominal with both configuration views restored. The earlier runs required disk recovery. [F5BIGIP2](evidence/level-107-2-hold.json) required a reboot on the first copy. Restarting a second prepared copy before the trial restored service readiness, but the level change also altered a protected SSL key field. Both required disk recovery. Both VEs started CGNAT and LTM on copies. Returning CGNAT to none left an extra provisioning stanza on both copies. See the [inverse results](evidence/carrier-107-provision.json). The [GTM, LC and LTM profile](evidence/routing-107-hold.json) reported ModuleNotLicensed on F5BIGIP1, including after restart. On [F5BIGIP2](evidence/routing-107-restart.json) the reverse request showed APM and LTM ready, but GTM and LTM were active again after restart. SWG capacity and PEM licensing remain open. | Verify resources, startup, service health and restoration for each requested switch. |
| 44 | sys | Management settings | Temporary isolation exercised management access. | Test a static address and route change with console recovery and reconnection. |
| 45 | auth | User role | Inventory reads only. | Change a disposable identity, verify allowed and denied operations, then revoke access. |
| 46 | auth | Authentication provider | Provider discovery only. | Check fallback login, provider failure, role mapping and restoration of the old provider. |
| 47 | cm | Config sync | HA trials synchronized and removed a fixed service. | Verify direction, refusal of conflicting changes and recovery of each peer’s baseline. |
| 48 | cm | Failover | Planned mirrored handoff passed. Automatic takeover missed 6 of 120 new requests. | Confirm a single owner on rejoin and restore original ownership. Expect reconnects without mirroring. |
| 49 | ilx | Workspace | Two generated archives remained after deletion. | Keep replay disabled until isolated recovery restores both workspace and archive inventory. |
| 50 | ilx | Plugin | A prior exception put the fixture on hold. | Prove workspace recovery first. Check isolated activation, removal and package inventory. |
