# Studio 1.07 VE qualification

This is a development record for the [original 41 VE forms](VE-BACKLOG-106.md). The installed release and its published scope remain 1.06. Results here apply to the exact fixtures on standalone TMOS 17.5.1.6 build 0.0.25. A discarded validation covers the submitted commands only. No record on this page authorizes a production change.

## What passed

**23 of 41 forms now have paired results for twenty distinct fixed changes available in the wizard.** The separate report test brings the total with paired lab evidence to 24. The table below covers the first seven configurations. The [detached file tests](#detached-file-tests) cover the iRule and template. The [CGNAT trials](#cgnat-provisioning-and-recovery) cover the two pool declarations. The [FPS profile](#fps-profile), [HTTP rule attachment](#existing-irule-attachment) and [detached GTM link](#detached-gtm-link) ran separately. The [detached per-request policy](#detached-per-request-policy) covers a separate APM example. The [status table](VE-STATUS-107.md) lists each remaining gap.

The same worker build (`9822dc0`) produced [six paired protection receipts](evidence/protection-107-live.json) and the controller produced [four DNS receipts](evidence/cache-107-live.json). The later [six controller receipts](evidence/detached-107-live.json) add the empty application service, DoS profile and linked access pair. In total **22 committed transactions across seven specific examples** restored their baselines. See the [41-row tracker](VE-STATUS-107.md) for remaining work. No larger configuration, combined change or production adapter inherits their results.

| Row | Tested scope | F5BIGIP1 | F5BIGIP2 | Outside the evidence |
| --- | --- | --- | --- | --- |
| 3 | Transparent DNS cache | Controller restored | Controller restored | Packaged delivery, profile links and DNS answers |
| 4 | Resolver with default route domain | Controller restored | Controller restored | Packaged delivery, forwarding and DNS answers |
| 6 | Empty application service, generated folder | Controller restored | Controller restored | Populated templates and packaged delivery |
| 14 | Detached bot-defense profile, strict API mitigation disabled | Linux, Windows, Docker restored | Linux, Windows, Docker restored | Application attachment, traffic mitigation and other profile settings |
| 15, 16 | One detached DoS profile shared by both forms | Controller restored | Controller restored | Dedicated DoS provisioning, listener binding and protection |
| 17, 18 | One APM policy and profile transaction | Controller restored | Controller restored | Listener, sessions, external storage and packaged delivery |
| 21 | Detached APM URL filter with the measured description | Linux, Windows, Docker restored | Linux, Windows, Docker restored | SWG provisioning, assignment and filtering |

The two additional WAF examples use new objects on isolated copies with ASM and LTM. For attachment, the compact TMSH view preserves nested settings. An independent scalar query checks the load-balancing mode. The direct policy export must stay transparent before, during and after attachment. The fixed graph has an explicit inverse. General strict service verification still returns REVIEW.

For signature settings, the original example 200000001 was installed on VE 1 but absent from the selected policy collection. The corrected example uses 200104718. Studio matches its installed revision, reads every page of the policy collection and checks enabled and staging values against the export. The numeric filter returned a paginated result, so a filtered response alone cannot establish membership. The trial removes the entire new policy. It does not edit an existing policy or prove traffic enforcement. [See the paired records](VE-STATUS-107.md#task-tracker).

For the detached LDAP example, the guest generates a temporary synthetic bind value on the isolated VE. The private file uses the root-owned shared spool. The first F5BIGIP2 import stopped at an unexpected encrypted marker and required disk recovery. The revised reader requires both components and rejects extra fields. Both fresh runs verified a missing-value rejection, the changed fields, an inverse on the changed state and an exact return to the initial inventory. No directory was contacted.

### ASM provisioning level

[F5BIGIP1](evidence/level-107-1.json) passed the nominal to minimum to nominal test with the same boot and exact original configuration. The test waits for two Active readings. It retries only if the initial interactive prompt is unavailable before entering a transaction.

[Two F5BIGIP2 attempts](evidence/level-107-2-hold.json) reached minimum. The first required a reboot. A fresh copy restarted after initial ASM provisioning and before the second trial. Four observations confirmed the prepared profile across that restart. The second trial reached Active with ASM running, but accounting for the level edit still left a difference in the SSL key section. The comparison that excludes protected fields matched. This diagnostic cannot prove the underlying value stayed the same. Neither attempt issued an inverse on the unexpected state. Both ended by returning the original disk and removing the temporary disk.

### Scheduled report interval

On both temporary copies the [first survey](evidence/report-survey-107-1.json) and [second survey](evidence/report-survey-107-2.json) returned 01071523:3 for missing mail and 01020066:3 for a duplicate report. The first committed attempt on F5BIGIP1 stopped because the recursive list omitted the scheduled report. Disk recovery discarded that attempt. The corrected test checked the direct report listing and recursive configuration independently. Each VE changed an isolated schedule from 24 to 6 hours and back. Each restored the exact original listing, deleted the report and loopback SMTP entry and matched the baseline. The receiver was closed. No delivery, retention across a scheduler boundary or traffic measurements were tested.

The [41-row regression](test/ve107-matrix.test.mjs) checks the generator, local comparisons and refusal behavior. The wizard offers a separate fixed choice on 23 rows. Of the remaining 18, **one previews a configuration file, one previews a TMSH command and 16 compare inputs locally**. The reporting example has paired lab evidence. The other 17 await paired change and rollback. The [original matrix](VE-BACKLOG-106.md) preserves the earlier classifications.

## Existing iRule attachment

[Two attended Linux controller trials](evidence/attachment-107-live.json) used the original module profiles on disposable copies. Studio verified the same HTTP service before, during and after attaching an existing return-only rule. All 96 requests reached the expected backend. Studio checked that the detached rule remained intact, removed the temporary service and compared fresh running and saved inventory with the pretrial values. See [the exact prerequisites and rollback checks](ATTACHMENT-107.md). This covers the lab MCP workflow. Browser simulations exercise the packaged controller separately.

The first F5BIGIP1 attempt stopped at inventory guard 92. The listener listed a disabled server SNI setting. The original parser rejected this field. After checking three live views, we allowed only the disabled value, restarted the disposable copy without saving, verified the baseline and repeated the full trial.

## Detached file tests

The [four controller receipts](evidence/file-107-live.json) add two fixed configurations on separate copies of both VEs. Rows 7 and 8 select the same return-only `HTTP_REQUEST` rule. Row 5 selects one detached application template with a return-only definition. Each test began with an absent target, checked the missing-delete response and ran a file verification. The attended MCP tool committed the exact declaration, checked the new object, validated its inverse on that state, removed it and verified recovery.

The first template attempt on F5BIGIP1 stopped after the merge. The recursive root listing omitted application templates, so its digest did not change. A targeted read showed the template and its generated defaults. Studio discarded that disk copy, restored the original and repeated the test on a fresh copy. The corrected check fingerprints the complete template namespace as well as the root configuration. During retention the target must match the measured defaults, and removing only that stanza must reproduce the original namespace digest. Only the successful repeat counts.

The tests excluded listener attachment, customer Tcl, application generation, service traffic and persistent saves. The wizard uses the same fixed inputs. Its local walkthrough is separate from the attended appliance tests.

After these trials both original disks were back in service, management access was restored and the temporary copies and snapshots were removed. Both reported a successful full configuration load with the original module profiles. Two final reads matched 25 of 28 pre-trial inventory entries. Both boot IDs changed as expected. F5BIGIP2’s running configuration digest also differed. A separate 21-part comparison located the difference in the protected SSL key inventory and the root digest that includes it. This difference has occurred at idle and its cause is unresolved. Both retained trials on that VE matched their own starting inventories after the inverse. Drift during a trial still blocks success.

At `7fa3954`, Chrome walked through 62 wizard tasks on disposable Windows, Linux and Docker controllers. It checked 12 fixed selections, nine distinct proposals, worker readiness, error handling, sign-out and cleanup. Docker used a local QA image layered on `9822dc0`. These browser tests did not deploy to a VE or certify a release image.

## Detached per-request policy

The [paired controller trials](evidence/request-107-live.json) used isolated copies of both VEs with only APM and LTM nominal. The [fixed file](public/file-scope107.mjs) creates an ending-reject agent, a Reject item, a Start item and the standalone policy `/Common/qa_request`. The only path leads to Reject. Leave the policy unattached.

Studio checked all four declared objects and six generated APM customization objects. MCPD validated the inverse on the changed state. Rollback removed the policy first, then Start, Reject and the ending agent. Both copies returned to their initial inventories. The missing-agent control returned `01020036:3`.

These trials cover only the fixed detached configuration. The editable comparison of subroutines stays local. Authentication, listener binding, sessions, request handling and packaged delivery remain outside this evidence.

## Detached GTM link

[Two attended controller trials](evidence/link-107-live.json) covered one exact configuration on isolated standalone copies of F5BIGIP1 and F5BIGIP2. Each copy had only GTM and LTM at nominal level with LC unprovisioned. The fixed file creates `/Common/qa_dc` before `/Common/qa_link`. The editable link preview still assumes an existing data center.

GTM saves this change automatically. Studio checked the running state and `/config/bigip_gtm.conf`, validated the inverse after creation and removed the link before its data center. Both trials restored their own running and saved baselines. [The recovery checks](LC-LAB-107.md#gtm-autosave-and-recovery) cover the two detached objects only. The trials did not exercise gateway reachability, monitoring, traffic failover, packaged delivery or a provisioned LC module.

## Single UDP listener

Use the [isolated UDP example](UDP-107.md) with GTM and LTM nominal, LC explicitly unprovisioned and a single empty VLAN. Both VEs generated the listener, its virtual server and its virtual address. Both rejected a missing DNS profile. Neither persisted this change to the GTM file. The [paired trials](evidence/udp-107-live.json) verified separate deletion of the listener, removal of generated objects and restoration of the original VLAN state. They did not test DNS answers on this isolated VLAN.

## Standalone transparent policy

With only ASM and LTM nominal, choose WAF policy and open the fixed example. It creates an unattached /Common/qa_guard on a clean standalone inventory. The controller checks its identity and transparent mode with TMSH and a temporary local export before validating deletion. The [first](evidence/waf-107-direct-1.json) and [second](evidence/waf-107-direct-2.json) real VE tests restored the original configuration. This does not validate edited policy content, an attached service or traffic. Keep management isolated throughout the transaction.

## Deploy a fixed configuration on an enrolled VE

Use standalone TMOS 17.5.1.6 build 0.0.25. For **APM → Per-request policy**, use only APM and LTM nominal. Keep the fixed policy detached. For **LC → Link**, use only GTM and LTM nominal with LC explicitly at level none. Start with no GTM links or data centers. GTM writes the change to disk automatically. For the detached protection profile, use only FPS and LTM nominal. For either CGNAT pool, use exactly CGNAT and LTM at nominal level. For the fixed attachment, detached iRule or application template, use only ASM and LTM or only APM and LTM at nominal level. For the seven command proposals in the table, use exactly APM, ASM and LTM at nominal level. The controller needs Temporal, a matching enrollment and a healthy HTTP service to check.

1. Start an empty **Configure a BIG-IP** plan. Select a task from the table, Rule attachment, DNS listener, WAF policy or a fixed file example and open **Fixed configuration tested on both VEs**.
2. Check the object names and the recovery commands. Choose **Add fixed configuration**. Your editable draft stays separate. Either DoS label selects the same change. The APM Access policy and Access profile choices both select the same linked pair. The Per-request policy choice is separate.
3. Continue to the enrolled target. Choose **Check on enrolled BIG-IP**. Review the live result, the expected change and the rollback. Creation requires an absent object. The attachment requires the exact existing rule and a listener with no rules.
4. Confirm the management address and choose **Approve and deploy** only for the displayed plan. Wait for **Running configuration changed**. For a test, choose **Roll back** on the same device and wait for **Configuration and service restored**.
5. If either operation is unconfirmed, preserve the journal and compare the device inventory and service with the baseline. Do not retry the write.

For DNS cache, resolver, empty application service, DoS and the APM pair, MCPD rejected the create and delete together. Studio requires recorded evidence of separate rollback on both VEs and checks the actual inverse against the new state before retaining the change. Live checks compare the scoped inventory and full configuration. A changed baseline stops the workflow.

## Browser deployment evidence

[Fourteen browser runs](evidence/ui-107-live.json) cover the seven fixed transactions once on each VE. The source was `69bab1b`. Chrome drove the Linux Studio controller using disposable lab enrollment and a supervised transport on isolated copies of the two actual VEs. Each receipt covers review, approval, MCP and Temporal delivery, retained state, rollback, service checks, restored state and sign-out. The supervisor confirmed the baseline under management isolation and again after release. A separate HTTP service provided continuity checks. These observations do not test customer enrollment, every packaged transport, DNS answers or security enforcement.

The first URL filter readback on F5BIGIP1 missed the generated `url-filter-type url-filter-swg-lite` field. The test stopped and the original disk was restored. Studio now checks that exact field. On F5BIGIP2 a bot setup stopped and a DNS cache run exited before applying the change. Protected SSL fields also changed during idle readings. We observed a stable reading after those changes and used fresh baselines for successful trials. No protected field was excluded from the live comparison. Interrupted attempts are excluded from the 14. The original disks and module profiles were restored, and the temporary copies and snapshots removed.

## Read the evidence

| Run | What MCPD or the appliance reported | Consequence for Studio |
| --- | --- | --- |
| [Initial](evidence/capacity-107.json) and [smaller](evidence/reduced-107.json) module profiles | Of 17 proposals per VE, the ASM + LTM original accepted all 17. The APM + LTM original accepted 12. All five SWG proposals on the second VE failed with `01071008:3`. Each accepted proposal also passed the combined inverse check. | These are discarded provisioning transactions. Disk capacity, licensing and service health must be checked separately. |
| [Six-module copy](evidence/license-107.json) | The first VE's copy accepted the provisioning request for APM, ASM, CGNAT, FPS, LTM and PEM. All three readiness indicators said yes. The TMSH prompt reported `ModuleNotLicensed::Active`. The appliance log identified an unlicensed PEM feature. | Three attempts stopped before the first object verdict. The copy was removed. The original disk was unchanged, management was restored and only the boot identifier differed from the original baseline. The next copy trial excludes this profile. The observation does not establish the second VE's entitlements. |
| [DNS cache and resolver](evidence/dns-107.json) | Both VEs rejected absent deletes with `01020036:3` and duplicate creates with `01020066:3`. Both accepted creation and rejected all four combined inverse forms for each type with `01020036:3`. | Trailing `recursive` was interpreted as an object name on both appliances. The later populated trial below disqualifies the leading `recursive` nested lookup as an absence check. The 24 discarded controls retain their original scope. |
| [Original profiles](evidence/original-107.json) | The first VE accepted the detached bot-defense example and the second accepted the APM URL filter. Both passed combined inversion and rejected duplicate creation. | The URL filter uses APM. No SWG behavior or live traffic enforcement has been demonstrated. |
| [APM controls](evidence/original-107.json) | On the APM original, linking a policy to its consuming profile corrected standalone creation errors. Both linked forms failed combined inversion with `01070295:3`. Two LDAP examples returned `01071175:3`. Two proposed per-request spellings failed during staging. Linking the SWG profile changed the rejection to `01070734:3`. | No result from either per-request spelling is an MCPD verdict. Keep these forms outside deployment. |

## Rechecking the second VE

The [first populated cache trial](evidence/cache-107-interrupted.json) used a disposable copy of the second VE. After the create, the root query `list recursive ltm dns cache transparent` returned zero rows with exit status zero. Its postcondition failed at exit 87. The supervisor withheld the inverse. The local `/Common` listing, the absolute object lookup and the full root listing each showed one matching three-line object. Removing just that stanza from the observed bytes reproduced the complete pre-create fingerprint. The trial ended by returning to the detached original disk. It earned no rollback receipt.

The revised check requires the exact bare-name object in `/Common` and the partition-qualified object in the full recursive root view. It rejects an unexpected cache in any partition, a partial view, additional properties and unreadable inventory. Deletion still requires a fresh validated inverse, a matching complete post-image and the reserved management channel.

The [first complete transparent cache receipt](evidence/transparent-107-first.json) on the second copy records separate create, post-state inverse validation and deletion. MCPD still rejected the combined proposal. This trial identified an empty `ltm dns cache global-settings { }` singleton in the global view. Its complete bytes remain in the rollback digest.

The resolver trial stopped after creation at exit 87. Local inventory contained `route-domain 0` and the full listing contained `route-domain Common/0`. Excluding the observed resolver alone reproduced the pre-create digest. A fresh trial must require both forms of that specific default. Missing, additional, incorrectly scoped or nonzero domains cannot confirm restoration. The first resolver copy was retired without issuing a blind delete.

The [boot comparison](test/original107-comparison.mjs) checks two stable readings on each side of a reboot. An early sample on the copy differed outside the SSL keys as services started. Once active, both the copy before provisioning and the restored original differed from the pre-test original only in protected passphrase representations on SSL key records. The saved files and SSL metadata matched. This locates the byte difference observed in these boots. It cannot establish equality of the protected values, reconstruct a historical digest, or exempt these fields from the transaction checks.

## Paired DNS restoration

The [four live controller receipts](evidence/cache-107-live.json) bind source `9822dc0` to two standalone copies with APM, ASM and LTM nominal. Each row below represents one independent reservation. The controller confirmed the complete configuration twice after removal and confirmed it again after management isolation ended.

| VE | Object | Create and delete in one discarded transaction | Delete from the observed post-create state | Committed result |
| --- | --- | --- | --- | --- |
| F5BIGIP1 | Transparent cache | Rejected `01020036:3` | Clean | Restored |
| F5BIGIP1 | Resolver | Rejected `01020036:3` | Clean | Restored |
| F5BIGIP2 | Transparent cache | Rejected `01020036:3` | Clean | Restored |
| F5BIGIP2 | Resolver | Rejected `01020036:3` | Clean | Restored |

A combined rejection does not establish that the inverse will fail against an existing object. These tests deliberately use disposable disks because no separate delete can be validated on the empty preimage. No production fallback retries a rejected combined transaction. The result applies only to the two named detached caches, including the measured default route domain. Packaged DNS workflows, profile references and answers to DNS queries remain unverified.

## Recheck locally

Use Node 24.18.0 from the repository root. These tests replay the committed evidence and use synthetic inventories and transports. They do not contact a BIG-IP.

```sh
node --test test/profile107.test.mjs test/access107.test.mjs test/cache107.test.mjs test/carrier107.test.mjs test/protection107.test.mjs test/combined107-exercise.test.mjs test/waf107.test.mjs
```

The [original qualification guide](MCP-QUALIFICATION.md) describes the historical scope. For new live evidence keep the two enrolled targets, command bytes, original state, separate operating environments and isolated worker receipts distinct. Verify the inverse against the actual post-change state, service continuity, original configuration and cleanup. A failed precondition or a missing acknowledgement remains unresolved until the state has been inspected.

## FPS profile

Choose **FPS**, then **Protection profile** and select the fixed example on an enrolled standalone VE with only FPS and LTM nominal. Leave /Common/qa_fraud absent. Studio does not change provisioning for you. Editing the description or adding another task leaves the tested scope.

The [attended results](evidence/fps-107-live.json) cover exactly one detached profile. Both copies rejected deletion of the absent object with 01020036:3. Studio verified the file, submitted the merge, validated the inverse against the resulting profile and deleted it. After management access returned, independent captures matched the original running and saved state of each copy. These results do not cover listener attachment, alert delivery, web traffic or client packaging.

On the first copy, readiness flags turned positive while the TMSH prompt still requested a reboot. The saved allocation already contained FPS and LTM. After restart, the initial inventory guard stopped before submission because a property query emitted a deprecation notice. Studio now recognizes that exact leading line only on scoped FPS reads and checks the complete two-profile baseline.

The first submitted merge produced a 55-line object, including generated paths, headers and cookie names. The original description-only readback check stopped. No deletion was retried. Restarting the disposable copy from its unchanged saved files restored the previous state. The corrected guard checks field order, literal values, nesting and generated value syntax. It requires identical bodies from the local, namespace and root reads, and byte-for-byte agreement outside the new stanza. The paired results cover fresh runs with that check.

### Evidence and recovery

The first VE ran the attended MCP workflow at `a54114a`, the second at `b4142ed`. Both required a restart on the disposable copy after the new allocation was saved. The two installed profiles have the same names on both VEs, but their contents differ. A trial accepts only its own measured baseline. Controller review accepts the two recorded variants and binds the selected one to the unchanged configuration through deployment and rollback. Any other baseline requires a new measurement.

Both original disks were reconnected and their temporary clones and snapshots removed. Both VEs returned to Active with a successful full configuration load. F5BIGIP1 matched its starting running and saved configuration. On F5BIGIP2 the saved files matched. The raw running digest differed after the original disk restarted. The separate comparison isolated that difference to the protected passphrase representation in SSL key objects. Key metadata, certificates, profiles and the rest of the configuration matched. This comparison does not establish key equivalence. The committed profile trials required exact raw matches on both copies.

At `494d39e`, 445 Windows and 930 Linux regression tests passed with no skips. Chrome exercised all 62 tasks, 36 typed forms, 15 fixed selections and 12 distinct proposals on disposable Windows, Linux and Docker controllers. Those browser tests performed no device writes. Live MCP deployment and rollback ran separately through the Linux lab controller.

## CGNAT provisioning and recovery

The [four attended MCP receipts](evidence/carrier-107-live.json) cover both pool declarations on both standalone VEs with CGNAT and LTM nominal. On each copy, the non-existent pool delete returned `01020036:3` before creation. Both separate post-creation inverse checks passed and the inventories matched after deletion. These are configuration tests without listener attachment or data traffic.

Rows 34 and 35 use the same pool name. They are alternative files. A passing result for one cannot authorize the other. Studio checks the effective NAPT mode explicitly, verifies the entire pool namespace, compares the rest of the running configuration byte for byte and validates the delete against the created pool. A separate controller check compares saved files, network state and LTM inventory.

On an isolated F5BIGIP1 copy, changing the provisioning levels to CGNAT and LTM produced three positive readiness flags while the console still said `REBOOT REQUIRED`. Restarting with only the running change loaded the previous ASM and LTM levels. The original saved files matched. The next run used a separate [save operation](test/carrier107-save.mjs) limited to the same supervised disposable disk, boot and previous provisioning request. After the restart, the console reported `Active` and CGNAT and LTM were nominal. The [startup and recovery check](test/carrier107-recovery.mjs) requires the requested levels, healthy services and the active console after any required reboot.

The first members-only merge exposed a difference between the proposed file and the actual listing. MCPD emitted `egress-interfaces-disabled` and reported effective mode `napt`. The first readback stopped before deletion. The copy was restarted from the saved CGNAT configuration. The corrected guard requires the observed flag and rejects an absent, repeated or enabled flag. Neither the interrupted attempt nor restarting the copy proves a successful deletion.

On a new boot, the running and saved inventories matched the stored CGNAT baseline. The members-only and NAPT merges both passed separately on F5BIGIP1, including a validated delete on the committed state and an independent inventory comparison. The module-level inverse restored ASM and LTM and the active prompt, yet the provisioning section changed. The running and saved configurations contained an extra `sys provision cgnat { }` stanza. The wizard warns about this on first activation. The original disk remains the recovery path when the inverse changes the source representation.

F5BIGIP2 reached the active CGNAT profile without a restart. Its APM and LTM levels returned after the separate inverse. That copy also acquired the empty CGNAT stanza in its running configuration. The saved files matched and an independent comparison also detected the previously observed protected SSL difference. The [two provisioning reports](evidence/carrier-107-provision.json) therefore both record `RESTORE_DRIFT`. These reports cover provisioning, separate from the four successful pool creation and deletion tests. Elapsed times indicate when observations finished, including an additional reset of the first copy. They do not estimate appliance start time.

After both runs the supervisor verified the original disks, full configuration loads, original module levels and restored management links. Both temporary disks and their snapshots were removed. The original saved files matched on both VEs. The final 28-entry check differed only in two boot IDs and F5BIGIP2’s running digest. The 21-part comparison on that original VE differed in the root digest and protected SSL key inventory only. That difference remains unexplained. No field was omitted when qualifying pool rollback.

On `a442eb8`, Chrome traversed all 62 tasks on disposable Windows, Linux and Docker controllers. It selected 14 fixed forms and checked 11 distinct proposals, including both CGNAT files. The Docker QA image used the existing controller base with the current allowlisted server, browser, library and evidence files. The first QA image omitted the updated server asset list and failed at sign-in. Rebuilding with the current server fixed the walkthrough. No browser run in this round deployed changes to a VE.

Run `node test/provisioning107.mjs` to inspect the module-level evidence. For regression testing use `node --test test/*107*.test.mjs` on Node 24. The Windows run passed all 397 of these tests. The wider Linux run also included the 1.06, plan, RC.94, task review, extended, operations, paired and MCP test groups and passed 891 tests. The Chrome walkthrough requires `--ve107 --check-linked-record --paired-files --carrier-files` to exercise the complete set of 14 selections.

## Interrupted protection exercise on the second VE

The [Linux lab record](evidence/protection-107-interrupted.json) captures a disposable copy with APM, ASM and LTM nominal. MCPD accepted the detached URL filter and bot profile, accepted each combined inverse and rejected both duplicates with `01020066:3`. The HTTP controls completed 32 requests and the TMM counter advanced by 32.

- The URL filter history reached `RESTORED`.
- The bot-defense profile reached `DISPATCHING`. The appliance showed the new object, but the guest stopped at exit 89 before confirming the rest of the configuration. The generated 83-line stanza contained 24 unindented lines. The original parser treated these as separate objects. Excluding that exact stanza in a read-only comparison still left a difference. Do not attribute the entire failure to formatting.
- The updated parser requires the exact measured profile digest before excluding the stanza. The separate sibling check remains mandatory. Only the paired lab exercise may submit this bot command with its active observer. Standalone retries remain blocked. The earlier failure and the synthetic tests contribute no passing receipts.
- The supervisor restored the original 114 GiB disk, checked its identity and saved configuration, and removed the temporary disk and snapshot. Both VEs were active with their original module allocations. No QA objects or data-plane fixtures were found on the second original. Its running digest changed across the reboot. The pre-test digest alone cannot identify the changed fields. Keep this separate from the failed check on the disposable copy.
## Recovery and repeat measurements

F5BIGIP2 also stopped once at the URL-filter review guard, once during HTTP fixture cleanup after Windows rollback, and once on a repeated inspection. No interrupted run earned a receipt. For copies with residual HTTP objects, the controller returned to the unchanged original disk. It did not replay a write against uncertain state.

Two [idle observations](evidence/idle-107.json) on the second copy, about 496 seconds apart, show a protected SSL field difference **within one boot**. The same saved files, boot and peer were still present. A third reading 103 seconds later matched the second. A later comparison around Windows cleanup again isolated the difference to protected SSL fields. The observations establish neither a fixed interval nor why the appliance refreshed those fields. Wait for stable readings and obtain a fresh baseline and reservation after drift. Never normalize away protected values for an active transaction.

The passing workers used isolated standalone APM + ASM + LTM copies. Each trial measured two 16-request controls before changing anything. Each command then had four 16-request HTTP samples and a replay refusal. The observer checked the complete generated bot stanza against its measured fingerprint and compared the rest of the configuration while the HTTP fixture was still present. In all six successful trials, the peer bytes matched even before timestamp normalization. The controller confirmed cleanup before and after releasing management isolation. Service continuity applies to the independent test service.

The [receipt matcher](lib/protection-qualification107.mjs) verifies only these exact detached commands. The attended supervisor uses a reserved copy and a test transport. The production authorization path remains closed. The real program still needs to enforce the exact profile scope and verify the full URL filter, then pass its own delivery tests before customer use.

## Separate rollback on the committed state

For each of the [six later trials](test/detached107-live.test.mjs), MCPD rejected the missing-object delete with `01020036:3`. The APM negative control targets only the profile. Each trial required a clean proposal, the expected combined refusal, exact committed readback, a clean inverse from that state, and two full baseline checks. Failure after a submit stopped the trial. The controller restored the original disk instead of retrying an uncertain write. No interrupted attempt counts toward the total.

- **Application service.** The initial readback stopped because TMOS created a folder and nested service. The next run confirmed both, then stopped at the flat-path inverse check. Both appliances rejected combined creation and nested deletion with `01020036:3`. Deleting `/Common/qa_app.app/qa_app` separately after creation also removed the folder. Studio previews this inverse for the measured example only.
- **DoS.** The initial readback missed generated metadata. The revised check requires the observed ownership and timestamp relationships. Both appliances rejected the combined proposal with `01070295:3` and restored the detached description-only example by separate removal.
- **APM.** The initial check expected two objects. The full listing contained those two plus two agents, six customization groups and three policy items. The [updated inventory check](test/linked107-inventory.mjs) requires the exact generated content and twelve matching timestamp fields. It preserves every unrelated byte and the full transaction guard. Both VEs rejected the combined proposal with `01070295:3` and accepted the separate profile-first reversal. The wizard still holds arbitrary pairs.

## Validation-only repeat on the original disks

At `eab7cd5`, each VE ran the same 14 [fixed controls](test/stage106-cases.mjs) under management isolation. The [28 observations](evidence/stage-107-controls.json) reproduce the prior staging, clean and rejection results. Four previously inconclusive responses contained failure text at validation, for the quoted iRule and the description-only application template on each VE. The diagnostic emits a category only. It could not establish a single MCPD error code or determine the cause. No combined inverse was attempted for those inputs. All transactions were discarded, both management connections were restored and all 28 baseline entries matched the preflight read.

## Paired correction checks

Both original VEs ran [the same fixed cases](test/remedy107.mjs) on TMOS 17.5.1.6 build 0.0.25. F5BIGIP1 ran ASM + LTM and F5BIGIP2 ran APM + LTM. Each run restored management access and matched the starting baseline. The supervisor discarded the command transactions and checked declarations with `load sys config verify merge`. **No objects were committed or rolled back in these checks.**

| Receipt | Commands per VE | Declarations per VE | Merge results per VE |
| --- | --- | --- | --- |
| [First run](evidence/remedy-107-controls.json) at `0764ffb` | 22 | 12 | 7 accepted, 4 rejected, 1 inconclusive |
| [Expanded run](evidence/remedy-107-exact.json) at `c541caf` | Same 22 | Same 12 plus 12 more | 15 accepted, 5 rejected, 4 inconclusive |

The two runs yielded 160 observations across both VEs. Each VE saw 46 distinct cases because the expanded run repeated the original 34 with the same outcomes. None of the 22 commands had a clean forward result, so every combined inverse was skipped. A staging error gives no MCPD verdict. A failure message at submission gives no specific cause without a confirmed code.

| Rows | Findings on the original VEs |
| --- | --- |
| 2 | Both the TCP export to port 514 and the disabled defaults passed as separate declarations. This cannot show whether returning to defaults removes a first-use stanza or stops delivery. |
| 5 | The description-only and version-bounded commands failed at submission. The module requirement stopped at staging. The description-only declaration returned `01070734:3`. Adding a definition with a return-only implementation passed, including a second variant with a presentation field. Neither exercised application generation. |
| 7–9 | The quoted HTTP_REQUEST command failed at submission with absolute and local names. The detached rule declaration passed. The two new-listener declarations each returned `01070341:3` without the rule and passed when preceded by it. A separate paired run edited the existing listener in row 9. |
| 19 | The LDAP commands stopped at staging on ASM + LTM. APM + LTM returned `01071175:3` without an administrator DN and `01071176:3` after adding it. Both VEs returned `01071176:3` for a declaration with the DN alone. Adding a temporary on-device bind value and disabling pool use passed. No directory login was attempted. |
| 20 | All five per-request type spellings stopped at staging. ASM + LTM reported an unexpected token and APM + LTM reported invalid syntax. |
| 29 | The minimal DNS listener and the wizard listener with and without its VLAN were inconclusive. The earlier discarded transaction remains separate evidence. |
| 30 | All three link commands stopped at staging. A link referencing an absent data center returned `01070178:3`. Defining the data center first passed. The editable wizard preview assumes that dependency already exists. The separate [fixed proposal](#detached-gtm-link) includes it. |
| 32, 34, 35, 39 | The PEM, CGNAT and FPS commands stopped at staging. Both VEs accepted the description-only and gate-rule PEM declarations, the members-only pool, the NAPT pool with port range `4000-5000` and both detached FPS descriptions. The NAPT range `4000:5000` was inconclusive. No merge check establishes a module entitlement or service behavior. |

Rows 7, 8, 30, 32, 34, 35 and 39 now offer **Download declaration for offline review**. Inspect the prerequisites before using the file. Only the recorded inputs have appliance results. Rows 2, 9 and 29 retain command previews. All ten previews stay out of deployment.

## ASM policy merge without a listener

On a fresh ASM and LTM copy of F5BIGIP1, Studio extracted only the policy declaration from fixture 44 and applied it as a file merge. Both the native and browser models accepted the file. [The live readback](evidence/waf-107-detached-merge.json) showed enabled before and after the JSON export, which reported blocking. The requested setting was disabled. Removing the listener from the test did not eliminate this mismatch. The separate TMSH create control preserved disabled. These observations do not establish the internal cause.

Studio validated the inverse against the committed policy, removed the policy without additional reconciliation and verified the complete original running and saved state after management access returned. The exact file remains blocked in the editor. Edits receive a separate warning and cannot inherit this result. This trial covers one VE and no client traffic.

## DNS listener transaction controls

[Both GTM and LTM copies](evidence/listener-107-controls.json) returned the same results on 11 forward and 11 combined transactions per copy. Eight forward checks passed. The other three isolated the missing VLAN (01070335:3), missing DNS profile (01020036:3) and duplicate name (01020066:3). The network and fallback pool with Wide IP passed their combined checks. All nine batches containing listener creation and deletion returned SUBMIT_FAILURE. That classification gives no specific MCPD error code. No changes were committed by this survey.

A bare listener and a complete listener both passed validation. The missing-VLAN control references a VLAN that does not exist. It does not show that every listener requires a specific VLAN. The TMSH collection reads use /Common for GTM. Adding recursive to a GTM collection query was interpreted as an object name. The full recursive root snapshot is still checked.

## Routing startup on F5BIGIP1\n\n[The disposable-copy result](evidence/routing-107-hold.json) separates command acceptance from startup. The controller validated the GTM, LC and LTM change, its inverse and their combination before committing the provisioning request. The local wrapper incorrectly expected a cleanup field on this request. The closed grant and persisted request confirmed dispatch, so the operator did not replay it.\n\nThe console reported ModuleNotLicensed::Active despite config, license and provision each reporting yes. The profile and warning persisted through a restart of the copy. Both tracked files (bigip.conf and bigip_base.conf) stayed unchanged. This is why checking only those files cannot prove provisioning recovery. No link or listener trial ran on that profile. We returned the VE to its unchanged original disk and checked ASM and LTM, the active console and exact original running and saved configuration before removing the temporary disk and snapshot. There is no committed inverse result for this combination.\n\n## Per-request policy on both originals

The [paired file checks](evidence/request-107-merge.json) used the [same four declarations](test/request107.mjs) with ASM and LTM on F5BIGIP1 and APM and LTM on F5BIGIP2. Both accepted the bare type per-rq-policy and the complete graph with a start item leading to an ending-reject agent. Both rejected the reference without its agent with 01020036:3. Replacing just the type with per-request gave an inconclusive result on both. Staging errors in the earlier command tests are separate observations.

The only path in the example leads to Reject. Keep it unattached. These earlier checks validated file merges only and made no committed change. Acceptance on the ASM profile cannot establish APM runtime support. Both targets matched their raw running and saved inventory after management access returned.

## Corrections for open tasks

- The telemetry preview now checks the supplied original settings before accepting an inverse. Default field values cannot prove that rollback will remove a previously absent stanza.
- The iRule check requires an exact existing rule and an empty attachment list. It refuses ambiguous case variants. The DNS listener check treats an explicit route domain zero as the default for address collisions.
- Both appliance exports for fixture 44 showed blocking mode despite a request for transparent mode. The editor blocks the exact merge and flags related edits. In the [two-stage offline check](test/waf107-split.test.mjs), detached creation passes. Attachment still has incomplete policy coverage even with a matching manual undo.
- The provisioning review orders SWG and URLDB changes to prevent a conflicting intermediate state and checks the entitlement needed to restore the old allocation. Platform reviews also reject address conflicts, inappropriate sync or traffic groups and untested sign-in fallback. A role and partition change now restores as one assignment.

These are local checks. None supplies the missing paired deployment receipts for the other 23 tasks.

## Rechecking the offline model

The Rust regression checks that the pinned offline engine fails the direct LDAP transaction before staging. It reports a generic transaction failure. The wizard supplies the recorded missing-DN explanation using the real TMSH evidence. The corresponding two-field declaration remains under review.

Recheck the remaining focused cases with Node and Rust from the repository root.

```sh
node --test test/remedy107-live.test.mjs test/remedy107-exact.test.mjs test/stage107-live.test.mjs test/ui107-live.test.mjs test/ui107-receipt.test.mjs test/ve107-status.test.mjs test/detached107-live.test.mjs test/ve107-matrix.test.mjs test/access-task-review.test.mjs test/cache107-lifecycle.test.mjs test/cache107-live.test.mjs test/original107-comparison.test.mjs test/protection-qualification107.test.mjs test/module106-survey.test.mjs
cargo test --manifest-path offline/Cargo.toml --locked --offline --test ldap107
```
