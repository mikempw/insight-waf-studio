# RC.91 offline review progress

## Paired warning corrections and synthetic client checks

The [paired correction receipt](test/rc91-ve-warning-fixes.json) records 26 verify-merge submissions on each VE after the original 1,999-file run. Each warning retains its own comparison. Seven monitor corrections share a destination file with another correction, leaving 19 distinct corrected files across the set. All came from the frozen catalogue. All 52 appliance responses were clean acceptances. The comparison preserved the original warning records and both maintenance references.

| Corrected input | Original warnings | Clean VE responses | Modeled path and inverse passed | Still blocked with a client request |
| --- | ---: | ---: | ---: | ---: |
| Monitor timing | 19 | 38 | 38 | 0 |
| Explicit access logging | 7 | 14 | 0 | 14 |

Run `node scripts/rc91-warning-recovery.mjs --native --details` on the prepared Linux checkout. This command compares the native Rust and WebAssembly results before joining the recorded appliance outcomes. The output includes proposal and correction digests, grouped by the original archive part and zero-based index. All requests use synthetic addresses. No network traffic reaches a device.

Each corrected monitor example takes a matching simulated client from no listener to a pool. Replaying the full supplied inverse restores the original modeled path. Removing one command at a time produced 238 blocked incomplete inverses. This establishes modeled recovery for these edits only. The original warnings stay under review. Confirm actual monitor state, failure detection, traffic and committed rollback separately.

The default log setting resolves the seven access logging warnings. Four examples have no explicit start item or branches. Three independent probes contain only a Deny ending, including one that also attaches a WAF policy. A pool selection alone cannot show that a session reaches it. Confirm the intended published policy, access outcome, logging destination and WAF behavior before relying on those changes. The independent probes stay outside the editor lookup.

In Change verification, select the matching lab baseline and verify an exact monitor or access logging example. Expand **Compare a lab alternative**, choose **Check alternative offline**, then **Simulate a client request**. The comparison preserves the original proposal, verdict and deployment controls.

On the enrolled controller, the [paired procedure](RC91-SANDBOX-RECOVERY.md#repeat-the-frozen-application-inputs) also supports `--postfixes` in place of `--postheld`. Use a new output path. This operation accepts no proposal or index arguments. It repeats only the 26 corrected files in the order of the original warnings, including repeated files, and compares both current references after the run.

## Fresh paired MCPD results on 26 December 2026

Both enrolled VEs repeated every frozen review using `load sys config verify merge` on TMOS 17.5.1.6 build 0.0.25. The [paired receipt](test/rc91-ve-held-repeat.json) covers 3,998 observations. The 1,999 proposals comprise 1,998 literal files and the existing part 0 index 2 template, which the VE populates with a temporary value. Its digest binds the template. The generated values are never recorded.

| MCPD outcome | ASM + LTM | APM + LTM | Disagreements with earlier observations |
| --- | ---: | ---: | ---: |
| Accepted without warnings | 1,973 | 1,973 | 0 |
| Monitor timing warning | 19 | 19 | 0 |
| Access logging warning | 7 | 7 | 0 |

Use `node scripts/rc91-held-results.mjs --native --csv > paired-reviews.csv` in the prepared Linux checkout. Without `--csv` it prints the comparison totals. This offline command reproduces the paired comparison, checks the two prediction engines and joins the receipt after prediction. The last four columns distinguish the literal input or template, each VE's later result and the comparison. The older readback fields still describe the initial inspection after restart. See **Next checks** for the previously tested remedies to all 26 warnings. This run used the original inputs.

The [ordered positions](test/rc91-held-positions.json) resolve against the existing fixture generators. Exactly one outcome character per position per profile represents clean acceptance (`A`), monitor warning (`M`) or access logging warning (`L`). The importer checks the order, file digest sequence and paired reference. It rejects missing rows and counts outcome differences separately. The [live procedure](RC91-SANDBOX-RECOVERY.md#repeat-the-frozen-application-inputs) is separate from this offline export.

**Forward comparison is complete for this set.** No application file was committed. The 1,999 strict reviews still require rollback or other operational evidence. Hidden declarations affect 1,936 of these inputs. The other 63 have missing prior-state or provisioning proof, a missing certificate binding or monitor warnings. The three earlier resource refusals affect six proposals. Acceptance with the existing module profiles supplies no evidence of module activation, TMM behavior or recovery.

The six `-disabled-modules` prerelease files use the same 8,880 distinct configuration inputs as [the HTTP profile build](RC91-HTTP-PROFILES.md). The comparison covers 96 groups and 17,882 observations, including duplicates and both module profiles. Each SHA-256 input counts once in this table. An input remains under review if either profile still returns REVIEW.

| Recorded appliance outcome | At freeze | Still under review | Changed to FAIL | Passed on both profiles after review |
| --- | ---: | ---: | ---: | ---: |
| Accepted | 2,490 | 1,973 | 0 | 517 |
| Rejected | 2,474 | 0 | 2,474 | 0 |
| Warning | 26 | 26 | 0 | 0 |
| Total | 4,990 | 1,999 | 2,474 | 517 |

## Sandbox recovery and module readback

The [paired inspection](RC91-SANDBOX-RECOVERY.md#what-the-paired-inspection-found) matched four encrypted files and found hidden declarations in 1,667 of the 1,973 accepted reviews. Run `node scripts/rc91-review-readback.mjs --details` for the per-input evidence. The inspection leaves the catalogue and strict counts unchanged.

## Paired readback for the frozen reviews

On 26 December 2026 the controller queried 55 named object families and four prior settings on both original VEs. The [first result](test/rc91-ve-review-listing.json) used the full listing format. The [repeat](test/rc91-ve-review-repeat.json) used a partition-only query for ambiguous responses. The [TCP probe](test/rc91-ve-review-tcp.json) initially left both monitor listings unknown. TMOS returned an extra `adaptive disabled` field even when Studio requested only interval and timeout. After the parser accepted this specific field and rejected duplicates, the [final run](test/rc91-ve-review-final.json) identified 23 readable and 32 hidden named families on ASM + LTM and 28 readable and 27 hidden on APM + LTM. No family remained unknown. All four runs matched the current encrypted checkpoint. The earlier 14-family comparison above remains reproducible.

| Accepted proposal with strict rollback still under review | Count |
| --- | ---: |
| Hidden declaration on both affected profiles | 1,548 |
| Hidden declaration on the ASM + LTM profile only | 185 |
| Hidden declaration on the APM + LTM profile only | 196 |
| No hidden or unknown declaration on the affected profiles | 44 |
| Total | 1,973 |

The broader readback identified 262 additional accepted proposals with at least one hidden family. Visibility is evaluated for the profiles that still require strict review. Some plans include more than one module. A hidden family does not overturn a recorded acceptance.

Of the 44 remaining proposals, 37 include SSLO provisioning, six concern NTP, analytics or URL database settings and one names an absent TLS certificate. Confirm the prior persisted stanza and side effects before claiming exact restoration. For the TLS case, supply a valid binding and test the changed proposal separately. Another 19 proposals have monitor warnings and seven have APM log warnings. Those 26 warnings remain separate from the 1,973 accepted cases.

Run `node scripts/rc91-review-readback.mjs --paired --details` for the paired mapping or `node scripts/rc91-review-readback.mjs --csv > reviews.csv` for a spreadsheet. Add `--native` in the prepared Rust checkout to compare the two engines. The command reads recorded results and contacts no device. It emits proposal digests and remediation guidance, with no raw configurations. The original audit is still available without these flags.

## Disabled module rollback

If a target export explicitly disables LTM or has an ambiguous LTM provisioning entry, Studio now blocks rollback verification for the affected LTM changes. A virtual server using the websecurity profile also needs ASM availability. Look for `MODULE_DISABLED` in the findings. Confirm the actual target provisioning and read back the affected objects. Load the current inventory and rerun the change. Editing the provisioning text to force a pass would describe a different target.

The previous engine checked objects that survived the transaction. It could miss a dependency when an intermediate object was removed or a listener lost its last reference to websecurity. Studio now checks the transaction history in both directions, including an operator-supplied rollback. Deleting a temporary policy can restore the modeled object list while leaving the rollback unverified. Unrelated changes remain scoped to their own dependencies.

The [regression](test/rc91-disabled-modules.test.mjs) selects existing proposals accepted on both VEs and uses **synthetic** disabled inventories. The previous result comes from [the earlier build](https://github.com/mikempw/insight-waf-studio/tree/0d2c0f17845bc4ff9e7f0f4400653b36b6aee757). Counts are checks, with repeated profiles and separate inverse modes.

| Altered baseline | Checks | Previously verified incorrectly | Now verified incorrectly |
| --- | ---: | ---: | ---: |
| LTM disabled on a copy of each eligible original profile | 5,655 | 4,402 | 0 |
| LTM disabled on supplemental DNS or firewall inventories, generated and supplied rollback | 1,336 | 376 | 0 |
| ASM disabled on supplemental services using websecurity, generated and supplied rollback | 36 | 12 | 0 |
| Total | 7,027 | 4,790 | 0 |

The 4,790 incorrect passes cover **2,389 distinct proposals**. None of the altered inventories was applied to a device. Both original VEs had LTM provisioned. The [paired observations](scripts/rc91-review-progress.mjs) and the original 1,999 open reviews are unchanged. The new hold signals insufficient recovery evidence, with no claim about a native refusal or live traffic.

Run `RC91_NATIVE_REPLAY=1 node --test test/rc91-disabled-modules.test.mjs` with the matching Linux binary and `python test/rc91-disabled-modules-browser.py --installed` against both installations. [Rust tests](offline/tests/rc91_disabled.rs) cover transient commands, removals, malformed inventory and manual rollback.

## Firewall attachment and access

On 26 December 2026 UTC, each original VE repeated the same 499 existing files on TMOS 17.5.1.6 build 0.0.25. Each accepted 398, rejected 14 through MCPD and refused 87 during syntax checking. All 998 outcomes matched the offline predictions. The [paired receipts](test/rc91-ve-firewall-repeat.json) show unchanged configuration after both validation-only batches. These repeats add no new cases to the catalogue. Run `RC91_NATIVE_REPLAY=1 node --test test/rc91-firewall-repeat.test.mjs` to compare against the previous records.

The [firewall audit](test/rc91-firewall-visibility.test.mjs) covers 398 existing files validated on both original VEs. Neither inventory had nominal AFM. Studio now distinguishes 173 enforced-only attachments, 73 staged-only attachments, four with both modes and 148 with no resolved listener attachment. A detached policy may have other consumers. Review global and route-domain references before removing it.

Use **Open request trace** on an attached service. Compare matching and nonmatching clients and inspect both modes. A staged rule does not deny a request. If an enforced decision cannot be established, Studio withholds the downstream path. Read the blocking rule and check the intended address, protocol, port and range before retrying. Actual filtering still requires a provisioned sandbox and traffic.

| Two client requests on each of two offline profiles | Traces |
| --- | ---: |
| Configured pool | 546 |
| Drop | 250 |
| Reject | 4 |
| Unresolved firewall | 56 |
| Unresolved policy routing | 144 |

The 144 unresolved policy routes expose only a configured WAF action and candidate pool. In 40 of these traces the access policy has no explicit decision path. The model now follows the unambiguous server SSL profile derived from the default, identifies the empty access policy and explains that reaching the WAF action depends on access. It never selects a backend in these 40 cases. An incomplete binding, stock profile collision or missing WAF action cannot supply that result.

Run `RC91_NATIVE_REPLAY=1 node --test test/rc91-firewall-visibility.test.mjs` with the Linux CLI and `python test/rc91-firewall-visibility-browser.py --installed` with both apps running. The 1,826 reports include 796 initial checks, 1,000 request traces and 30 malformed controls. The original 398 reviews remain held. No TMM packets were sent.

The [supplemental rollback audit](test/rc91-firewall-supplement.test.mjs) replays the same 398 declarations on separate synthetic inventories with AFM and the relevant additional modules. Of those, 383 restored the modeled baseline using generated and supplied commands. The other 15 also require URL filtering, where the original recovery evidence does not cover the module combination. All 1,646 single omissions and 1,646 wrong targets were blocked. The omitted cases include 19 empty supplied scripts. The test harness now explicitly selects supplied rollback for an empty string. Previously it requested a new generated inverse. These checks cannot establish committed recovery on either original VE.

## DNS answer risks

The same 595 DNS reviews correspond to 1,190 accepted file validations on the original two VEs. The [paired TMSH check](test/rc91-ve-dnsanswer.json) separately tested the visibility of each DNS object type used by these files on TMOS 17.5.1.6 build 0.0.25. Neither lab had GTM provisioned.

| Result on each VE | Count | Interpretation |
| --- | ---: | --- |
| GTM list checks stopped at an unexpected argument or token | 18 | No readback of any GTM family tested |
| GTM component trials stopped at the first command | 20 | No MCPD decision for these TMSH batches |
| LTM list checks succeeded | 2 | DNS profile and virtual server namespaces visible |
| LTM DNS profile validation succeeded | 2 | Create alone and create with removal validated and discarded |

Both state fingerprints stayed unchanged. The TMSH trials used only components already present in accepted files. File acceptance cannot establish that an object is visible or that it can serve requests.

The [Rust check](offline/src/risk/dns.rs) follows same-type pool references on new or changed wide IPs and on edits to their referenced pools. It identifies 71 files containing only empty referenced pools and 117 containing only fallback addresses without members. The other 258 member-backed files and 149 files without a wide IP produced neither advisory. An unmodeled pool, missing reference, mixed pool shape or absent advisory cannot establish a working service.

The [paired replay](test/rc91-dns-answers.test.mjs) also covers those 188 advisories on two separate synthetic GTM inventories. Of 376 profile comparisons, 232 retained verified modeled removal and 144 remained held. The traffic advisories remain visible after a modeled rollback pass. All 595 original holds remain. No DNS query, failover or committed rollback was tested.

Run `RC91_NATIVE_REPLAY=1 node --test test/rc91-dns-{answers,visibility}.test.mjs` with the Linux CLI and `python test/rc91-dns-answers-browser.py --installed` with both local apps running. Keep the namespace receipt separate from the original merge evidence.

## Monitor timing and removal

On TMOS 17.5.1.6 build 0.0.25 we converted the same 19 HTTP, HTTPS and TCP monitor services and their existing timing corrections into TMSH transactions. Each of the two original VEs ran 76 validation-only batches. The 19 corrections contain 12 distinct drafts. Repeated drafts count toward comparisons, never toward catalogue size.

| TMSH submitted | ASM + LTM | APM + LTM | Offline forecast on both profiles |
| --- | --- | --- | --- |
| Original creates | 19 warnings | 19 warnings | WARNING_RISK |
| Corrected creates | 19 accepted | 19 accepted | ACCEPTANCE_POSSIBLE |
| Original creates followed by reverse deletes | 19 rejected | 19 rejected | REJECTION_RISK |
| Corrected creates followed by reverse deletes | 19 rejected | 19 rejected | REJECTION_RISK |

The [original receipts](test/rc91-ve-monitorwarn.json) and [corrected receipts](test/rc91-ve-monitorfix.json) preserve all 152 results. A warning remains unclassified for acceptance. The earlier HTTPS service with interval 5 and timeout 0 remains a separate recorded acceptance under strict review. Both combined forms returned `01020036:3`. Correcting a timeout does not make that transaction valid. Submit the forward proposal for validation separately. Check the inverse against the resulting state before relying on it.

The [previous forecasts](test/rc91-monitor-forecast.json) used A for possible acceptance, R for rejection risk and U for unknown, once per vector in order on each profile. The previous release left 80 outcomes unknown. The initial development build treated 40 combined HTTP and TCP observations as possible acceptances because an empty final diff hid the intermediate dependencies. Rust now checks the order in which a newly created listener, pool and monitor were linked and removed. The editor warns about the transaction boundary. A modeled return to baseline for a warning is diagnostic only and supplies no executable rollback.

Run `RC91_NATIVE_REPLAY=1 node --test test/rc91-monitor-replay.test.mjs` with the Linux CLI installed and `python test/rc91-monitor-recovery-browser.py --installed` with both apps running. These checks leave the original 1,999 strict reviews unchanged. No committed restoration, TMM behavior or deployment qualification is inferred.

## Repeat of the original service configurations

The [repeat receipts](test/rc91-ve-combined-repeat.json) cover 645 existing proposals on each original lab VE. The run used TMOS 17.5.1.6 build 0.0.25. Each profile recorded 272 acceptances, 363 MCPD rejections, nine syntax rejections and one input rejection. All 1,290 forward classifications agreed with the earlier observations and current offline predictions. The syntax and input refusals are separate from MCPD rejections. Twenty missing-pool diagnostics changed between `01020036` and `01020056`. Both VEs accepted the matching corrected proposals. The original codes are preserved.

For the same 645 inputs, both strict models blocked every refusal. Among the 272 acceptances, 45 passed both strict models, 12 passed only one and 215 stayed under review on both. These checks cannot prove a live inverse or packet handling.

During the first private-network replay the ASM VE's raw snapshot changed. The batch stopped after eight results on that profile. The controller refused the next attempt at baseline inspection. A read-only diagnosis found the software update failure counter at four. The archived configuration matched after excluding only the failure status and exact counter. The [validation-only guard](test/rc88-update-status.sh) recognizes that exact new raw state, retains the full fingerprint for every before-and-after comparison and refuses any change during a run. The interrupted observations are excluded. The rerun started at the first proposal after two [paired baseline inspections](test/rc91-ve-combined-baseline.json) matched each other. The raw historical fingerprint still differs. Both quarantines remain in effect.

Run `node --test test/rc91-combined-repeat.test.mjs`. On Linux set `RC91_NATIVE_REPLAY=1` and point `CARGO_TARGET_DIR` to the build containing `release/studio-validation` to compare native and browser forecasts. The test makes no device calls.

## Original rollback results by proposal

The [inverse audit](scripts/rc91-inverse-audit.mjs) groups the original profiles by proposal hash. Its 17,760 rows cover 8,880 inputs once per profile. Of the 1,973 accepted inputs with a hold, 349 passed strict rollback on one profile and restored only the object list on the other. Another 1,463 restored only the object list on both. The last 161 have no safe script on either profile. The 26 warnings also have structural checks only. These totals exclude the separate synthetic inventories. Replaying the previous SSLO build produced the same 17,760 rows byte for byte. This change improves diagnosis and additional inventory checks without closing any original rollback holds.

## Paired acceptance and rollback

Of 1,973 accepted proposals still under review, the merge editor can show exact results for 1,945. Both profiles need review for 1,614 of these. Only ASM + LTM needs review for 155, and only APM + LTM for 176. The remaining 27 independent access probes stay outside the lookup and one declaration is a credential template.

For a matching lab declaration, **Rollback still required** identifies a current finding with its object and line when available. Expand the comparison to see the recorded acceptance dates, the strict result on each profile, and the blockers common to both. A peer pass applies only to its modeled baseline. The editor checks the proposal, modeled baseline, TMOS version, build and module selection before showing this information. Edited or imported configurations cannot inherit these results.

For example, both VEs accepted the third firewall binding example during validation, but its UDP listener refers to an absent policy. The separate example with the correct binding preserves the original draft. All 19 incomplete firewall bindings retain their original holds. The [paired test](test/rc91-held.test.mjs) verifies the exact results against the original inputs. The [Chrome test](test/rc91-held-browser.py) covers profile selection, editing, imports and refusal.

## Remaining accepted inputs

Run `node scripts/rc91-review-progress.mjs --native --details` with the matching Linux binaries. The [audit](scripts/rc91-review-progress.mjs) checks both original receipts and replays the frozen inputs. For each accepted input still under review it reports the group, zero-based position, proposal hash, affected profiles and investigation topics. No device connection or deployment is involved.

Of the 1,973 accepted inputs still held, 1,624 need work on both profiles. Another 173 are held only on ASM + LTM and 176 only on APM + LTM. A total of 957 inputs touch multiple investigation topics. Each row below counts only the first matching topic for each input. A topic is a place to start investigating. It does not prove a root cause or imply that provisioning a module would clear a hold.

| First check | Both | ASM + LTM only | APM + LTM only |
| --- | ---: | ---: | ---: |
| DNS references and readback | 595 | 0 | 0 |
| Firewall policy, rules and attachment | 398 | 0 | 0 |
| Access and URL filtering dependencies | 108 | 173 | 0 |
| First use and generated state | 156 | 0 | 0 |
| WAF policy visibility and enforcement | 0 | 0 | 125 |
| Fraud profile | 109 | 0 | 0 |
| Analytics profile | 95 | 0 | 0 |
| CGNAT pool | 83 | 0 | 0 |
| PEM policy | 70 | 0 | 0 |
| DoS and logging profiles | 0 | 0 | 51 |
| Prior settings | 4 | 0 | 0 |
| Missing logout group | 3 | 0 | 0 |
| Directory binding template | 1 | 0 | 0 |
| Missing TLS certificate | 1 | 0 | 0 |
| WAF encoding | 1 | 0 | 0 |

The [paired namespace checks](test/rc91-ve-shared.json) document which commands were visible on each VE. The 26 warnings and 73 committed recovery cases are tracked separately. Do not add the recovery cases to the input count.

## Prior settings in TMSH

The [existing NTP, URL schedule and analytics commands](RC91-STATE.md#tmsh-setting-checks) now have a strict TMSH rehearsal in both directions. This checks a different input from a merge without prior values. All 161 configurations without an undo script in the original two-profile audit stay on hold.

## Inactive WAF policy rollback

[Recovery cases 32–47](RC91-RECOVERY-REVIEWS.md) now pass strict offline removal on their original modeled ASM + GTM + LTM inventory. Rust and WebAssembly restored the baseline with both removal orders. Studio retains the recorded merge acceptance and blocks deployment because the attached policy is inactive. The two-profile counts above stay unchanged.

The [December 25 rerun](test/rc91-ve-reviews-repeat.json) repeated 89 validation-only merges on ASM + LTM and six on APM + LTM. Both VEs reported only software update status differences during the stability checks. Neither had GTM provisioned. The original [ASM service receipt](test/rc30-asm-services.json) supplies the three-module merge evidence. TMM traffic handling and committed rollback remain unverified for these cases.

## ASM policy visibility

A successful configuration merge can leave the operator unable to list the policy. On TMOS 17.5.1.6 build 0.0.25, the ASM + LTM VE recognized the ASM policy list command. The APM + LTM VE returned an unexpected argument or token. The [fresh receipts](test/rc91-ve-asm-provisioning-repeat.json) matched all 15 list probes, eight discarded transaction checks and 96 HTTP method and WAF merges per appliance. Each appliance accepted 68 merges, rejected 22 through MCPD and rejected six at syntax validation. Neither appliance changed configuration.

The [audit](scripts/rc91-asm-provisioning-audit.mjs) separately replays 285 distinct proposals in the frozen archive. Both original appliances accepted all 285 by verify-merge. Both offline profiles restored the modeled object list. With an explicit inventory, the Rust verifier now checks for active ASM provisioning in the original baseline before treating a passing policy merge as a deployment candidate. The proposal cannot supply that evidence. Declaration-only examples without provisioning information remain exercises without a target.

| Deployment decision for those 285 merges | ASM + LTM | APM + LTM before | APM + LTM now |
| --- | ---: | ---: | ---: |
| Ready for review | 37 | 37 | 0 |
| Review | 241 | 241 | 0 |
| Block | 7 | 7 | 285 |

The new block leaves the existing seven empty-pool warnings visible. A separate correction may show the ASM + LTM example. The selected APM + LTM draft retains its own outcome and cannot inherit that profile's availability. Confirm actual provisioning, read back the policy and verify deletion and enforcement before deploying. The 1,999 strict reviews, both quarantines and 73 live recovery cases remain open.

Run `node scripts/rc91-asm-provisioning-audit.mjs --native --csv asm.csv` with the matching Linux validation binary and a new output filename. The audit covers 570 profile checks, 286 policy declarations per profile and 1,742 inverse steps per profile. It checks every omitted and mistargeted removal. Run `test/rc91-asm-provisioning-browser.py` with Chrome for the warning, edited proposals and separate comparisons. The tests use synthetic drafts and recorded outcomes. They establish neither committed rollback nor TMM enforcement.

## Reviewing rejected drafts

Both VEs repeated 134 existing proposals each on TMOS 17.5.1.6 build 0.0.25. Each returned 76 acceptances, 48 MCPD rejections, eight syntax rejections and two input rejections. The [saved receipts](test/rc91-ve-components-repeat.json) cover constraints, component state, policy bindings and firewall merges. All 268 results matched the original observations. Both VEs reported unchanged state. These checks did not commit changes or exercise TMM traffic.

In the merge editor, select the matching lab profile and verify the unchanged example. The editor keeps the rejected input blocked. Opening a separate comparison never replaces your draft or approves its recovery plan. An accepted configuration may still fail to serve traffic, require different modules or need its own rollback review.

The [editor routing test](test/rc91-comparison-index.test.mjs) checks all 4,141 distinct refusals against both recorded profiles. Counts below use the frozen archive. They do not represent fresh runs of every example.

| Editor outcome | Distinct inputs |
| --- | ---: |
| One recorded comparison, including 1,654 newly linked drafts | 4,092 |
| Two possible TLS comparisons with no default choice | 3 |
| Specific guidance without a validated replacement | 15 |
| Independent access probes excluded from lookup | 30 |
| Credential-dependent template excluded from lookup | 1 |

The three ambiguous drafts can either omit an extra TLS profile or repair its missing parent. The 15 guidance-only cases cover LDAP, GTM listeners, firewall address lists or references, and iRules LX workspaces. A different service or an unrestricted source is unsafe as a substitute.

Run `node scripts/rc91-family-comparison-audit.mjs --native --csv family.csv` and `node scripts/rc91-linked-comparison-audit.mjs --native --csv linked.csv` with fresh output paths. The first checks 966 distinct refusals and 969 choices per profile. The second checks 691 other refusals against 388 different accepted examples per profile. Across both audits, 1,396 of 3,320 comparison checks passed the strict model and 1,924 remained under review. Repeated use of the same example counts separately. No original verdict or deployment eligibility changed.

## Translation and persistence comparisons

Both original lab VEs repeated all four groups on TMOS 17.5.1.6 build 0.0.25. The [saved results](test/rc91-ve-access-hazards.json) match the earlier input hashes and MCPD results. The [comparison test](test/rc91-ve-access-hazards.test.mjs) checks the current predictions against all 720 observed outcomes. Both devices reported unchanged state after validation. No changes were committed. The table gives counts **per VE**.

| Existing group | Files | Accepted | MCPD rejected |
| --- | ---: | ---: | ---: |
| SNAT | 108 | 72 | 36 |
| Persistence | 108 | 52 | 56 |
| Holdout services | 72 | 48 | 24 |
| Renamed services | 72 | 42 | 30 |
| Total | 360 | 214 | 146 |

The 54 [separate SNAT repair observations](test/rc91-ve-matrix-repairs.json) come from a prior paired trial. Those repairs were compared locally against that evidence. They are outside this four-group rerun.

In Change verification, open **Compare a lab alternative** after a recorded refusal. **Check alternative offline** verifies that separate declaration and leaves the original draft and rollback gate intact. The lab advice concerns only the recorded service. For example, switching from automap to an explicit translation pool changes the return path. Check address ownership and available ports before using it.

The [comparison audit](scripts/rc91-translation-audit.mjs) covers all 146 refusals in four frozen groups. The editor already offered 92 comparisons. It now also links the 30 renamed and 24 holdout services to their own archived repairs. The 146 refusals map to 87 distinct accepted alternatives. A reused alternative counts once per modeled inventory.

| Rollback of the alternative | Refused inputs |
| --- | ---: |
| Verified offline on both original profile models | 100 |
| Verified offline on APM + LTM only among the original models | 23 |
| Requires the separate APM + ASM + LTM model on both sides | 23 |

Across 292 profile checks, 223 comparisons restored the selected model. All 69 others retained REVIEW there. The audit rehearsed their alternatives separately on a three-module model. Across all 159 distinct inverse and inventory pairs, both engines rejected 937 single-command omissions and 937 incorrect targets. All original refusals remain blocked. No comparison tested a committed change or a traffic session.

Fifteen accepted APM and WAF declarations have two independent service risks. **Rehearse rollback offline** shows the empty access policy alongside the translation or persistence issue. Two examples mix IPv4 and IPv6 translation addresses. A comparison shows a separate accepted setting and identifies changes to names, addresses and ports. Even with that setting, the access policy has no decision path. Both original profiles remain held. The synthetic model alone restored all 15 and blocked 133 omissions and 133 wrong targets.

Run `node scripts/rc91-translation-audit.mjs --native` with the matching Linux verifier. The [hazard tests](test/rc91-access-waf-hazards.test.mjs) cover the combined and access-only controls. Run `test/rc91-snat-comparisons-browser.py` and `test/rc91-mixed-access-browser.py` with Chrome and Playwright to check both editor paths.

## Deny policies with WAF protection

The [regression tests](test/rc91-deny-waf.test.mjs) cover 19 previously accepted Deny services with WAF. Neither original VE profile has both security modules. Both original profiles retain their rollback holds. On a **separate synthetic APM + ASM + LTM inventory**, 18 declarations passed strict modeled restoration. Nine appear in the editor. The nine independent samples remain outside its lookup. Rust and WebAssembly refused all 223 incomplete removals and all 223 incorrect targets. The table below counts only the nine editor declarations, each from two starting profiles.

In **Configuration merge**, choose **Check access policies on an HTTPS service**, select the service with WAF and standard logout, then verify and choose **Rehearse rollback offline**. The combined model checks the listener, WAF policy and attachment, access policy and items, TLS parents and backend dependencies. Only Deny is reachable. The 80-point service block stays in place.

The remaining WAF declaration references an absent logout group. Two other services contain the same error. **Compare a lab alternative** shows a separate declaration linking the existing group and switching its source to standard. It cannot establish a working login, committed rollback, or TMM enforcement. The original draft is unchanged.

## Detached URL filter checks

The [paired validation record](test/rc91-ve-filter.json) covers nine existing filter checks per VE on TMOS 17.5.1.6 build 0.0.25. On APM + LTM the two names validated individually, as did combinations with a URL category or a Client SSL profile. Each also validated with deletion included in the transaction. MCPD rejected the control with a missing TLS parent (`01020036:3`). On ASM + LTM the first command failed at TMSH staging in all nine cases. No MCPD verdict was available for those batches. The controller discarded transactions and both state fingerprints matched their starting values.

Both VEs previously accepted the 38 exact forward merge declarations. These new component checks support [modeled removal](offline/tests/rc91_filter.rs) on APM + LTM for two single objects, eight pairs and 28 triples. All 110 incomplete scripts and 38 wrong targets were blocked. The original ASM model still requires review for each. None of the 38 left the two-profile queue. No catalogue inputs were added.

The comparison shows all service blocks, including the eight combinations with an empty pool and eight with a URL category. One contains both. A successful offline inverse cannot establish committed restoration, policy attachment or traffic enforcement. The [Client SSL comparison](test/rc91-clientssl-comparison.test.mjs) offers a separate recorded example inheriting from `/Common/clientssl`. The original certificate dependency remains unresolved. Editing the original invalidates the comparison.

Run `node --test test/rc91-filter-trial.test.mjs test/rc91-profile-comparison.test.mjs test/rc91-clientssl-comparison.test.mjs` to replay the evidence locally. Existing quarantines remain in force.

## Shared profile and URL category checks

On 25 December 2026 UTC, both original standalone VEs ran the [paired namespace checks](test/rc91-ve-shared.json) on TMOS 17.5.1.6 build 0.0.25. Each checked 15 TMSH list commands and eight validation-only transactions. Studio discarded the batches. The before and after fingerprints matched. A successful list command can return an empty inventory. It cannot establish that a particular object was created.

| Existing object | ASM + LTM | APM + LTM |
| --- | --- | --- |
| URL category, both recorded names | List succeeded. Both creates and both create-plus-delete batches validated. | Same results. |
| DoS profile | List and create succeeded. MCPD rejected create and delete together with `01070295:3`. | The list command and the first command of each batch returned an unexpected argument or token. |
| Security log profile | The listing returned a warning. The create and combined batch validated. | The listing and both first commands returned an unexpected argument or token. |

The [Rust tests](offline/tests/rc91_category.rs) cover detached URL categories on the original APM + LTM model. They require a fresh name, the recorded display name, an isolated inventory and a fully qualified delete path. Thirty existing inputs now restore both modeled baselines. Two are standalone, seven are pairs and 21 are triples. All 86 omissions and 30 wrong targets were blocked. Eight combinations with an ASM policy stay under review because the APM VE could not list that family. Seven cases that previously needed a synthetic inventory now restore their original modeled inventory.

Both VEs previously accepted the 30 exact forward declarations. The new device trials checked the two category components. The complete inverse scripts were replayed locally. All 30 keep a deployment block until committed removal and URL filtering behavior are demonstrated. Keep DoS recovery separate from creation. Verify the separate removal against resulting device state before relying on it. A staging error does not count as an MCPD rejection.

In **Change verification → Configuration merge**, choose the APM + LTM lab and a DoS profile with a URL category. Run **Verify offline** and expand the list results in **Review**. The comparison appears only on exact held examples with matching recorded evidence. The [browser regression](test/rc91-shared-guidance-browser.py) checks both profiles, narrow screens and removal of stale results after editing.

Run `node --test test/rc91-shared-*.test.mjs test/rc91-accepted-undo.test.mjs` to check the fixed receipts and inverses offline. The [paired inspection](test/rc91-protocol-trial.mjs) requires the pinned lab, the original controller journal and the attended MCP runner. No live rollback, classification traffic, quarantine clearance or new catalogue input is included.

## DNS, LTM and WAF rollback

In **Configuration merge**, choose **Follow DNS sites to an HTTPS service**, select the standard example and run the offline check. Choose **Rehearse rollback offline** to see a second inventory with the missing modules provisioned. The editor keeps your original selection, draft and risk decision. It withholds the script for the other inventory.

Both VEs previously checked the same 120 DNS and WAF declarations on TMOS 17.5.1.6 build 0.0.25. Each accepted 51 and refused 69. Neither original profile included GTM. The [paired controls](test/rc91-sites-recovery.test.mjs) use those archived outcomes. No new device validation or configuration commits were made for this change.

Of the 51 accepted declarations, 13 now restore the modeled baseline with nominal ASM, GTM and LTM, with or without APM. The local check requires both DNS transports, two monitored sites, a matching HTTPS listener and a blocking WAF action for both the protected and fallback paths. The other 38 still lack a complete modeled inverse on those inventories. All original reviews remain open.

[Request tests](test/rc91-publication-route.test.mjs) compare the WAF selection to the configured backend for a matching hostname. An unlisted hostname cannot establish that route. One site has no local listener in the supplied configuration. Studio retains a deployment block until DNS failover, TLS and WAF enforcement are verified independently. Real traffic was not sent.

## Traffic checks on existing configurations

A verified inverse can coexist with a service block. On both profiles, 109 proposals retain port 443 while members specify 8443. Another 26 lack a matching exported route or self IP subnet for one or more members. All 270 checks moved from REVIEW to BLOCK. These are offline risk findings. The [service tests](test/rc91-service-traffic-risks.test.mjs) cover IPv4 and IPv6, static checks and simulated requests. Check the actual backend listeners and routing table before relying on the predicted path.

In the merge editor, **Compare a lab alternative** shows an existing accepted control for each of the 109 exact proposals. Of those controls, 108 enable port translation alone. Group 3, input 138 also requires an address translation change to match control 137. The comparison leaves the editor unchanged. A missing route requires the real route inventory.

Four APM + LTM checks now restore a stock Web Security attachment in the strict model (contexts 19 and 131, explicit 0 and 16, zero-based). All 30 omissions and four wrong targets failed. Access behavior stays blocked, and ASM + LTM still requires review for each. The unique review count is unchanged.

### Paired recheck on 25 December 2026 UTC

The [settings](test/rc91-ve-prior-recheck.json) and [destination translation](test/rc91-ve-dnat-recheck.json) discard suites matched their earlier reports on TMOS 17.5.1.6 build 0.0.25. Each VE accepted nine settings transactions and 34 translation transactions. MCPD refused two missing-pool transactions per VE with code `01020036:3`. Another 12 per VE stopped at TMSH syntax validation. Both before and after checks matched. The [receipt test](test/rc91-live-recheck.test.mjs) compares both runs. These 114 observations repeat existing tests and add no catalogue entries. The 135 traffic findings use archived merge evidence and offline simulation. No traffic or committed recovery was tested in this recheck.

## Settings with an explicit prior

The [paired setting records](RC91-STATE.md#prior-values-and-rollback) cover NTP, the URL database schedule and analytics. Both devices accepted the two directions in validation-only tests. The current model checks each direction against an explicit, isolated before-state on each profile. All 12 rehearsals restored that synthetic snapshot. The Rust executable and browser worker agreed on 84 reports, including missing and empty settings and incorrect inverses. The recorded readbacks lack the populated settings required by the model. All six original declarations still require review on both profiles.

In the merge editor choose **Rehearse rollback offline** to view the example separately. A local configuration excerpt must have the actual release header and existing values. The model checks the contents of list arguments, including the server or destination being restored. Default values do not prove that the original stanza existed.

## Files with SSLO already nominal

When the imported file and the proposed merge both declare `sys provision sslo { level nominal }`, Studio can offer **Preview remaining changes**. Confirm **Check remaining changes offline** only if you intend to leave SSLO alone. Studio checks the file and both drafts by SHA-256, preserves the order of every other declaration, and replays the new draft from the same file. This action replaces the draft in the editor. A missing, different, ambiguous or first-use setting cannot trigger it. The original change stays blocked.

The [paired offline test](test/rc91-sslo-baseline.test.mjs) uses the same 154 accepted SSLO examples per profile. One has no other changes. The remaining 153 yield 306 checks on two **synthetic** inventories with SSLO already nominal. Strict restoration increased from 32 to 108, matching the result for the same edits without SSLO in the inventory. Of those 108, 42 still have a separate operational block. The other 198 lack a verified inverse. These counts do not reduce the original first-use holds. The [paired provisioning readback](test/rc91-ve-prior-transactions.json) showed neither VE had nominal SSLO.

The [repeat receipt](test/rc91-ve-sslo-triples-repeat.json) covers 108 existing three-family inputs on each VE, including nine accepted SSLO examples and nine SSLO controls. Each VE accepted 54 inputs and rejected 54. All 216 decisions matched the earlier run. The [comparison](test/rc91-sslo-repeat.test.mjs) preserves three diagnostic changes between `01020036` and `01020056` for two missing-pool controls. Both VEs accepted the paired corrections that supply the pool. No configuration was committed. This comparison cannot establish live recovery or traffic behavior.

## Smaller changes without SSLO provisioning

All 136 three-family examples that request first SSLO provisioning now offer a separately recorded pair. If provisioning is outside the intended change, select **Check the two components only**. The preview calls out one declaration order change. The smaller draft goes through both offline checks after confirmation. This option applies only to unchanged examples. The original SSLO change remains on hold.

The [comparison test](test/rc91-sslo-components.test.mjs) binds 1,088 observations to their own input and profile, including both sets of negative controls. The smaller pairs restored the modeled baseline in 45 of 136 ASM + LTM checks and 35 of 136 APM + LTM checks. Of those, nine and fourteen respectively retained a service block for missing backends or unverified URL categories. No results transfer to a proposal containing SSLO provisioning.

Run `node scripts/rc91-prior-replay.mjs --native` and `node --test test/rc91-sslo-components.test.mjs test/rc91-settings-readback.test.mjs test/rc91-setting-guidance.test.mjs` from the project root. The matching Chrome tests exercise the preview and local file workflows.

## Independent access checks

The [inverse audit](scripts/rc91-inverse-audit.mjs) now covers all 36 held checks across the 27 accepted independent access inputs. All 36 restored the modeled object list. All 385 omissions and 36 wrong targets failed. Four checks had a profile declared after its virtual server. The audit follows references so it removes the listener first. The [regression test](test/rc91-inverse-audit.test.mjs) also confirms that reversing that order fails. These checks stay outside the editor lookup. They leave both the access and deployment holds intact.

Of 17,760 profile checks, 8,282 were refused and 5,829 restored the strict model. Another 3,327 restored only the object list (3,239 original, 52 warning and 36 independent access checks). The remaining 322 checks cover 161 configurations on both profiles.

| Configurations without a removal test | Evidence needed |
| --- | --- |
| 156 with first-use state | Confirm whether the entry existed in the actual baseline. For new entries, prove removal of generated state through full recovery. Resetting values to defaults can leave an entry behind. |
| Four NTP server or URL database schedule changes | Read back the original setting before preparing the inverse. |
| One authentication template | Verify the local binding and its recovery without exporting the secret. |

Both recorded appliances validated the forward inputs only. The audit used no live device and changed no runtime files.

## Warnings and corrected proposals

All 26 warnings have a separate correction accepted by both VEs in the original validation-only trials. These corrections use existing declarations. The 19 monitor corrections adjust health check timing. The seven access profile corrections set logging explicitly. The editor offers 23 comparisons. Three independent APM probes remain outside the editor lookup.

The [warning mappings](test/rc91-warning-comparison.test.mjs) check the exact text, device outcomes and profile-specific rollback result. The [audit](scripts/rc91-inverse-audit.mjs) now also tests the original 26 declarations on both profiles. All 52 object lists were restored structurally. All 346 single-step omissions and 52 wrong targets were blocked. Rust and WebAssembly agreed on 502 reports including these controls. The original warnings and rollback holds remain. This exercise cannot confirm monitor behavior, access decisions, actual logging or a committed recovery.

## Rollback on a synthetic inventory

In the configuration merge editor, choose **Rehearse rollback offline**. When a separate inventory restores the model but has a service risk, open **Synthetic inventory · Deployment blocked**. The panel explains the risk, shows the modeled provisioning and keeps the original proposal and baseline intact. It supplies no rollback script for the selected profile.

Both VEs accepted these 489 existing declarations in validation-only trials on the **original** inventories. The 876 comparisons below reran those declarations with additional nominal provisioning in an empty model. Both engines verified complete removal there. They refused 7,788 omissions and 876 wrong targets. That earlier audit used only a wrong target for a one-command rollback. The firewall audit above also tests empty supplied scripts.

| Service risk in the separate model | Profile checks | Missing steps blocked |
| --- | ---: | ---: |
| Pool has no enabled backend | 172 | 674 |
| Firewall rule has no listener | 6 | 4 |
| Firewall attachment or rule ordering needs verification | 146 | 732 |
| WAF listener with a single access path ending in Deny | 18 | 240 |
| Empty access policy with a separate SNAT or persistence risk | 30 | 266 |
| Access profile has no decision path | 160 | 1,300 |
| DNS dependencies appear after their consumers | 30 | 308 |
| DNS uses one transport or different TCP and UDP addresses | 18 | 216 |
| Round-robin pool cannot establish ordered site failover | 12 | 134 |
| DNS failover and WAF enforcement across two sites | 26 | 452 |
| Empty access policy with firewall or DNS dependencies | 122 | 1,286 |
| Two-site DNS and WAF with firewall attachments | 136 | 2,176 |

The access and firewall checks require the original module inventory plus explicit modeled provisioning for the missing modules. The engine checks the complete graph before generating removals. It refuses a wrong path, an existing object or an early dependency deletion. Confirm authentication and any WAF enforcement independently. A modeled firewall rollback does not decide what a packet will do when a selector is unresolved.

The DNS checks require an explicit GTM inventory and a complete set of linked objects. The engine checks the rollback order even inside a transaction. These local checks cannot establish actual DNS responses, traffic delivery or live removal. The original profile checks keep their holds. These comparisons add no inputs to the catalogue.

The separate URL-filter recovery control covered APM, ASM, LTM and SWG together. Studio explains the missing evidence for 65 existing declarations that also need AFM, AVR, CGNAT, Fraud Protection or PEM. Neither original inventory established recovery for those combinations.

Run `node scripts/rc91-rehearsal-audit.mjs --inventory --native --csv inventory.csv` on Linux with Node 24 and the matching native verifier. Choose a new file. Omit `--native` to run WebAssembly alone. The CSV contains identifiers, hashes and outcomes. The native comparison checked 18,632 full reports across the selected groups. Its CSV has SHA-256 `3f929a5c35945510b874cf4b17102097691209e631bde9f4250dcaa5fcd046d8`. The earlier service checks below use the original inventories unless otherwise indicated.

## Protected proxies and persistence

Six existing changes now pass strict rollback on one of the two modeled profiles. Both VEs previously accepted each declaration during validation. The model requires every declared dependency and the relevant module. Neither profile supplies both APM and ASM.

| Original receipt and zero-based case | Profile that restores | Why Studio still blocks deployment |
| --- | --- | --- |
| [Explicit proxy 12 and 15](test/rc91-ve-matrix-httpproxy.json) | ASM and LTM | Empty resolver. Test resolution, forwarding and WAF enforcement. |
| [Explicit proxy 18 and 21](test/rc91-ve-matrix-httpproxy.json) | APM and LTM | Empty resolver and no decision path. Test forwarding and authentication. |
| [Persistence 84 and 87](test/rc91-ve-matrix-persistence.json) | APM and LTM | Select a single default or remove the duplicate cookie attachment. Configure and test the access policy and session affinity. |

All 44 single-step omissions and six mistargeted removals failed. The two combined proxy declarations requiring both security modules remain held on both profiles. The 1,973 accepted inputs still under review consist of 349 with verified removal on one profile and 1,624 with neither. Recorded acceptance does not establish TMM behavior or committed rollback.

## Access policy attachments

On the original APM and LTM profile, 71 additional inputs now restore the modeled baseline. All 71 were accepted in both validation-only captures. The two repeated listener examples count once each. Studio blocked all 492 single-step omissions and all 71 wrong-target controls. It also requires exact paths and checks dependency order inside rollback transactions.

| Existing APM services | Additional verified inverses | Deployment block |
| --- | ---: | --- |
| [Access profiles](test/rc91-ve-matrix-stacks.json), [persistence](test/rc91-ve-matrix-persistence.json), [HTTP settings](test/rc91-ve-matrix-httpchains.json) and other listener options | 52 | A policy type alone does not establish a path for authenticated requests. |
| [SNAT pools](test/rc91-ve-matrix-snat.json), [variant services](test/rc91-ve-matrix-novel.json) and [holdouts](test/rc91-ve-matrix-holdout.json) | 13 | Translation type, duplicate members or address families need attention. Test the return path and access policy. |
| [Deny endings](test/rc91-ve-matrix-accessfix.json) and [independent access probes](test/rc91-ve-matrix-accessprobe.json) | 6 | The only declared ending is Deny. No default customization object is inferred or removed. |

The ASM and LTM profile still lacks APM. The earlier access update left 331 inputs passing one profile and 1,672 accepted inputs held on both. Including 26 warnings, 1,999 distinct inputs remain open. No fresh device, traffic or committed recovery claim follows from this replay. The independent probes remain excluded from the editor lookup.

## Earlier explicit HTTP and HTTPS proxies

Four existing [resolver examples](test/rc91-ve-matrix-httpproxy.json) now pass strict offline removal on both modeled profiles. The original VEs accepted cases 0, 3, 6 and 9 during validation. Each creates a new empty DNS resolver with a single HTTP profile, two nodes, a pool and a listener. Studio verifies six typed deletions and rejects every missing step, a wrong target or removal of the resolver before the dependent profile. All eight checks keep a separate deployment block. An empty resolver gives no evidence of DNS resolution, proxy forwarding or header behavior.

The protected proxy checks above cover four of the six examples with security attachments on their provisioned profile. The 20 missing or unused resolver examples per profile remain blocked with the recorded refusal `010717e8`. No VE was changed. Run `node scripts/rc91-httpoptions-audit.mjs` for the dependency and rollback checks.

## Profile comparisons and readbacks

Choose **Rehearse rollback offline** for a held proposal on its original modeled profile. When the same declaration has suitable evidence elsewhere, expand **Same change on other VE profiles**. For 519 distinct proposals, 707 held profile checks have 716 comparisons. Of those comparisons, 331 use the other original profile and 385 use earlier inventories. Each comparison requires an exact validation-only acceptance, local restoration and rejection of an incomplete or mistargeted inverse. The editor keeps 237 separate deployment blocks visible and flags six comparisons where the model omits SSLO provisioning. No comparison changes the original result or supplies a deployable script.

An explicit analytics readback now supports all six orders of the three observed prior fields. The engine keeps other settings intact and holds edits with missing prior values. On a modeled baseline with AFM explicitly provisioned, Studio can remove a detached firewall policy, rule list or linked pair. It blocks deployment because no protected listener has been demonstrated. The original baselines lack that provisioning. The access editor now explains logging, denial paths, logout, iRules and WAF checks for independent access drafts.

Run `node --test test/rc91-profile-comparison.test.mjs test/rc91-access-guidance.test.mjs` and the matching `-browser.py` files with Playwright and Chrome. The Rust regressions are in `offline/tests/rc91_platform_readback.rs` and `offline/tests/rc91_afm_provisioned.rs`. These profile comparisons use prior VE observations and local tests. The 1,999 reviews, 73 recovery cases and both device quarantines remain open.

## Earlier routing, listener and persistence checks

Nine more declarations now restore the exact modeled baseline on both original profiles. The 18 scripts contain 78 deletion steps in total. Every single omission and wrong-target check failed as required. All 18 retain a separate traffic block. Both VEs previously accepted these inputs in validation-only checks.

| Inputs | Verified removal | Why the change stays blocked |
| --- | --- | --- |
| Four forwarding policies | Remove the listener, policy, pools and nodes in dependency order. | URI host conditions, duplicate indices and competing actions can change the destination. The flow trace leaves pool selection unresolved. |
| Two DNS listeners and one UDP listener with Client SSL | Delete the single new virtual server. | A port number cannot prove encrypted DNS or a TLS handshake. Changing to DNS on port 53 or TLS on TCP changes the service. |
| Two shared persistence paths | Remove the listener before deleting each fully typed profile. | The cookie and source address profiles share a name. Use distinct names and check which binding carries traffic. |

The tests keep unsupported versions and ambiguous inputs on review. They never infer a working TLS endpoint or active persistence profile from successful removal.

### Reproduce the inverse checks

Run `node scripts/rc91-inverse-audit.mjs --csv checks.csv` from the repository root with Node 24. Use a new file name. The command reads the frozen inputs and pinned observations, then tests the complete script, each omission and a changed target where available. It writes only identifiers, hashes, statuses, finding codes and counts. A structural match leaves the rollback gate blocked. This build checked 3,239 structural matches, blocked all 20,411 omissions from those scripts and blocked all 3,239 wrong targets. The report has 17,760 rows with SHA-256 `23b1e0658852ee75f387b33fdcc87af0f8d3c1b19e5b15b2fe0c3e5492822a70`. The 52 warning replays and 36 independent access replays are counted separately.

## Earlier HTTP, iRule, health monitor and policy checks

The previous RC.91 build verified 124 more modeled rollback scripts across 98 existing inputs. Studio blocks all 124 in its separate traffic assessment. Both original VEs accepted each forward declaration during validation. The tests replay those records offline. They do not measure TMM traffic or issue any device commands.

| Configuration | Inputs | Additional verified inverses | Remaining service check |
| --- | ---: | ---: | --- |
| HTTP profile options | 8 | 16 | Check transparent proxy routing, inherited settings or implicit transport. |
| iRule attachment | 8 | 16 | Review repeated attachments or FastL4 with HTTP. |
| Pool monitors | 6 | 12 | Use explicit paths and check independent health signals. |
| HTTP method routing | 4 | 8 | Check method case and rule ordering. |
| WAF policy attachments | 46 | 46 | Verify publication, enforcement and routing on ASM. |
| Access policy with a Deny ending | 26 | 26 | Review the access decision, session behavior and logging on APM. |

The first 26 inputs now pass modeled removal on both profiles. Each of the other 72 passes only where the relevant module is provisioned. All 930 omissions in this batch failed. Removing an isolated web service does not prove that a combined DNS publication can be restored. Nine DNS and WAF inputs retain their recorded acceptance forecast and require review of the complete configuration.

## Earlier listener, reachability and persistence checks

The preceding build verified 112 additional modeled inverses across 57 existing declarations. The traffic assessment blocks all 112 checks. Each case passed merge validation on both recorded VE profiles. None of these observations establishes which listener, translation, profile or persistence method TMM will use.

| Configuration | Distinct inputs | Additional verified inverses | Remaining service check |
| --- | ---: | ---: | --- |
| FastL4 and UDP | 24 | 48 | Test HTTP processing, TLS handshakes and backend transport. |
| Gateways and self IPs | 14 | 28 | Confirm a usable next hop and explicit service access. A subnet match alone cannot prove reachability. |
| Overlapping listeners | 9 | 18 | Verify selection by destination mask, port, VLAN and protocol. |
| IPv4 and IPv6 priority pools | 4 | 8 | Verify translation and the return path under failover. |
| Persistence | 6 | 10 | Select an explicit default and remove duplicate cookie attachments. |

The same 55 inputs passed modeled removal on both profiles. Two services with a WAF attachment still require ASM on the other profile. Every one of the 616 single-command omissions failed. The additional checks use recorded evidence only.

Enter the release in canonical numeric form, such as `17.5.1.6`. Earlier versions of Studio could recognize a zero-padded version for rollback while omitting the matching traffic block. The parser rejects padded overrides and withholds version-specific recovery for a malformed header.

## Earlier routing, TLS and WAF checks

The same [paired observations](test/rc91-review-start.json) support 88 additional modeled rollback checks across 64 existing configurations. Each inverse removes newly created objects. All 502 trials that omitted one removal failed. The deployment decision remains **BLOCK** for each of the 88 checks.

| Service | Distinct inputs | Additional modeled inverses | What to check before using the service |
| --- | ---: | ---: | --- |
| HTTP routing | 10 | 20 | Confirm rule order, draft publication, shadowed routes and explicit pool selection. |
| TLS and HTTP/2 | 14 | 28 | Test backend profile selection, duplicate server names and detached SNI profiles. |
| WAF | 40 | 40 | Enable the intended protection and verify an active policy on the listener. |

The 24 routing and TLS inputs now pass the structural check on both profiles. The 40 WAF inputs have a modeled inverse on ASM with LTM only. They still count as reviews on APM with LTM. The editor keeps the original traffic block when it offers a corrected example.

Neither recorded inventory exposed the AFM rule-list and policy commands needed for recovery. Studio now explains how to check provisioning and command visibility. A separate synthetic test with nominal AFM enabled verified 127 inverses and blocked all 305 incomplete scripts. Those tests contribute zero appliance observations.

## Earlier capacity, health and session checks

The two original VEs accepted these 126 declarations in validation-only trials on TMOS 17.5.1.6 build 0.0.25. The new model verified the deletion sequence on both profiles for 115 inputs and on ASM with LTM for 11 more. Those 11 still need ASM on the other inventory. The same 8,880 inputs remain in scope. No new live checks were made.

| Setting | Additional verified inverses across both profiles | Why traffic still needs attention |
| --- | ---: | --- |
| Pool activation minimum | 42 | The threshold exceeds membership. Check failover at reduced capacity. |
| IPv4 rate masks | 40 | A prefix longer than 32 bits cannot establish client grouping. |
| Zero interval or timeout | 24 | Verify probe scheduling and failure detection. The separate 19 monitor warnings remain on review. |
| SNAT | 89 | Check mode, redundant members, translation state, address family and return path. |
| Source persistence | 24 | The effective group or record lifetime is unresolved. |
| Cookie persistence | 22 | Check cookie naming and hash settings with the application. |

**All 241 new inverses retain a traffic block.** The model creates a bounded service on its original modeled inventory and removes it in dependency order. No prior device setting is invented. All 1,185 single-command omissions failed. The comparison UI preserves both the operational reason and the separate lab correction where one exists. Changing the input invalidates its exact appliance match.

## Current totals

Native Rust and WebAssembly agreed on all 17,760 distinct input and profile combinations, including the risk decision and rollback gate. Across 5,829 passing checks, all full scripts restored modeled state. All 30,194 omissions and 5,827 wrong-target controls failed. The independent risk assessment blocked 1,206 passes, sent 4,357 to review and classified 266 as ready for review. No pass authorizes deployment.

Both engines block 4,141 recorded refusals. Of 4,713 accepted inputs, 2,740 now pass on both modeled profiles. The editor matches archive entries for 1,946 of the 1,973 remaining accepted reviews. The 27 independent APM prediction checks get model-based guidance without inserting their outcomes into the lookup. All 26 original warnings stay under review.

Of the [73 committed recovery reviews](RC91-RECOVERY-REVIEWS.md), 47 have verified modeled inverses and unresolved service risks, including the 16 inactive WAF cases. All 73 still lack proof of committed recovery. Neither device quarantine changed.

## Previous service impact and recovery

The two VEs accepted all 78 declarations in this update during the original validation-only trials. The strict model now verifies configuration and rollback on 140 additional profile checks. No new appliance tests or live changes were made. The table separates the rollback result from the operational decision.

| Existing service | Added profile checks | Decision after modeled restoration |
| --- | ---: | --- |
| Node and member status | 48 | Block until actual health and administrative state are confirmed. |
| Literal pool selection iRule | 28 | Block detached rules, conditional routes without a default and unresolved UDP or FastL4 behavior. |
| Nested TCP listeners | 24 | Review client source, VLAN scope and TMM precedence. |
| HTTP, HTTPS and TCP monitors | 24 | Review uneven intervals and probe load, including inherited settings. |
| WAF with TLS or HTTP profiles | 16 | Review on ASM with LTM. The APM inventory lacks ASM and stays held. |

All 140 restored the exact modeled baseline. All 812 single-command omissions failed. Sixty-two more distinct inputs pass both profiles. The other 16 gained coverage on one profile. A valid inverse alone cannot qualify traffic handling, live recovery or deployment.

Across all 8,880 inputs, the two offline engines agreed on all 17,760 input and profile pairs. All 5,089 passing profile checks restored their baseline. All 26,073 incomplete scripts and 5,087 wrong-target controls were blocked. The impact assessment independently blocks 195 passing profile checks. Another 4,627 require review and 267 are ready for review.

The editor covers 2,209 distinct accepted inputs that still require review in its existing lookup. Another 27 APM acceptances are reserved for independent prediction checks. See `test/rc91-frozen-rehearsals.test.mjs` for the evidence and deployment gates.

## Earlier inverse checks

Nine more accepted inputs now pass strict validation on both original profiles. Six use single-rule HTTP host or path routing and three use guarded forwarding. These 18 profile checks need further service review. No additional appliance observations were collected.

Across the entire frozen set, native Rust and browser WebAssembly agreed on all 17,760 distinct input and profile pairs. All 4,949 passing profile checks restored the modeled baseline. Removing one inverse command at a time blocked 25,261 incomplete scripts. Substituting a nonexistent target blocked 4,947 scripts with a Common partition delete. The risk assessment independently blocks 103 passing profile checks.

The editor now explains all 2,271 distinct accepted inputs still held in its existing lookup. Another 27 accepted APM inputs remain independent prediction tests. For 1,081 editor inputs, at least one different inventory or edited proposal passes strict offline rollback. The original still requires review. Run `node --test test/rc91-frozen-rehearsals.test.mjs` to check these counts and the original holds.

* The three-family selection has 827 separate inventory rehearsals across 1,407 held profile checks. Another 308 only restore the modeled object list and 272 involve unresolved first use.
* With nominal GTM added to the synthetic inventory, 50 ASM and 34 APM profile checks for two monitored sites passed rollback. The verifier blocked all 940 single omissions. With nominal AFM, 114 ASM and 82 APM profile checks for firewall services passed. It blocked all 860 single omissions and 208 premature deletions. These counts overlap the inventory totals. Neither VE was reprovisioned.
* Six DNS rehearsals now leave unrelated HTTPS ports alone. Twelve gateway checks explain implicit self IP service access even when deleting the new objects restores the model. A restored object list cannot establish access control, traffic behavior or committed recovery.

## Previous scoped release results

Compared with [the refusal checks](https://github.com/mikempw/insight-waf-studio/pull/89), another 192 distinct inputs pass on both modeled profiles. These cover 82 HTTP method policies, 31 literal iRule services, nine additional HTTP route policies and 70 combinations or standalone declarations involving isolated objects. Overall, 2,415 accepted inputs now have a strict pass on both profiles. All 4,141 refusals stay blocked.

Across 273 distinct proposals, 459 individual profile checks gained a verified local inverse. Of these proposals, 81 still require review on the other profile. Replaying the generated scripts restored the exact modeled baseline 459 times. Removing one command at a time produced 2,183 incomplete scripts. Every incomplete script was blocked.

A strict pass covers the configuration and inverse in the model. The separate impact assessment still blocks 53 of these 459 profile checks across 35 unique inputs. Their virtual servers have no available backend. Of the other checks, 244 require further review and 162 are ready for review. None authorizes deployment.

* HTTP method checks cover literal conditions, pool choices, fallback actions and a limited shared WAF policy. No live enforcement is inferred.
* iRule checks cover a bounded literal pool selection with an attached TCP service. Dynamic Tcl, ambiguous fallbacks and unsupported transports remain under review.
* The empty lab model permits independent new partitions, sync-only groups and template-free application services with disjoint names. The model requires the appropriate provisioning for module-specific declarations. It cannot predict device trust or synchronization.
* The original lab inventories lack GTM. In the previous inverse build, on an alternate synthetic inventory with GTM nominal, 141 DNS declarations have reversible models. They remain held on the original profiles. [Earlier lab evidence](RC46.md) shows why acceptance alone cannot establish readback or cleanup.

## Earlier refusal checks

The final 489 rejected inputs from [the earlier run](https://github.com/mikempw/insight-waf-studio/pull/88) now produce strict FAIL on both modeled profiles. These include 296 MCPD rejections, 179 syntax refusals and 14 input errors. Changes cover gateway reachability, IPv6 prefixes, APM and AFM dependencies, policy conditions, service settings, persistence and DNS. In the credential template, the missing LDAP pool selection is checked independently of the credential. Neither bind success nor an exact match to the substituted input is inferred.

At the refusal checkpoint, the fixed catalog contained 4,141 distinct blocked inputs, 4,713 accepted inputs and 26 warnings. Of the accepted inputs, 2,223 have a strict modeled pass on both profiles and 2,490 still require review on at least one. This includes opaque object bodies, provisioning dependencies and unverified inverses. Both profiles must agree before an input leaves review. All 26 warning inputs remain held. No accepted input was promoted or rejected.

The two lab inventories model LTM with ASM or APM. A partial export may omit dependencies, so the new rejections are limited to the modeled baseline. No new VE probes, production writes or traffic tests were performed.

## Previous replay

The [previous release](https://github.com/mikempw/insight-waf-studio/pull/87) left 4,155 inputs under review. This update closes 1,150 of them on both original VE profiles. All 1,044 MCPD rejections and 106 syntax refusals now block the merge. The syntax refusals were address-list and port-list formats on two non-AFM profiles. They do not establish behavior on an AFM-provisioned target.

The new checks cover missing LTM, DNS, ASM, APM and AFM references, listeners missing required HTTP processing, weighted connection limits, monitor attachment, SNAT pools and route domains. They are limited to the modeled lab inventory. Repaired or renamed inputs must be evaluated again. Neither a repair nor a synthetic test inherits the original appliance result.

Of 8,880 distinct inputs, 5,875 have a definitive local verdict on both profiles. A forecast can match the recorded outcome while strict verification remains under review. The 489 refused inputs still under review include access customization, method conditions, gateway reachability, persistence and other unsupported forms. The 2,490 accepted inputs still need complete validation or a verified offline inverse on at least one profile. The 26 warnings cover 19 monitor and seven access logging cases.

## Earlier replay

- The strict verifier detects missing typed object dependencies on the isolated TMOS 17.5.1.6 fixture. This accounts for 744 distinct rejections. A virtual server that depends on a missing pool is one example. The fixture deliberately starts with only a hostname, LTM and either ASM or APM. A partial customer export may omit existing objects, so the fixture rule does not apply to arbitrary exports.
- For 91 more inputs, an attached first-match policy has conditional ASM actions and no unconditional fallback. A matching test request cannot establish coverage of other traffic. The strict check rejects these modeled policies before request simulation.
- Both VEs rejected all 835 inputs in recorded validation-only checks on 17.5.1.6 build 0.0.25. Each device's diagnostic is preserved. No accepted configuration was promoted to PASS. No appliance was contacted during this replay.

## Reproduce the comparison

Use Node.js 24 and run `node scripts/rc91-review-progress.mjs`. Add `--native` with the matching release build of `studio-validation` in `$CARGO_TARGET_DIR/release` or `offline/validation/target/release`. Run `node --test test/rc91-review-progress.test.mjs` for the pinned results and evidence integrity checks.

The [starting ledger](test/rc91-review-start.json) pins the prior worker values and receipt hashes. The comparison verifies both recorded outcomes and retains all original forecasts. A change to FAIL requires paired refusal evidence. A change to PASS requires a reviewed proposal, both original acceptances and a matching replayed inverse on the specified profile. Run `node --test test/rc91-accepted-undo.test.mjs` for the complete omission test. Repeated inputs and both profiles account for 5,408 changed observations including one repeated accepted partition declaration.

## Release limits

The catalog measures exact merge inputs. It cannot establish coverage of every possible module combination, successful TMM traffic handling, or recovery from a committed change. The [73 recovery reviews](RC91-RECOVERY-REVIEWS.md) are tracked separately. Both device holds and the production deployment block remain in effect.

## Module checks for the frozen reviews

Use Node 24 in the prepared validation checkout. Run `node scripts/rc91-provision-audit.mjs --groups` for the group counts or `node scripts/rc91-provision-audit.mjs --native --csv > module-checks.csv` for the comparison. The native option requires the locked release classifier in the validation target directory and the current Linux review binary. The command reads the [paired provisioning results](RC91-SANDBOX-RECOVERY.md#results-on-26-december-2026-utc) locally.

Every row retains the original outcome and strict hold. The columns for each lab give the candidate additions, the recorded module transaction, findings on a synthetic inventory and the hash of any modeled inverse. The final column gives the resource retries on the six affected inputs. An empty request means this mapping has no addition to try. A hidden object family suggests a candidate module but does not establish its complete dependencies. The SSLO provisioning statement remains part of the proposal to preserve first-use behavior.

| Result | ASM + LTM | APM + LTM |
| --- | ---: | ---: |
| Modeled pass on the candidate inventory | 1,516 | 1,413 |
| Still needs review | 482 | 585 |
| Needs a temporary credential | 1 | 1 |

Of 1,999 proposals, 1,322 had the same modeled inverse on both candidate inventories. Each modeled pass includes explicit inverse replay and a negative check omitting the first inverse command. The six proposals affected by the three disk refusals are in that set. Only 1,316 passed the two modeled checks without a rejected resource request. The 676 other noncredential proposals still need review on one or both candidate inventories. No synthetic inventory or resource check replaces a committed inverse and a service test. All 1,999 original reviews remain open.

The verification screen reports resource observations only for exact held lab proposals. A changed proposal or imported baseline loses that observation. The recorded application and provisioning decisions are separate because acceptance of the original file can coexist with a module resource rejection.

## Visibility across all outcomes

Use `node scripts/rc91-review-readback.mjs --after-resize` and read `pairedVisibility` to count each proposal across both profiles, including warnings. The older `summary` groups accepted proposals by the profiles still under review and counts warnings separately.

| Hidden declarations | Accepted | Monitor warning | Access logging warning | Total |
| --- | ---: | ---: | ---: | ---: |
| Both VEs | 1,548 | 0 | 1 | 1,549 |
| ASM + LTM only | 185 | 0 | 6 | 191 |
| APM + LTM only | 196 | 0 | 0 | 196 |
| Neither VE | 44 | 19 | 0 | 63 |
| Total | 1,973 | 19 | 7 | 1,999 |

The 1,929 accepted proposals with hidden declarations and seven access logging warnings account for 1,936 proposals. There are no unknown declarations in these listings. Of the 63 with visible declarations, 43 still require prior-state or provisioning proof, one lacks a certificate binding and 19 have monitor timing warnings.

For all 26 warnings, the CSV’s **Next checks** column identifies an edit accepted by both VEs in recorded validation. Each monitor entry names the one-based line in the original proposal and its tested timing change. Inheriting timing means removing the specified override. The [corrected monitor trials](test/rc91-ve-monitorfix.json) accepted creation but rejected every combined creation and removal validation with `01020036:3`. A combined transaction cannot establish whether undo after a separate commit works. Access logging comparisons added the default log setting. Verify the intended destination before using that change. A revised proposal has a different identity and needs its own rollback evidence. None of these edits is applied automatically.

## Readback after the 114 GiB restart

Run `node scripts/rc91-review-readback.mjs --after-resize --native --csv > post-resize-reviews.csv` in the prepared checkout. This works offline with the [paired disk readback](test/rc91-ve-disk-readback.json). The original 1,999 proposal checksums and MCPD outcomes stay bound to their recorded input files. The post-restart data covers 55 named families and four prior settings per profile. Both profiles retained exactly the earlier visibility and settings. ASM + LTM could list 23 families and APM + LTM could list 28.

The export flags the changed checkpoint and keeps all 1,999 original reviews open. A list query cannot verify the acceptance of a new proposal or its rollback. No post-restart provisioning request or proposal was submitted. See [maintenance and diagnostics](RC91-SANDBOX-RECOVERY.md#f5bigip2-maintenance-and-passive-review).

## Resource checks at 114 GiB

Run `node scripts/rc91-maintenance-review.mjs --native --csv > maintenance-reviews.csv` in the prepared Linux checkout. Omit `--csv` for the totals. This replays the recorded [paired resource checks](test/rc91-ve-maintenance.json) locally. The two rightmost columns map the proposal’s candidate module request to the 114 GiB maintenance run. They keep the earlier 113 GiB observations and strict verdicts intact. The earlier post-restart proposal column concerns resubmission of the application change itself. No such application changes were submitted in this resource test.

| Result by proposal | ASM + LTM | APM + LTM |
| --- | ---: | ---: |
| Candidate module request accepted and discarded | 1,796 | 1,785 |
| Module request rejected | 0 | 6 |
| No additional module request | 203 | 208 |

The 26 proposals with no request on either profile and the 1,973 with at least one request account for the same 1,999 proposal identities. The 1,973 include six with a refusal. The six affected archive positions are cover2 #32, #34 and #106, cover3 #232 and #250, and cover5 #102. The archive uses zero-based indexes. All 1,999 remain under review.

On 26 December 2026 both profiles repeated 92 nominal resource requests and eight no-change controls. The first VE accepted all 100. The second accepted 97 and refused the same three triples as before. The 18 targeted retries also repeated the earlier decisions. All accepted transactions were discarded. No new result supersedes the original application-level MCPD acceptance or warning. An unchanged module check cannot establish successful provisioning, traffic or recovery.

After the trials, a read-only diagnostic on the second VE identified exactly 15 matching refusals in the preceding 20 minutes. Twelve came from the targeted comparison and three from the full run. All reported 28,138 MB required and a provisioning limit of 25,115 MB. The post-restart disk size was 116,736 MiB and VG free space was 40,156 MiB. The two figures for capacity in the log did not change from the 113 GiB test. Disk size and free space alone are insufficient to determine the module limit. The log is an operator observation separate from the transaction evidence. See [F5's disk capacity guidance](https://cdn.f5.com/product/bugtracker/ID2459237.html).
