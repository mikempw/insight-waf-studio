# Insight BIG-IP Studio RC.91 qualification record

## Current paired validation

Use the six `-disabled-modules` files and `SHA256SUMS-disabled-modules.txt` from RC.91. The [disabled inventory regression](RC91-REVIEWS.md#disabled-module-rollback) now blocks all 7,027 affected offline checks. The [strict replay](RC91-REVIEWS.md) covers 8,880 distinct files on the two original inventories. Both engines block all 4,141 refused files. Of the accepted files, 2,740 pass with modeled restoration on both profiles and 1,973 still require review. Another 26 produced warnings. The [firewall checks](RC91-REVIEWS.md#firewall-attachment-and-access) improve diagnosis without reducing the 1,999 open reviews. Supplemental module profiles do not establish recovery on the original VEs.

The [73 live recovery reviews](RC91-RECOVERY-REVIEWS.md) track separate requirements for committed restoration and service checks. Both VEs remain quarantined for writes. No deployment is qualified.

## Earlier DNS and WAF rollback checks

Use the six `-dns-waf-rollback` files from RC.91. [Current results](RC91-REVIEWS.md) cover the same 8,880 unique inputs on the original two profiles. Both offline engines block 4,141 refused inputs and verify 2,710 accepted inputs with exact modeled restoration. Another 2,003 accepted inputs and 26 warnings still require review. The archive contains validation-only observations. Keep the 73 live recovery reviews and both quarantines open.

The rollback rehearsal compares exact archived profiles for 511 held declarations. A separate [synthetic inventory audit](RC91-REVIEWS.md#rollback-on-a-synthetic-inventory) covers 585 checks on 343 existing proposals. These groups overlap. A different module inventory cannot clear the original review. See [paired acceptance and rollback](RC91-REVIEWS.md#paired-acceptance-and-rollback) for reproduction steps and limits.

## Earlier refusal checks

Use the six `-refusals` files. [All 4,141 distinct refused inputs](RC91-REVIEWS.md) now fail strict verification across both modeled lab profiles. The catalog remains fixed at 8,880 inputs. The remaining 2,516 reviews include 2,490 accepted configurations and 26 warnings. Recorded results do not establish a live rollback. Both device holds and all 73 recovery reviews remain.

## Earlier frozen catalog replay

Use the six `-frozen` files. The [frozen catalog](RC91-REVIEWS.md) remains at 8,880 distinct inputs. Another 1,150 refusals now fail strict verification. Of 3,005 remaining reviews, 2,490 were accepted, 489 refused and 26 returned warnings. This is an offline replay. The 73 committed recovery reviews and both quarantines remain open.

## Earlier dependency checks

Use the six `-reviews` files. The [offline replay](RC91-REVIEWS.md) resolves 835 paired refusals and leaves 4,155 distinct inputs under review. The 73 live recovery cases remain blocked.

## Earlier HTTP profile checks

Use the six `-http-profiles` files. [HTTP profile checks](RC91-HTTP-PROFILES.md) cover header and body options, client SSL, WAF, access and persistence. These checks leave both recovery holds in place.

## Earlier cookie persistence checks

Use the six `-cookie` files. [Cookie persistence](RC91-COOKIE.md) covers custom profiles, validation-only TMSH edits, and incorrect rollback values. [Source address persistence](RC91-SOURCE-MASK.md) compares custom masks, timeouts and historical HTTP traffic. [DNS site failover](RC91-FAILOVER.md) covers the two-site health model, paired file observations and historical DNS replies. [HTTP method routing and WAF fallbacks](RC91-METHODS.md) covers method predicates, explicit protection for other requests and a separate prediction trial. [Firewall ports and service paths](RC91-FIREPORTS.md) covers 160 paired file comparisons, staged and enforced rules, and structural rollback. [Node and member availability](RC91-AVAILABILITY.md) covers TMSH and file validation, service capacity and incomplete undo. [LTM priority and HTTP responses](RC91-PRIORITY-TRAFFIC.md) covers 56 paired batches and a separate historical replay of 144 replies. [Destination translation](RC91-DNAT.md) compares staged transactions with edits to populated services and checks each backend endpoint. [IPv6 gateway checks](RC91-IPV6.md) cover host routes, equivalent address spellings and different paths to each backend. [Routed service checks](RC91-GATEWAYS.md) cover the client VLAN, self IPs, static routes, pool members and SNAT together. [iRule pool selection](RC91-IRULES.md) covers the paired validation of HTTP path, hostname, request and connection events. [DNS, HTTPS and WAF](RC91-DNS-WAF.md) covers 120 additional declarations per VE. These results apply to the recorded TMOS build and do not establish live traffic or committed recovery.

## Earlier pool health checks

Use the six `-health` files. The [pool health report](RC91-HEALTH.md) covers 182 fresh file checks and 90 validation-only transaction observations across both VEs. Studio now checks monitor inheritance and rollback order. The corrected predictions match the recorded outcomes, including three TMSH refusals before MCPD submission per device. An accepted later command can hide an invalid first edit. Both incident holds remain active and committed recovery is unverified.

## Earlier DNS and HTTPS checks

The [DNS, HTTPS and firewall report](RC91-EDGE.md) covers 159 declarations checked on both VEs. Both VEs sometimes accepted missing firewall policies on later listeners. Studio flags every missing attachment, regardless of order. Corrected forecasts match all 318 outcomes on replay. The 766 traffic probes were offline. The two incident holds remain active. No committed rollback was exercised.

## Earlier IPv4 and IPv6 priority checks

The [IPv4 and IPv6 priority report](RC91-DUAL.md) covers 44 TMSH batches and 58 file imports per VE. The corrected models match 204 observed results on replay. Both VEs rejected unaligned IPv6 source networks and bare IPv6 sources. The priority trace separates modeled outage candidates from the 160 earlier HTTP replies and the first failed IPv6 failback attempt. Both incident holds remain active. These checks did not verify committed rollback or live service recovery.

## Earlier source persistence and FastHTTP checks

Use the six `-affinity` files. The [source persistence and FastHTTP report](RC91-AFFINITY.md) covers 40 TMSH batches and 38 file imports per VE. The corrected engines match all 156 observed outcomes on replay. Both VEs rejected one-sided FastHTTP attachments and accepted FastHTTP with a cookie primary. The UI separates 96 older replies from the new validation-only runs. No traffic or committed rollback was tested in these runs. Both incident holds remain active.

## Earlier HTTP replay

Use the six `-http` files. The [HTTP service replay](RC91-HTTP.md) covers 68 transactions per VE. Each accepted 39 and rejected 29. The updated forecast matches all 136 outcomes on replay. The editor compares modeled origins with 48 earlier replies and blocks all eight supplied rollback omissions. No new traffic, committed restoration or deployment was verified. Both recovery incidents remain open.

## Earlier access policy checks

Use the six `-access` files. The [access policy checks](RC91-ACCESS.md) cover 147 configurations per VE. Each accepted 48, rejected 96 and returned three logging warnings. The corrected predictors match all 294 observations on replay. No authentication, live traffic, recovery or deployment is qualified by these checks. Both incidents remain open.

## Earlier DNS checks

Use the six `-sites` files. The [DNS service checks](RC91-SITES.md) cover 102 configurations per VE. Each accepted 69 and rejected 33. The predictors match all 204 observations on replay. Neither VE has GTM provisioned. No live traffic, committed restoration or deployment is qualified by these results. Both recovery incidents remain open.

## Earlier paired validation

Use the [RC.91 module matrix](RC91-MCPD-MATRIX.md) for the latest comparison and limitations. Both VEs tested 1,989 merges each. The corrected Rust and browser forecasts matched 3,978 outcome classes. The `-matrix` assets include the forward validator and the browser safeguards. Live deployment remains disabled.

## Earlier checks

**Decision on 24 December 2026 UTC — PASS for the 95 recorded validation-only merges and the separate 88 validation-only transactions. HOLD for production deployment.**

| Item | Verified scope |
| --- | --- |
| Initial RC.91 build | 1.0.0-rc.91, connected build `b0ffa1770d4609dceb32d457d7719dc3df355edf`, Docker health check passed |
| Image ID | `sha256:94ae26b4182f87fba8d230a5263472ac967e7cb970ece4300960371735577a32` |
| Evidence revision | `c7cbffd9e3ad3ee069f79a456f4195e6df3a78c6` |
| Appliance scope | Two BIG-IP VEs on TMOS 17.5.1.6 build 0.0.25 |
| Observed outcome | 89 ASM/LTM and 6 APM/LTM validation-only merges accepted. Running configuration unchanged. |
| Evidence check | The original private receipt reproduced the [published summary](test/rc91-ve-merge.json) exactly. Its three suite digests matched the prior run. |
| Published summary SHA-256, LF | `5fb7177e3bd758b86d0f763c83f32463d08557a5731f0b54625e0d1c45009a6b` |
| Focused recheck | 88 tests passed, zero skipped. The service and crash tests used simulated devices. |

The result applies only to the recorded inputs on their respective profiles. It gives no approval for committing changes. No new appliance transactions were run during this evidence review.

## MCPD comparison on the two original VEs

On 24 December 2026 from 16:26:59 to 16:34:27 UTC the [repeat trial](test/rc91-ve-ltm-repeat.json) reproduced the [previous results](test/rc91-ve-ltm.json) for all 79 distinct TMSH batches. Both VEs ran TMOS 17.5.1.6 build 0.0.25. Each transaction used validate-only and discard. The running configurations were unchanged.

| Profile | Accepted by MCPD | Rejected with 01020036 | Forecast disagreements | Unknown |
| --- | ---: | ---: | ---: | ---: |
| ASM + LTM | 70 | 9 | 0 | 0 |
| APM + LTM | 70 | 9 | 0 | 0 |

The [comparison](test/rc91-tmsh.test.mjs) verifies native Rust and WASM report equality. The forecast uses the report and exact input digests. A separate index displays the recorded lab result for the matching commands. These are repeat tests of known examples. The 158 observations do not measure accuracy on unseen inputs, other versions or the entire product.

Of the 70 accepted batches, the strict engine passed 12 and flagged 58 for review. Zero monitor timing, thresholds above available membership and rate masks can cause traffic or recovery problems even when MCPD accepts the syntax. Every rejection involved creating and deleting the same HTTPS monitor in a single transaction. The alternate service uses an existing monitor. Validate the chosen monitor's health behavior separately.

Open **Change verification → Try LTM validation** in the MCPD comparison build. The tested alternative is available for each of the 29 original forward examples. Editing the batch removes the exact record. Sixteen separate previously accepted editor and TLS examples outside this index also received a possible-acceptance forecast. These were offline replays only.

~~~sh
node --test test/rc91-tmsh.test.mjs test/rc91-ltm-trial.test.mjs
python test/rc91-ltm-browser.py
~~~

## Updated RC.91 adapter

The updated connected build is `e0dcf3a1e5e6fb8f5fe0ebd1fe25e1d055365791`, Docker image `sha256:a059834d0025a4c09453d39093610d5bdbf0f92fef661d988166665194eadab3`. The private service now binds the fixed LTM pool priority action to an explicit adapter. Its tests used a simulated device channel. The [handoff](HANDOFF-RC91.md#earlier-connected-adapter-build) describes the test boundaries.

## Paired MCPD checks completed at 13:50 UTC on 24 December 2026

The [sanitized receipt](test/rc91-ve-priority.json) records the original VE pair. Its LF SHA-256 is `f001a47d384cacb6b8b54be262c62b3f4c39964b7acbff794494b222951e1131`. The [regression test](test/rc91-ve-priority.test.mjs) binds the adapter's command digests to the fixed forward and inverse suites and compares the observed results with the prior run.

| Profile | Service and cleanup batches | Independently constructed post-change and recovery batches | Settings batches | Invalid controls rejected |
| --- | ---: | ---: | ---: | ---: |
| ASM + LTM | 24 | 16 | 8 | 2 |
| APM + LTM | 24 | 16 | 0 | 2 |

The service fixtures span IPv4 and IPv6 with HTTP and TLS. The inverse-only fixtures construct a member at priority 15 and validate restoration to 5 without relying on a previous forward change. The settings checks cover NTP, Analytics, URL database and SSLO. Both running configurations were unchanged. The diagnostic comparison still classified both historical differences as software update status only. Neither license query established more than an active modules heading.

The existing attended MCP tools validated and discarded these batches. They did not dispatch live writes through the new service. No committed restoration, persistence after restart or traffic recovery was measured. The controller still needs independent authority and exclusive management access. Neither the previous license-invalid isolated guests nor the current observations qualify restoration.

## Local recovery assessment

Build `553d15027dea2cdfc2a78bf7c56225bdcd832027` ran in Docker image `sha256:cfa4ae623a15f7a9e6d46bf1cf3d708fc5ca6de8604b0dd58537234c479d9ad1`. Studio prepared [two prospective recovery drafts](HANDOFF-RC91.md#studio-recovery-plans) from the original local records, a new paired baseline and the existing archive manifest. Full encrypted stream readback succeeded for both VM disks. No guest restore or live rollback occurred during this assessment. The historical recovery evidence is still incomplete.

## Studio access check

Connected build `78ce47d8f02ef9ffab9e508cf386cb77bed4df98` runs in Docker image `sha256:2f783264f13153f89ce63852bb796d57209d97cdd6be4d715c7a009de28452fd`. Both WSL user sockets were active. The service passed the local journal restore drill, health check and installed file comparisons.

| Check | Result |
| --- | --- |
| Clean Linux suite with pinned Rust executable | 1,191 passed, zero failed, six privileged skips |
| Separate privileged proxy and lock tests | All 16 passed, including the six skips |
| Chrome on port 8080 at 1280 and 360 pixels | Local access, draft checks, generation, download, rejection and correction passed |
| Original controller | A competing lock returned busy. After release, 16 concurrent requests shared one result. The journal identity, counts and binding were unchanged |
| Local route | Missing header returned 405 and a foreign origin returned 403 |
| MCP service guard | The original controller refused entry before transport. Isolated tests covered contention, wrong inode, empty journal, interruptions and pending changes |
| Pinned offline Rust model | Sample edit 5 to 15 and inverse to 5 passed. Starting at 7 blocked the stale inverse |
| Standalone distribution | Windows and WSL builds were byte-identical. The [checksum](STUDIO-OFFLINE.md) was updated |

The [in-app check](HANDOFF-RC91.md#one-click-studio-check) consumes the recorded RC.91 validation evidence. It does not contact either VE. The controller lock covers cooperating Studio operations. The shared lab login cannot provide independent human approval. No deployment capability is issued.

## Post-publication VE check

At 14:55:17 UTC on 24 December 2026 the original controller completed [a fresh comparison](test/rc91-ve-baseline.json) using the attended, read-only MCP baseline tool. It took four paired observations on the ASM + LTM and APM + LTM VEs. Both consecutive results matched the state recorded in both local recovery drafts. The scoped baseline matched. Both full historical comparisons still differed in software update status. The license checks returned module listings only. The private samples, drafts and inventory stay on the original controller.

Before the LTM follow-up, the RC.88 and RC.91 series contained 643 accepted batch executions including repeats, 18 expected rejection checks and zero proven committed restorations. Those totals exclude baseline inspections. A repeated batch contributes no new coverage. The 95 merge checks were run three times. The 73 offline recovery reviews remain open.

The [published prerelease](https://github.com/mikempw/insight-waf-studio/releases/tag/v1.0.0-rc.91) retains its original tag and checksums. The downloads with `-ltm` in their names include the following Studio fix.

## LTM follow-up completed at 15:24 UTC on 24 December 2026

The [paired receipt](test/rc91-ve-ltm.json) records the same 79 validation-only tests on each VE. MCPD accepted 70 per VE, including all 29 original LTM forward batches. It accepted 27 of the 29 original combined change and cleanup batches. Neither VE retained a configuration change.

For two originals and one corrected timing example, MCPD reported `01020036:3` for a missing HTTPS monitor. Each failed three ways per VE. The combined batch failed, detaching the pool first also failed, and a monitor-only create and delete pair reproduced the error. That isolates the transaction pattern without assuming an internal MCPD cause. Both VEs accepted service cleanup that retained the monitor. They also accepted the alternative using the existing `/Common/https` monitor and its service cleanup. Check its settings against the service requirements before reuse.

Studio now flags this combination and offers a separate TMSH alternative for the 29 unedited LTM examples. The earlier `-ltm` build left this check to Studio. The `-engine` revision below adds the check in Rust. A matching final object graph cannot establish that MCPD will accept all intermediate operations. Testing a custom monitor removal after a separate commit still requires an appliance recovery trial.

Across the tracked series the updated totals are **783 accepted executions, 36 expected rejections and zero proven committed restorations**. The additional 140 accepted executions and 18 rejections include controls and repeats. No recovery review was closed by a discard-only check.

## Engine and recovery recheck

At 15:43 UTC on 24 December 2026 both original VEs completed a new [baseline comparison](test/rc91-ve-recheck.json). Both license reads showed module headings only. At 15:48 UTC the [fourth merge run](test/rc91-ve-reviews.json) reproduced the 95 accepted validations, including controls. The series now has **878 accepted executions, 36 expected rejections and zero committed restorations**. Both original VEs remain quarantined. These observations provide no license, lock, release or restoration authority.

The [73-case report](RC91-RECOVERY-REVIEWS.md) binds the latest merge suites to profile, proposal, baseline and inverse. Fifty original literal proposals matched the tested profile. Two more matched by template. The remaining 21 required a different profile. Sixty-six structural inverses restored the modeled object list. Seven cases lacked prior state. Both engines blocked 242 omissions and 14 wrong targets. A separate cross-engine rehearsal compared 633 reports including 402 damaged inverse controls. These totals overlap.

Build `8e2cff8` includes the Rust transaction check for same-batch HTTPS monitor creation and deletion. Direct CLI and WASM checks reproduced all nine rejected patterns on each profile. For the 70 accepted vectors per profile, strict replay returned 12 passes and 58 reviews. MCPD acceptance alone does not resolve health, recovery or service questions. The rebuilt predictors matched 3,162 historical forecasts. The two CLI builds and both rebuilt WASM worker files matched across clean builds.

The active worker files live in `public/`. The two frozen JavaScript workers in `test/recorded-rc88/` reproduce the original evidence only. The historical CLI is rebuilt separately from the pinned commit in a full checkout. Use Node 24, Rust 1.92.0 with wasm32-unknown-unknown, Clang and LLVM 18, and the cached dependencies on Linux x86-64 or WSL.

~~~sh
bash scripts/build-recorded-cli.sh
cargo build --locked --offline --release --manifest-path offline/Cargo.toml --bin bigip-offline
install -Dm755 offline/target/release/bigip-offline offline/bin/linux-x86_64/bigip-offline
bash scripts/check-validation-worker.sh
node scripts/rc91-review-audit.mjs
node --test test/rc91-ltm-trial.test.mjs test/rc91-review-audit.test.mjs
~~~

## Production decision

The original controller reported two pending quarantines, two missing recovery plans and zero dispositions. Exclusive management control remained unproven. The readiness diagnostic read the journal successfully and returned **zero qualified production operations** and 12 blockers. The 73 recovery reviews lack proof of live restoration. The production device adapter, independent authorization and security review remain outstanding. See the [full findings](HANDOFF-RC91.md#release-decision).

This record documents internal QA. It grants no deployment authority, independent approval or vendor certification. RC.91 remains a release candidate.

## Reproduce the decision

Use Node 24 on the original Linux controller as the journal owner. Set JOURNAL to the existing rehearsal journal. The last two commands return exit code 1 for an inspected hold.

~~~sh
node --test test/rc88-review-trial.test.mjs test/rc91-*.test.mjs test/release-version.test.mjs test/pool-*.test.mjs test/rc88-deployment*.test.mjs
node scripts/rc88-incidents.mjs check
node scripts/release-readiness.mjs --journal "$JOURNAL"
~~~
