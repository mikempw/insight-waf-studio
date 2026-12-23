# Insight BIG-IP Studio RC.81 handoff

## Installation and release status

As of 2026-12-23, the local branch rc81-profile-validation builds on RC.80 commit 233c540. The WSL container insight-studio-rc81 serves http://localhost:8080/ using a verified copy of the RC.80 volume. The prior container and original volume remain available. The WSL script /home/mike/insight-rc81-ui/update.sh accepts rollback to return to RC.80. Later changes remain in the separate RC.81 volume. This switch affects Studio only.

The installed image is sha256:d0b6511003437e9ee8c7fa41c3238ac2ec02c6c6174e8209b609595f52c82273. The rendered page, wizard, readiness, evidence table, worker, controller summary and package version matched the tested files. The local read-only summary helper also received the paired-count checks.

## Paired appliance evidence

The two reserved VEs ran TMOS 17.5.1.6 build 0.0.25 with ASM/LTM and APM/LTM. The original archive, exact pair and scoped inventory matched before and after the run, including the previously recorded update-status difference. Neither appliance was reprovisioned. The only new lab operation accepts fixed validation batches and discards the transactions.

| Test on each profile | Inverse sequence tested in a second transaction with the setup |
| --- | --- |
| Create client SSL profile from /Common/clientssl | Remove profile |
| Create server SSL profile from /Common/serverssl | Remove profile |
| Create automatically tagged VLAN with untagged data port | Remove VLAN |
| Create client SSL profile, node, monitored pool and TLS listener | Remove listener, pool, node and profile |
| Create VLAN and self IP with port lockdown | Remove self IP before VLAN |

MCPD accepted all ten batches per appliance. Both explicit-tag controls produced the expected 01070061 rejection. Keep explicit-tag rollback separate. These results cover exact inputs only. No certificates or keys were installed, no TLS session was established and no committed change was rolled back. The wizard checks assumptions locally. New profiles and untagged interface creation are outside the general trusted VE command adapter. The fixed lab tool cannot accept customer input.

For repeat collection use the original controller and [RC.80 preflight instructions](RC80.md). Run drift-rc73, profiles-rc81 once per pinned target, then drift-rc73 again. Require the reviewed scope before and after. Save only compact tool data as editor-asm,ltm.json and editor-apm,ltm.json in a new private directory. Within one hour run node scripts/rc81-evidence.mjs with the absolute directory as its only argument. Review the generated diff. The public record is test/rc81-live.json. A digest detects changed inputs and cannot authenticate an observer.

## Qualification and remaining work

The wizard has 12 modeled tasks, 67 planning-only tasks and one WAF handoff. Exact recorded matches include the setup commands. Custom inputs are verified offline without inheriting a live result. Untagged interface collisions, conflicting profile types and missing dependencies prevent a pass.

Chrome passed the five guided workflows on the installed service at 1280 and 375 pixels, 29 exact matches, 12 offline models and six invalid or unsupported inputs. Separate suites exercised policy creation, recovery, replay, approval and historical LTM classification. Expected rejections in the historical corpus are not new appliance observations.

Node 24 ran 649 passing standard tests and skipped six privileged cases. The separate privileged subset passed 52 including those six. The isolated container smoke, recovery and RC.80 upgrade checks passed. One parallel synthetic HA run returned HOLD. It passed on rerun and in five consecutive isolated repeats. Its cause remains undetermined. The test now records the scenario, fault and acknowledgement counts. Production timing limits are unchanged.

Customer Git checks the latest 20 receipt integrations, rollback references, merge content and branch drift. The loopback TLS Git test does not demonstrate hosted approval rules. The controller recovery drill kills synthetic journal owners mid-apply and mid-inverse and verifies restoration, stale backup refusal, replay prevention and competing writer holds. It requires a separately retained current digest.

Run from the repository in the original WSL environment with Node 24 and the offline dependency cache.

~~~bash
node --test test/*.test.mjs
node --test test/rc60-git.integration.mjs
node test/rc61-upgrade.mjs --rc80
node test/rc81-operations.mjs
node scripts/disposition-check.mjs
journal=$(node --input-type=module -e 'import {labJournal} from "./test/rc57-authority.mjs";console.log(labJournal())')
node scripts/release-readiness.mjs --journal "$journal"
~~~

Both diagnostics intentionally exit 1 on a hold. The original journal showed 16 records, two pending cases, two quarantines, zero dispositions and no active reservation. The archive matched. TRUST_POLICY_MISSING and an absent broker endpoint prevent independent disposition. Preserve the original journal. A single signed disposition requires independent audit and cannot release the holds by itself. See [the earlier handoff](HANDOFF-RC79.md) for incident history.

Production 1.0 is blocked. The release diagnostic currently has no qualified production operations. Independent recovery custody, writer fencing, live rollback and HA continuity, historical drift resolution, provider approvals, identity checks, multi-host restoration, security review and independently reviewed deployment adapters remain open. No new controller journal, automatic release or alternate target was introduced.
