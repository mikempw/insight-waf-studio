# RC.91 linked HTTPS service checks

## Reproduce a missing reference

Open **Change verification**, choose **Configuration merge**, then **Build an HTTPS service with policies**. Leave the object prefix at its default for an exact example. Select a modeled profile. Choose the service features and **Try a missing dependency**. Studio lists only references that the selected service uses.

For example, enable DNS and remove the DNS pool on the Wide IP. Generate the change. Both lab VEs rejected the reference with `01070233`. In **Service correction**, compare the alternative and run **Check alternative offline**. The rejected draft stays in the editor. Back on the configuration tab, **Restore reference in preview** restores the example. Generate again to check it. Declining replacement preserves the earlier draft.

The DNS pool uses a static fallback address. These checks cannot establish that DNS answers, TLS handshakes, WAF enforcement, access sessions, firewall filtering, backend health or failover work. Check licensing and provisioning separately.

## Dependency results

On TMOS 17.5.1.6 build 0.0.25, both original VEs completed 240 guarded verify-merge calls each. They had ASM + LTM and APM + LTM provisioned respectively. The [frozen forecasts](test/rc91-links-plan.json) agreed with all 480 [observations](test/rc91-ve-matrix-links.json).

The 32 services combine every subset of five options on a single HTTPS service. Each control replaces exactly one reference with a missing target. The checks reused the same 32 intact services as the earlier matrix. Counts in this table are per VE.

| Missing reference | Rejected | MCPD code |
| --- | ---: | --- |
| Server SSL profile on the listener | 32 | `01020036` |
| Parent of the server SSL profile | 32 | `01020036` |
| Pool health monitor | 32 | `01070022` |
| WAF policy in an ASM action | 16 | `01020036` |
| LTM policy on the listener | 16 | `01020036` |
| Access policy in an APM profile | 16 | `01071c08` |
| APM profile on the listener | 16 | `01020036` |
| Firewall policy on the listener | 16 | `01070712` |
| DNS pool on a Wide IP | 16 | `01070233` |
| VLAN on the listener | 16 | `01070335` |

Both VEs accepted the intact alternative for each of the 208 broken inputs. Of the 64 accepted observations, eight passed strict offline restoration. The other 56 restored the modeled object list but retained review findings. All 52 omitted-command tests for the strict passes failed as required. Separate synthetic tests with unseen prefixes exercised the advisory rules without transferring the original appliance evidence.

## Profile direction and HTTP

Choose **Compare profile attachments** and select TCP or HTTP on one side. The 32 services with both sides covered passed verify-merge. Each one-sided variation was rejected with `01070734`. **Use both sides in preview** restores the comparison service. When a listener uses different profiles on each side, check that the two profiles cover both directions. A custom profile or HTTP/2 gateway can require additional review.

For Web Security, compare **Web security without HTTP** and **Web security with HTTP**. Both examples omit cookie persistence. Each of the 32 linked examples failed without HTTP and passed with it. Five additional minimal listeners reproduced this result with and without TLS. All five repairs restored only HTTP. See the [original profile forecasts](test/rc91-contexts-plan.json), [paired observations](test/rc91-ve-matrix-contexts.json) and [minimal listener checks](test/rc91-ve-matrix-listeners.json).

The original 480 profile observations included 292 prediction disagreements and 32 unknowns. Of the disagreements, 56 were strict false passes. The minimal follow-up repeated eight of those false passes. The corrected Rust rules check effective TCP and HTTP coverage and the HTTP dependency of Web Security. The profile checks are scoped to the tested TMOS release.

## TMM traffic evidence

In **Qualification**, open **Recorded TMM traffic**. The 31 historical entries across 12 pinned sources include failures and interruption results. The [HTTP replay](test/rc91-tmm-parity.test.mjs) checks the exact setup and teardown command arrays against the RC.29 receipt. It compares configured pool candidates with 48 measured responses across both profiles and all three phases. During the outage the comparison uses the observed monitor state. The replay uses a synthetic baseline and client tuple. It does not predict health, scheduling or failover timing.

The historical traffic records do not bind the full running baseline and change to these RC.91 declarations. All four new trials used configuration validation only. No configuration was committed. Deployment, rollback on the VEs and production readiness remain unverified.

## Explicit directions and total coverage

A separate [explicit APM trial](test/rc91-ve-matrix-explicit.json) wrote out `context all` on stock TCP and HTTP profiles. Both VEs accepted all 16 services and rejected all 16 versions missing HTTP. The earlier [forecast](test/rc91-explicit-plan.json) had left 32 profile outcomes unknown. Studio now recognizes the explicit HTTP attachment during the separate synthetic checks for the APM and service components. The complete service retains its strict review.

| Set | Observations | Accepted | Rejected |
| --- | ---: | ---: | ---: |
| Linked dependencies | 480 | 64 | 416 |
| Profile direction and HTTP | 480 | 138 | 342 |
| Minimal listener follow-up | 20 | 10 | 10 |
| Explicit APM directions | 64 | 32 | 32 |
| Total | 1,044 | 244 | 800 |

These are 515 distinct declarations per profile plus seven repeats per profile. Of the 515, 32 services already appeared in the prior matrix. The active forecasts agree with every recorded outcome. This is a replay after corrections. Each rejected declaration has a paired accepted comparison. The acceptance counts include 44 strict modeled restorations and 200 reviews that restored only the modeled list of objects. All 176 omitted or incorrect undo controls for strict passes were blocked.

Across the RC.91 merge matrix, there are now 8,800 observations including repeated checks and 4,342 distinct declaration or template keys per profile. Counts include disabled or unprovisioned features tested only for parsing. They do not measure all possible values, module combinations or customer configurations.

## Local replay

Use Node.js 24 in the repository root. The audit compares the current workers with frozen predictions, outcomes and diagnostic codes. It also checks inverse commands and incomplete cleanup. For native comparison add `--native` to the audit with the matching strict Linux verifier under `offline/bin/linux-x86_64/` and the advisory binary under `$CARGO_TARGET_DIR/release/`. Browser checks use Playwright and Chrome.

```sh
node scripts/rc91-service-audit.mjs
node --test test/rc91-service-*.test.mjs test/rc91-*-remedies.test.mjs test/rc91-tmm-parity.test.mjs
python test/rc91-dependencies-browser.py
python test/rc91-contexts-browser.py
python test/rc91-traffic-browser.py
```
