# RC.91 DNS publications and listeners

Both sandbox VEs on TMOS 17.5.1.6 build 0.0.25 returned the same outcome and diagnostic codes for each of 102 configurations. One VE had ASM and LTM provisioned. The second had APM and LTM. Neither had GTM provisioned. The guarded verification used merge validation only and the monitored inventories stayed unchanged.

## What the VEs decided

| Configurations per VE | Accepted | Rejected | First forecast undecided | Undecided after replay |
| --- | ---: | ---: | ---: | ---: |
| [Two sites and an A pool](test/rc91-ve-matrix-sites.json) | 48 | 18 | 63 | 0 |
| [DNS query listeners](test/rc91-ve-matrix-queries.json) | 21 | 15 | 21 | 0 |

Each set contains three groups. A DNS publication stands alone, accompanies a local HTTPS service, or accompanies HTTPS with an ASM policy. The [site forecast](test/rc91-sites-plan.json) and [listener forecast](test/rc91-queries-plan.json) were frozen before each trial. The earlier model gave 36 correct decisions and abstained on 168 of 204 observations. After the model changes, native Rust and WebAssembly matched all 204 observations on replay. This is a regression result for these inputs. No percentage for arbitrary BIG-IP configurations follows from it.

## How to reproduce a comparison

Open **Configuration merge** in Change verification. Expand **Follow DNS sites to an HTTPS service**, choose the profile and service, then select **Verify DNS offline**. Select a missing reference or conflicting listener to see the rejection and the separately observed alternative. Each rejection has an accepted comparison in the same service group. Check that the alternative matches the intended service before using it. Edits to the configuration or baseline invalidate the exact match.

| Observed code | Cases per VE | Correction to check |
| --- | ---: | --- |
| 01070189 | 3 | Include the data center referenced by the server. |
| 01070022 | 3 | Declare the named TCP monitor. |
| 01070226 | 9 | Resolve each member to a virtual server on that specific GTM server. |
| 01070233 | 3 | Include the A pool referenced by the Wide IP. |
| 01020036 | 6 | Supply the DNS profile and an available parent. |
| 01070096 | 6 | Match the TCP or UDP profile to the listener transport. |
| 01070333 | 3 | Remove the duplicate TCP listener on the same endpoint. |

Repeated members and equal member priorities were accepted. Studio highlights the possible effect on site selection. A different GTM address or port can also pass configuration verification. An A record carries an address only. Check the monitor target, application port, local listener and intended DNS clients separately.

## Recovery and production status

For the 138 accepted observations the ordered inverse restored the modeled object list. Both engines blocked 1,448 omitted removals. The browser tests also block 12 attempts to remove dependencies too early. The strict result remains REVIEW on accepted cases. The tests do not establish service availability, live DNS answers, TMM traffic, WAF enforcement, committed rollback or HA continuity.

The [production controller](lib/rc88-deployment.mjs) returns HOLD before dispatch. The [readiness policy](lib/rc47-readiness.mjs) disables live changes. Even the narrowly scoped LTM pool operation lacks a qualified production writer and proof of exclusive management access. Two historical recovery incidents and [73 recovery reviews](RC91-RECOVERY-REVIEWS.md) remain open. The [HA exercise](RC52.md) lost five requests in 32 attempts. A release needs separate evidence for these conditions.

## Checks from the repository root

Use Node 24, the pinned reference verifier and the current generated workers. The replay tests read the receipts locally.

```sh
node --test test/rc91-sites-*.test.mjs test/rc91-extended.test.mjs
python test/rc91-sites-browser.py
cargo test --locked --manifest-path offline/Cargo.toml --test rc91_dns_sites
```

Set BROWSER to the installed Chrome executable for the Playwright test. The [lab receipts](test/rc91-ve-matrix-sites.json) contain outcome classes and codes. They grant no deployment authority.
