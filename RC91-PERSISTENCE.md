# RC.91 session persistence on BIG-IP virtual servers

## What changed

In **Configuration merge**, open **Compare session persistence profiles** and select **Verify persistence offline**. Try **Source address with cookie fallback** on HTTP. Both VEs rejected this arrangement. **Check alternative offline** keeps source address as the primary profile and removes the cookie fallback. Review how clients sharing an address should be handled. Changing the primary can change session behavior.

The 144 examples cover built-in profiles on TCP, HTTP, HTTPS, WAF, access policy, and combined WAF and access services, plus derived profiles on HTTP and TCP. Every rejected example has a distinct accepted comparison for the same service. A comparison retains the nodes, pool, monitor, listener, TLS and security attachments. Studio checks the new text independently. Editing it or changing the baseline loses the exact recorded result.

## Evidence from two appliances

The paired runs on 24 December 2026 used TMOS 17.5.1.6 build 0.0.25. The provisioned profiles were ASM + LTM and APM + LTM. Both VEs returned identical outcomes and diagnostic codes. Neither ran both ASM and APM together. The controller verified each merge without committing it and checked unchanged state. Both incident holds remain active.

| Set | Inputs per VE | Accepted per VE | MCPD rejected per VE | Pre-test unknowns across both | Pre-test disagreements across both |
| --- | ---: | ---: | ---: | ---: | ---: |
| [Built-in profiles](test/rc91-ve-matrix-persistence.json) | 108 | 52 | 56 | 54 | 34 |
| [Derived profiles](test/rc91-ve-matrix-derived.json) | 36 | 15 | 21 | 0 | 16 |

The [built-in forecast](test/rc91-persistence-plan.json) and [derived forecast](test/rc91-derived-plan.json) were frozen before the appliance results. Strict validation previously passed 38 rejected observations and failed 10 accepted observations. The corrected Rust and browser forward predictions match all 288 observations on replay. This measures agreement on the tested inputs after correction. It provides no accuracy bound on other configurations.

## Findings and remedies

| Observed code | Trigger in this set | What to check |
| --- | --- | --- |
| 01070396 | Fallback without a primary | Select a primary or remove the fallback. |
| 01070397 | Cookie as fallback | Use a compatible fallback or remove it. |
| 01070398 | Repeated source address persistence type | Keep one profile of that type. |
| 01070284 | Two primary profiles of the same type | Keep only the intended attachment. |
| 01070734 | Two distinct profiles set as default | Explicitly select one default. |
| 01070309 | Cookie attachment on a TCP-only listener | Choose source address persistence if appropriate, or design an HTTP service. |
| 01020036, 01070375, 01070591 | Missing profile or invalid parent | Check the exact name, type and parent reference. |

Two identical default cookie entries were accepted with HTTP. Two custom profile types with the same name also passed merge validation. Studio retains a review hold for these examples. Remove ambiguity and verify the effective settings. Do not assume which profile a session uses.

## Recovery and traffic

Across both profiles, 78 accepted observations passed strict offline checks and 56 accepted observations reproduced the modeled configuration structure only. The latter remain on review. The verifier blocked 744 inverses missing a command and 48 premature profile deletions. These counts are separate from the [73 earlier live recovery reviews](RC91-RECOVERY-REVIEWS.md).

**Trace a request offline** compares configured attachments and eligible origins. A [separate historical replay](test/rc91-tmm-parity.test.mjs) checks the candidate origins against [source persistence and FastHTTP traffic](test/rc30-ltm-traffic.json). Those aggregate results omit original client tuples and a complete configuration binding. This run did not send packets, inspect session records, verify enforcement or commit a rollback. Deployment remains disabled.

## Reproduce locally

Use Node 24 and the matching Linux executables for the native audit. These commands read recorded observations without device access.

```sh
node --test test/rc91-persistence*.test.mjs test/rc91-tmm-parity.test.mjs
node scripts/rc91-matrix.mjs --native persistence derived
node scripts/rc91-service-audit.mjs --persistence --native
python test/rc91-persistence-browser.py
```
