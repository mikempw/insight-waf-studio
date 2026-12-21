# LTM service qualification

Standalone VE running TMOS 17.5.1.6 build 0.0.25 with ASM and LTM nominal. The appliance supplied the native outcomes. The inputs are synthetic. No test service was committed, no traffic was sent and no application policy was persisted.

## Native merge results

The attended MCP fixture checked 267 unique proposals. It submitted each to TMSH load sys config verify merge file, removed the temporary input and compared the scoped LTM, network and running configuration fingerprints after each check. The records include input digests and the native exit status. Rows use the case name in the module column. The version, build and provisioning apply to the entire file.

| Evidence | Cases | Accepted | MCPD rejected | Syntax rejected | Input rejected | Timing warning |
|---|---:|---:|---:|---:|---:|---:|
| [Service](test/ltm-verdicts.json) | 107 | 66 | 25 | 12 | 2 | 2 |
| [Combinations and boundaries](test/ltm-variants.json) | 109 | 43 | 60 | 6 | 0 | 0 |
| [WAF with websecurity](test/ltm-web.json) | 51 | 28 | 23 | 0 | 0 | 0 |
| Total | 267 | 137 | 108 | 18 | 2 | 2 |

The five initially unclear monitor rows were refreshed by matching the exact input hash and exit code on a repeat run. Two HTTPS monitor intervals triggered adjustment warnings despite exit zero. Three node monitor assignments failed with 01070588 at severity 7. Both outcomes stay out of the accepted count.

## What the VE demonstrated

- The HTTPS fixture uses two named nodes on port 8443, an HTTPS pool monitor, round robin, a TCP and HTTP listener on 443, client and server SSL, cookie persistence and automap. The matrix varies balancing algorithms, member settings, sources, VLANs, transport profiles, persistence, SNAT and monitor dependencies.
- Pool member ratio must be between 1 and 65535. Weighted least connections required positive limits on **both** members or both nodes according to the selected algorithm. Adding a limit to only one failed.
- The first ASM binding used the reserved rule name all. Renaming it exposed a missing websecurity profile. Adding the profile allowed the virtual server, Local Traffic Policy, ASM policy and iRule together. The VE also accepted the logging association, an alternate policy reference and both blocking mode settings as independent proposals. Acceptance of the inactive policy illustrates why activation remains a review item.
- The [generator](test/ltm-inputs.mjs) exercised all 64 settings of six binary switches. From the high bit to the low bit these are ASM association, automap, cookie persistence, server TLS, client TLS and HTTP. Without ASM, 24 combinations passed and eight failed. All 32 ASM combinations lacked websecurity and were rejected. Repeating those 32 with websecurity allowed the 16 with HTTP. This covers only those switches and fixed defaults.
- The [interactive transaction](test/ltm-transaction.mjs) covers the base HTTPS service without ASM. Implicit TCP and HTTP contexts produced 01070734 during validation. With explicit context all, the four staged commands passed validate-only twice. The harness confirmed discard and unchanged fingerprints. The inverse restored the offline baseline in four commands. Risk remained REVIEW. Truncated inverses and failed transaction suffixes were tested offline.

## Offline comparison

Chrome ran the bundled WASM worker with a minimal synthetic baseline. The locked Rust CLI and worker agreed on statuses, rollback verification and finding codes for all inputs. Comparing native merge outcomes with final local status gives the following distribution.

| Native outcome | Offline pass | Offline review | Offline fail |
|---|---:|---:|---:|
| Accepted | 87 | 48 | 2 |
| Rejected | 0 | 107 | 21 |
| Warning | 0 | 2 | 0 |

Both accepted cases with a local failure passed forward analysis but lacked verified recovery. Review does not count as predicting a rejection. No native rejection or warning received an offline pass in this set. The baseline differs from the VE and native merge verification does not test rollback. The comparison cannot establish general MCPD equivalence.

## Reproduction

Run from the checkout with the locked Linux verifier installed. Chrome requires Python Playwright and an executable path.

~~~sh
node --test test/ltm-service.test.mjs
node --test test/module-integration.mjs
BROWSER=/path/to/chrome python3 test/ltm-browser.py
~~~

Use [the attended harness](test/ve-protocol.mjs) only on an authorized standalone lab matching the recorded baseline. Start it with node test/ve-protocol.mjs ACCOUNT HOST PIN_FILE SCOPE@HOST and the pinned absolute known_hosts path. Authenticate at the terminal. Each scope exposes one empty-argument MCP tool. The transaction requires an empty scoped LTM inventory. Inspect each row of a capture. OBSERVED describes a completed collection only.

| Scope | Tool |
|---|---|
| observe-ltm | bigip_lab_observe_ltm |
| observe-ltm-variants | bigip_lab_observe_ltm_variants |
| observe-ltm-web | bigip_lab_observe_ltm_web |
| observe-ltm-monitors | bigip_lab_observe_ltm_monitors |
| validate-https | bigip_lab_validate_https |

Remaining qualification includes real traffic, backend health, certificate negotiation, persistence behavior, WAF policy content and enforcement, log delivery, applied edits and rollback, HA, other versions and rendered TMUI coverage. Studio deployment remains disabled.
