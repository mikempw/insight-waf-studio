# RC.91 paired MCPD comparison

The [transport comparison](RC91-TRANSPORT.md) extends these historical totals. The following report describes the earlier `-matrix` build.

On 24 December 2026 Studio ran the same 1,989 configuration merges on two BIG-IP VEs running TMOS 17.5.1.6 build 0.0.25. One inventory listed ASM and LTM, the other APM and LTM. The harness used the original target bindings, validation-only commands, serial processing per appliance and pre/post state checks. It kept sanitized results with input digests and diagnostic codes. No appliance changes were committed.

| Outcome | ASM + LTM | APM + LTM | Both |
| --- | ---: | ---: | ---: |
| Accepted | 1,317 | 1,317 | 2,634 |
| MCPD rejected | 543 | 543 | 1,086 |
| Syntax rejected | 82 | 82 | 164 |
| Input rejected | 39 | 39 | 78 |
| Monitor or APM log warning | 8 | 8 | 16 |
| Inconclusive | 0 | 0 | 0 |

The corrected Rust and WebAssembly forecasts matched 3,978 of 3,978 **outcome classes**. The classes are possible acceptance, rejection risk and warning risk. Rejection risk includes syntax and input failures before MCPD. No forecast promises a particular error code. This is a post-fix regression result on known cases. Two credential templates per VE used ephemeral values and cannot supply exact evidence for a customer credential.

## What the tests cover

- 1,353 original declarations and 228 renamed or corrected examples.
- 153 independent pairs across 18 authored dimensions, plus 153 negative controls. Of these controls, 21 include a third TLS object. The builder distinguishes reference repairs from replacements that change configuration scope.
- 32 linked LTM and TLS services combining ASM, APM, AFM, DNS and network options. Each has a matched version with one broken dependency. Both VEs accepted all 32 references and rejected all 32 broken versions.
- 38 module boundary examples, including reversed and out-of-range CGNAT ports, PEM, application services, DoS, FPS, AVR, SSL, ASM and iRules.

The [coverage reader](scripts/rc91-matrix-coverage.mjs) groups the inputs by 23 explicit object families across 261 distinct family sets. These counts overlap the authored dimensions. At least one relevant provisioning flag was absent for 683 declarations on the ASM inventory and 906 on the APM inventory. An accepted declaration cannot establish licensing, module availability, traffic handling, TLS negotiation or behavior under TMM. The iRules LX coverage is limited to invalid syntax. SSLO coverage checks a provisioning declaration. Never stage iRules LX workspaces in a discard test.

## What changed after the comparison

The [original forecast](test/rc91-forward-plan.json), [boundary forecast](test/rc91-constraints-plan.json) and [renamed inputs](test/rc91-prefix-plan.json) are separate from the live observations. The 38 boundary declarations produced 12 wrong forecasts and 22 unknowns across both profiles. The fixes apply scoped checks to the input and retain the original evidence.

- A VLAN named `/Common/vlan` produced 01070088. A UDP listener with the TCP profile produced 01070734. Four raw structural passes concealed these errors. The forward validator overrides all four, and Studio blocks the drafts even when an inverse can be generated. Use a different VLAN name and align the protocol and profile.
- Both VEs accepted an inverted CGNAT port range, an unresolved certificate-only example and the tested unrecognized ASM encoding. These remain under review. Check effective configuration and service behavior before use. Supplying a missing key is a separate test.
- Missing analytics parents, missing application references, invalid PEM fields, a placeholder iRule event and an oversized CGNAT port produced rejection risks. Application guidance identifies the reference or field to correct.
- For two missing-pool examples the latest code differed from the first run. The APM VE returned 01020036 for case 267 and the ASM VE returned it for case 928. Earlier receipts had 01020056. Both VEs accepted 265 after correcting the name and 926 after adding the missing pool. The exact-match index retains both diagnoses.

The structural verifier returned 1,700 passes on accepted inputs, 4 overridden passes on rejected inputs, 1,860 reviews and 414 failures. A forward match does not clear the 934 reviews on accepted merges. Recovery and production authorization remain separate. Neither the offline editor nor these tests enable deployment.

## Separate TMSH trial

Both VEs checked 20 fixed transactions each using validate-only and explicit discard. The first reader returned ten inconclusive forward results. Studio kept that receipt, corrected diagnostic extraction and repeated the complete set. The final 40 results include 20 accepted reference batches, 10 MCPD rejections and 10 accepted cleanup batches with a defective intermediate change. The offline model matched all 40 and treats the last group as cleanup only. A discard never establishes committed rollback.

The missing key and VLAN produced 01070277:3. Missing client SSL profiles during creation or attachment and the missing pool node produced 01020036:3. For each defect the reference batch passed on both appliances. Studio replays the relevant prefixes locally, warns when an intermediate dependency disappears in cleanup, and offers the tested forward example for an exact recorded defect. Modified inputs lose recorded evidence. The prefix evaluator is limited to twelve replays and eight MiB of aggregate input. Unsupported or over-budget checks stay unverified.

## Reproduce offline

Use the repository Node.js 24 and Rust toolchains and the pinned historical Linux verifier. The [build instructions](STUDIO-OFFLINE.md) cover the browser app. On Linux or WSL run from the repository root.

```sh
bash offline/validation/build.sh
node scripts/rc91-matrix.mjs --native
node scripts/rc91-matrix-index.mjs --native
node scripts/rc91-matrix-coverage.mjs --details
node scripts/rc91-transient-index.mjs --check b0dfff3ba406067911fb8fe4c9a0c13b4df01d79f51e244388c70abb3b6160d0
node --test test/rc91-matrix*.test.mjs test/rc91-transient*.test.mjs test/rc91-tmsh*.test.mjs
```

The readers use saved evidence only. The receipt digest detects changes to the reviewed files. It does not authenticate a device independently. Browser lookups require matching TMOS version, build, lab profile, replay baseline and declaration bytes. Changing an object name, text or baseline removes that exact match. New forecasts remain advisory.
