# RC.91 firewall transactions and configuration merges

## What the two VEs verified

The ASM + LTM and APM + LTM VEs ran TMOS 17.5.1.6 build 0.0.25. Neither profile included AFM. The [namespace checks](test/rc91-ve-namespace.json) found that only ASM + LTM exposed the address-list command. Neither profile exposed the rule-list or policy commands. Both reported provisioning issues for the staged and enforced attachment controls.

| Validation path | ASM + LTM | APM + LTM |
| --- | ---: | ---: |
| TMSH accepted for validation only | 1 | 0 |
| TMSH staging stopped before submission | 39 | 40 |
| Merge accepted for validation only | 12 | 12 |
| Merge syntax rejected | 2 | 2 |
| Merge rejected by MCPD | 3 | 3 |

The [initial 28 transactions](test/rc91-ve-acl-initial.json) were inconclusive. We repeated them with diagnostics and 12 controls. In the [40 paired transactions](test/rc91-ve-acl.json), only the isolated address list reached acceptance on one VE. The other 79 observations are staging failures. A generic staging error does not establish a specific cause or an MCPD rejection. Studio discarded the transactions. Earlier tests on other module profiles cannot demonstrate current command availability.

The [17 separate merges](test/rc91-ve-matrix-aclmerge.json) include two rejected address-list forms, a missing rule list and two missing policy controls. Check that the referenced list or policy exists before attaching it. For 28 exact example batches Studio offers a separate comparison with one of 12 accepted merges. A literal host does not inherit future list updates. A replacement policy can supply content missing from the original. Review the source, action and policy before switching. Studio preserves occupied editors and withholds suggestions after edits.

## Offline results and limits

The [prior forecast](test/rc91-aclmerge-plan.json) left 11 merge outcomes unknown per profile. After tuning, the Rust and WASM forecasts match all 34 observations. Three declarations repeat earlier examples, adding 14 new distinct inputs per profile. This is a replay score. Strict verification keeps all 17 on review. Neither merge acceptance nor transaction staging proves traffic handling.

The separate [transaction replay](scripts/rc91-acl-replay.mjs) compares 119 native and browser results. Four synthetic AFM examples with modeled inverses restored the modeled state. All 17 omitted inverse steps were caught. Both measured profiles still lack AFM. No configuration was committed. No test established rollback or traffic recovery on a VE.

## Reproduce offline

Use Node 24. Native comparisons require the matching Linux binaries. The tests read saved observations and do not contact a device.

```sh
node --test test/rc91-acl*.test.mjs test/rc91-namespace.test.mjs
node scripts/rc91-acl-replay.mjs --native
node scripts/rc91-matrix.mjs --native aclmerge
python test/rc91-acl-browser.py
```

## Why production remains disabled

[Readiness](lib/rc47-readiness.mjs) always includes `PRODUCTION_DISABLED`. The [pool adapter](lib/rc88-deployment.mjs) returns a hold before dispatch. The [Studio reservation](RC91-STUDIO-POLICY.md) covers cooperating processes on the controller only. Two quarantines remain. [73 original recovery cases](RC91-RECOVERY-REVIEWS.md) lack committed restoration evidence. Qualifying a live operation requires a real commit, readback, fault recovery, restoration and service checks under exclusive access and the release controls. Do not use a successful offline prediction to enable device writes.
