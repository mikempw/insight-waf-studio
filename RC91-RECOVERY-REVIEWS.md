# RC.91 recovery review results

**All 73 original changes remain on hold for committed recovery.** The [paired VE rerun](test/rc91-ve-reviews-repeat.json) finished at 2026-12-25T21:53:01.667Z on TMOS 17.5.1.6 build 0.0.25. MCPD accepted all 95 validation-only merge checks, including controls. Neither VE committed a change.

The paired run covered 67 distinct inputs. 52 cases matched the original module profile, including 2 credential templates. A different profile cannot establish behavior on the original profile.

Rust and WASM restored the modeled stanza list in 66 cases. 7 lacked prior settings. Both engines blocked 242 omitted commands and 14 wrong targets. Structural restoration does not prove effective settings, service continuity or an appliance rollback.

| Required check | Cases | Evidence still needed |
| --- | ---: | --- |
| Service behavior | 47 | Test the original service, traffic and health before and after rollback. A corrected alternative changes behavior. |
| Dependency | 16 | Read the dependency on the original module profile. Verify attachment and removal there. |
| Directory bind | 3 | Use a protected test credential and check authentication before and after restoration. Template acceptance covers syntax only. |
| Prior settings | 4 | Capture the original settings, derive the inverse from those values and compare the effective settings after rollback. |
| Provisioning | 2 | If SSLO is already nominal, omit the redundant step. Otherwise capture provisioning and qualify the transition and reversal. |
| First use | 1 | Demonstrate removal of the newly created settings and their side effects. Restoring default values leaves residual state. |

The strict model verified 47 inverses on their original modeled inventories. Each change still has an operational block. The other 19 structural restorations remain under review.

Cases 32–47 use the [original RC.30 receipt](test/rc30-asm-services.json) for all 16 ASM + GTM + LTM services. It records the exact proposals, successful merge validation and unchanged configuration. The later paired run used different module inventories. The local replay used nominal levels for the original three modules and checked both the generated and historical removal orders. The attached ASM policies are inactive. Neither validation nor modeled removal demonstrates WAF enforcement.

## Individual cases

The merge column shows the paired run unless it names RC.30. The inverse column describes local replay. Every case also needs a controlled commit, independent readback, rollback and service check before release.

| Case | Source | Original modules | Merge | Inverse | Required check |
| ---: | --- | --- | --- | --- |
| 1 | ltm-verdicts #46 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 2 | ltm-verdicts #47 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 3 | ltm-verdicts #104 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 4 | rc29-pools #3 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 5 | rc29-pools #4 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 6 | rc29-pools #5 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 7 | rc29-pools #6 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 8 | rc29-pools #7 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 9 | rc29-pools #8 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 10 | rc29-pools #9 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 11 | rc29-pools #10 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 12 | rc29-listeners #30 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 13 | rc29-listeners #31 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 14 | rc29-listeners #32 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 15 | rc29-listeners #33 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 16 | rc29-listeners #34 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 17 | rc29-listeners #35 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 18 | rc29-listeners #36 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 19 | rc29-listeners #37 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 20 | rc29-listeners #38 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 21 | rc29-listeners #45 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 22 | rc29-listeners #46 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 23 | rc29-listeners #47 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 24 | rc29-listeners #48 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 25 | rc29-listeners #49 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 26 | rc29-listeners #50 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 27 | rc29-listeners #51 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 28 | rc29-listeners #52 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 29 | rc29-listeners #53 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 30 | ltm-web #3 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 31 | ltm-web #42 | asm,ltm | Same profile | Modeled, blocked | Service behavior |
| 32 | rc30-asm-services #31 | asm,gtm,ltm | RC.30 same profile | Modeled, blocked | Service behavior |
| 33 | rc30-asm-services #32 | asm,gtm,ltm | RC.30 same profile | Modeled, blocked | Service behavior |
| 34 | rc30-asm-services #33 | asm,gtm,ltm | RC.30 same profile | Modeled, blocked | Service behavior |
| 35 | rc30-asm-services #34 | asm,gtm,ltm | RC.30 same profile | Modeled, blocked | Service behavior |
| 36 | rc30-asm-services #36 | asm,gtm,ltm | RC.30 same profile | Modeled, blocked | Service behavior |
| 37 | rc30-asm-services #37 | asm,gtm,ltm | RC.30 same profile | Modeled, blocked | Service behavior |
| 38 | rc30-asm-services #38 | asm,gtm,ltm | RC.30 same profile | Modeled, blocked | Service behavior |
| 39 | rc30-asm-services #39 | asm,gtm,ltm | RC.30 same profile | Modeled, blocked | Service behavior |
| 40 | rc30-asm-services #41 | asm,gtm,ltm | RC.30 same profile | Modeled, blocked | Service behavior |
| 41 | rc30-asm-services #42 | asm,gtm,ltm | RC.30 same profile | Modeled, blocked | Service behavior |
| 42 | rc30-asm-services #43 | asm,gtm,ltm | RC.30 same profile | Modeled, blocked | Service behavior |
| 43 | rc30-asm-services #44 | asm,gtm,ltm | RC.30 same profile | Modeled, blocked | Service behavior |
| 44 | rc30-asm-services #46 | asm,gtm,ltm | RC.30 same profile | Modeled, blocked | Service behavior |
| 45 | rc30-asm-services #47 | asm,gtm,ltm | RC.30 same profile | Modeled, blocked | Service behavior |
| 46 | rc30-asm-services #48 | asm,gtm,ltm | RC.30 same profile | Modeled, blocked | Service behavior |
| 47 | rc30-asm-services #49 | asm,gtm,ltm | RC.30 same profile | Modeled, blocked | Service behavior |
| 48 | ltm-corrected #15 | asm,ltm | Same profile | Structural only | Dependency |
| 49 | rc29-apm-controls #10 | apm,ltm | Same profile, template | Structural only | Directory bind |
| 50 | rc29-historical #2 | asm,ltm | Same profile | Missing prior | Prior settings |
| 51 | rc29-historical #3 | asm,ltm | Same profile | Missing prior | Prior settings |
| 52 | rc29-provisioned #3 | asm,avr,cgnat,ltm,pem,sslo | Other profile | Missing prior | Provisioning |
| 53 | rc29-provisioned #7 | asm,ltm,swg | Other profile | Structural only | Dependency |
| 54 | rc29-provisioned #9 | asm,ltm,urldb | Other profile | Missing prior | Prior settings |
| 55 | rc41-mixed #3 | apm,asm,ltm | Other profile, template | Structural only | Directory bind |
| 56 | rc41-primary #0 | asm,ltm | Same profile | Structural only | Dependency |
| 57 | rc41-primary #1 | asm,ltm | Same profile | Structural only | Dependency |
| 58 | rc41-primary #2 | asm,ltm | Same profile, template | Structural only | Directory bind |
| 59 | ve-enabled #25 | asm,ltm,sslo | Other profile | Missing prior | Provisioning |
| 60 | ve-verdicts #10 | asm,ltm | Same profile | Missing prior | Prior settings |
| 61 | ve-verdicts #27 | asm,ltm | Same profile | Structural only | Dependency |
| 62 | ve-verdicts #28 | asm,ltm | Same profile | Structural only | Dependency |
| 63 | ve-verdicts #36 | asm,ltm | Same profile | Structural only | Dependency |
| 64 | ve-verdicts #37 | asm,ltm | Same profile | Structural only | Dependency |
| 65 | ve-verdicts #38 | asm,ltm | Same profile | Structural only | Dependency |
| 66 | ve-verdicts #40 | asm,ltm | Same profile | Structural only | Dependency |
| 67 | ve-verdicts #42 | asm,ltm | Same profile | Structural only | Dependency |
| 68 | ve-verdicts #44 | asm,ltm | Same profile | Structural only | Dependency |
| 69 | ve-verdicts #47 | asm,ltm | Same profile | Structural only | Dependency |
| 70 | ve-verdicts #48 | asm,ltm | Same profile | Structural only | Dependency |
| 71 | ve-verdicts #52 | asm,ltm | Same profile | Structural only | Dependency |
| 72 | ve-verdicts #56 | asm,ltm | Same profile | Structural only | Dependency |
| 73 | ve-verdicts #57 | asm,ltm | Same profile | Missing prior | First use |

Run `node scripts/rc91-review-audit.mjs --json` for the baseline, proposal and inverse digests. Use `--markdown` to regenerate this document from the recorded observations and installed engines. Neither command contacts a device.
