# RC.91 offline review progress

The six `-refusals` prerelease files use the same 8,880 distinct configuration inputs as [the HTTP profile build](RC91-HTTP-PROFILES.md). The comparison covers 96 groups and 17,882 observations, including duplicates and both module profiles. Each SHA-256 input counts once in this table. An input remains under review if either profile still returns REVIEW.

| Recorded appliance outcome | At freeze | Still under review | Changed to FAIL |
| --- | ---: | ---: | ---: |
| Accepted | 2,490 | 2,490 | 0 |
| Rejected | 2,474 | 0 | 2,474 |
| Warning | 26 | 26 | 0 |
| Total | 4,990 | 2,516 | 2,474 |

## All recorded refusals are blocked

The final 489 rejected inputs from [the earlier run](https://github.com/mikempw/insight-waf-studio/pull/88) now produce strict FAIL on both modeled profiles. These include 296 MCPD rejections, 179 syntax refusals and 14 input errors. Changes cover gateway reachability, IPv6 prefixes, APM and AFM dependencies, policy conditions, service settings, persistence and DNS. In the credential template, the missing LDAP pool selection is checked independently of the credential. Neither bind success nor an exact match to the substituted input is inferred.

The fixed catalog now contains 4,141 distinct blocked inputs, 4,713 accepted inputs and 26 warnings. Of the accepted inputs, 2,223 have a strict modeled pass on both profiles and 2,490 still require review on at least one. This includes opaque object bodies, provisioning dependencies and unverified inverses. Both profiles must agree before an input leaves review. All 26 warning inputs remain held. No accepted input was promoted or rejected.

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

The [starting ledger](test/rc91-review-start.json) pins the prior worker values and receipt hashes. The comparison verifies both recorded outcomes, retains all forecasts, and allows only REVIEW to FAIL transitions on paired MCPD, syntax or input refusals. Repeated inputs and both profiles account for 4,966 changed observations.

## Release limits

The catalog measures exact merge inputs. It cannot establish coverage of every possible module combination, successful TMM traffic handling, or recovery from a committed change. The [73 recovery reviews](RC91-RECOVERY-REVIEWS.md) are tracked separately. Both device holds and the production deployment block remain in effect.
