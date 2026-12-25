# RC.91 offline review progress

The six `-reviews` prerelease files use the same 8,880 distinct configuration inputs as [the HTTP profile build](RC91-HTTP-PROFILES.md). The comparison covers 96 groups and 17,882 observations, including duplicates and both module profiles. Each SHA-256 input counts once in this table. An input remains under review if either profile still returns REVIEW.

| Recorded appliance outcome | Previously under review | Still under review | Changed to FAIL |
| --- | ---: | ---: | ---: |
| Accepted | 2,490 | 2,490 | 0 |
| Rejected | 2,474 | 1,639 | 835 |
| Warning | 26 | 26 | 0 |
| Total | 4,990 | 4,155 | 835 |

## What changed

- The strict verifier detects missing typed object dependencies on the isolated TMOS 17.5.1.6 fixture. This accounts for 744 distinct rejections. A virtual server that depends on a missing pool is one example. The fixture deliberately starts with only a hostname, LTM and either ASM or APM. A partial customer export may omit existing objects, so the fixture rule does not apply to arbitrary exports.
- For 91 more inputs, an attached first-match policy has conditional ASM actions and no unconditional fallback. A matching test request cannot establish coverage of other traffic. The strict check rejects these modeled policies before request simulation.
- Both VEs rejected all 835 inputs in recorded validation-only checks on 17.5.1.6 build 0.0.25. Each device's diagnostic is preserved. No accepted configuration was promoted to PASS. No appliance was contacted during this replay.

## Reproduce the comparison

Use Node.js 24 and run `node scripts/rc91-review-progress.mjs`. Add `--native` with the matching release build of `studio-validation` in `$CARGO_TARGET_DIR/release` or `offline/validation/target/release`. Run `node --test test/rc91-review-progress.test.mjs` for the pinned results and evidence integrity checks.

The [starting ledger](test/rc91-review-start.json) pins the prior worker values and receipt hashes. The comparison verifies both recorded outcomes, retains all forecasts, and allows only REVIEW to FAIL transitions on paired MCPD refusals. Repeated inputs and both profiles account for 1,682 changed observations.

## Release limits

The catalog measures exact merge inputs. It cannot establish coverage of every possible module combination, successful TMM traffic handling, or recovery from a committed change. The [73 recovery reviews](RC91-RECOVERY-REVIEWS.md) are tracked separately. Both device holds and the production deployment block remain in effect.
