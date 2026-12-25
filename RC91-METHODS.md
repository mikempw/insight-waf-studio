# RC.91 HTTP method routing and WAF fallbacks

## Try an offline comparison

Open **Change verification → Configuration merge → Check HTTP routing rules → Compare HTTP methods and WAF selection**. Choose HTTP with WAF, POST, and an unconditional rule that enables the same policy. Keep the hostname and URI fixed. Trace POST and then GET. Check both the selected pool and WAF action. Change the hostname or URI on the combined condition to test each predicate separately.

* A method-dependent rule needs an explicit method. Studio cannot infer GET. If an earlier unconditional rule wins, it can shadow the method check entirely.
* The request model accepts a bounded set of uppercase methods on TCP. Lowercase conditions without an explicit case flag stay unresolved. A selected WAF policy indicates the configured action only. The application cannot infer TLS success, application support for a verb, the effective WAF decision or successful delivery.
* A fallback that disables ASM can leave every nonmatching request unprotected. A valid declaration can therefore conflict with the desired security policy. Compare the fallback that keeps ASM enabled. Check protection on each branch before using a correction.
* The [historical WAF observation](test/rc30-asm-traffic.json) recorded an HTTP 200 even when QATEST was blocked. The origin saw only GET requests. That observation does not cover these new policies. No request in this walkthrough leaves Studio.

## Appliance measurements

Both original VEs used TMOS 17.5.1.6 build 0.0.25. One reported ASM and LTM, the other APM and LTM. The paired trial checked the same fixed files against the two profiles using merge verification. The controller confirmed no configuration change after each run, allowing the recorded software update status difference. No production operation was enabled.

| Trial | Files per VE | Accepted | Syntax refusal | MCPD refusal |
| --- | ---: | ---: | ---: | ---: |
| [Original method rules](test/rc91-ve-matrix-methods.json) | 96 | 32 | 4 | 60 |
| [Explicit ASM fallback](test/rc91-ve-matrix-methodguard.json) | 56 | 40 | 2 | 14 |
| [Additional services](test/rc91-ve-matrix-methodmore.json) | 40 | 28 | 4 | 8 |
| Total per VE | 192 | 100 | 10 | 82 |

Both VEs agreed on all 192 files. The original predictor abstained on 352 of 384 observations. The revised engine matches all 384 accept or refuse decisions on replay. The [revised predictions](test/rc91-methodmore-candidate.json) for the final 40 were [committed](https://github.com/mikempw/insight-waf-studio/commit/19c67b1e63805451053ee526933f12bb1f07036c) before the [paired results](https://github.com/mikempw/insight-waf-studio/commit/9021d233262d248ccb8f2810e42f0633358cfa53). They cover additional methods, hosts, paths, object names, addresses and ports. All 80 decisions matched without further tuning. This trial tests a bounded grammar on two profiles. It does not measure general accuracy on arbitrary customer files.

## Correcting refusals

| Observed result | What to inspect |
| --- | --- |
| `0107172c` | The WAF action was conditional. Add an unconditional rule that keeps protection for other requests. |
| `0107172b` | The catch-all rule forwarded to a pool without an ASM action. Set the fallback protection explicitly. |
| `010717bc` or `010716ff` | Compare the proxy or response event with a request condition. Confirm the intended event before changing it. |
| `01071709` or `010716dd` | Set a nonempty list of methods. Put paths in a separate URI condition. |
| `010716d9` or `01070734` | Check the HTTP profile on the listener. The tested layouts with websecurity produced the second code. |
| `010716e5` | Check each selected pool even when the current request would choose another one. |
| Syntax refusal | The comparison operator was invalid. Review the intent before using literal equality. |

The picker includes all 152 original and fallback files. Each of its 80 refusals links to an alternative accepted on both VEs. The extra 12 refused files in the blind trial also have matched corrections in that trial. The application keeps the original draft. Changes to event, protection, order and match scope need separate review. A lower ordinal on the unconditional fallback can shadow the method rule even when the file loads.

## Reproduction

[The audit](scripts/rc91-methods-audit.mjs) compares both profiles, the three initial plans, the frozen second forecast and the final engines. For 200 accepted observations the modeled reverse restores the original stanza list. The tests reject 1,308 omitted steps and 1,108 premature deletes. The 960 synthetic requests for accepted files include 216 unresolved decisions. They also exercise 368 requests for refused proposals, which must never report a working route. No inverse establishes committed device recovery. Both recovery holds remain in place.

Use Node 24. On Linux place the matching strict verifier at `offline/bin/linux-x86_64/bigip-offline` and the advisory binary at `${CARGO_TARGET_DIR:-offline/validation/target}/release/studio-validation`. For Chrome install Playwright and set `BROWSER` to the local browser executable.

```sh
node --test test/rc91-methods-ui.test.mjs test/rc91-methods-audit.test.mjs
node scripts/rc91-methods-audit.mjs --native
python3 test/rc91-methods-browser.py
```
