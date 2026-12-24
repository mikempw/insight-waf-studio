# RC.91 WAF policy selection and LTM routing

## Try the service

Open **Change verification**, select **Configuration merge**, and expand **Check WAF selection and LTM routing**. Keep the default combined rule with fallback. Choose **Verify WAF and routing offline**, then open **Trace a request offline**. The sample listener uses TCP on 198.51.100.97. The HTTPS examples use port 443 and assume successful TLS termination.

| Request or configuration | Expected modeled selection |
| --- | --- |
| `shop.example.invalid/shop/cart` with default combined rules | Rule `protect` selects the guard policy and the shop pool |
| Same host, path `/help` | Rule `other` selects the same guard policy and the main pool remains the candidate |
| Disable WAF only for the shop | The shop rule disables WAF. Compare with a request outside the shop |
| Inactive, conflicting or unsupported policy | Review the policy. The model withholds an enforcement decision |

For an exact recorded rejection, the trace shows the baseline and withholds the proposed and rollback paths. Comparing an accepted example leaves that rejection in place.

A candidate pool is a configured reference. The request could be blocked, redirected, rejected or otherwise handled before reaching it. Check the action, fallback and actual provisioning. A selected WAF policy can have blocking disabled. Its configured name cannot establish policy content, publication or whether it will stop a request. The WAF JSON draft stays separate.

## Reproduce a rejection

Compare `combined-standard` with `combined-default-enable`. Both VEs rejected the original path-specific ASM rule with `0107172c`. Both accepted the otherwise identical declaration with an unconditional ASM enable action after the path rule. The same comparison worked for the separate-policy layout and the conditional WAF-only layout. Studio shows **Compare a lab alternative** for exact rejected inputs. Recheck business intent before using it. A fallback that enables WAF can change behavior for requests previously outside the filter.

## Measurement boundary

The [initial forecast](test/rc91-waf-plan.json) and [follow-up forecast](test/rc91-guards-plan.json) preceded their respective [99-case](test/rc91-ve-matrix-waf.json) and [81-case](test/rc91-ve-matrix-guards.json) trials. Each trial sent identical declarations to both original VEs with TMOS 17.5.1.6 build 0.0.25. One profile was ASM + LTM and the other APM + LTM. A declaration accepted on the latter provides no evidence of ASM enforcement.

The [older isolated ASM traffic run](test/rc30-asm-traffic.json) recorded a blocked QATEST between two GET requests. The HTTP status alone did not distinguish the block. The recording contains no exact proposal digest for these new services. Synthetic requests exercise the browser and Rust interpreters only. Neither trial sent traffic, committed configuration or performed a live rollback. Production remains disabled.

## Paired results

| Outcome per VE | First 99 | Follow-up 81 | Total per VE |
| --- | ---: | ---: | ---: |
| Accepted with strict modeled inverse | 5 | 4 | 9 |
| Accepted under review | 15 | 38 | 53 |
| MCPD rejected | 79 | 36 | 115 |
| Syntax rejected | 0 | 3 | 3 |

The original predictions had 212 unknown outcomes and eight incorrect rejections of draft declarations across both runs. An accepted draft remains under review. Publication, enforcement, service health and live rollback are separate checks. Replaying the corrected forecast on these known inputs cannot measure accuracy on new inputs.

Of the initial 49 missing-fallback rejections per VE, adding the unconditional ASM action cleared 38. Nine then required a Web Security profile and two required a missing pool. A second conditional rule, even a path prefix of `/`, still produced `0107172c`. An unconditional pool action by itself produced `0107172b`. The paired control retaining that pool and adding ASM enable was accepted.

The corrected examples preserve TCP port, TLS profile, policy layout and the two pool definitions. Some change protection, activation or blocking. Review the proposed change and customer-specific policy before using an example. Both VEs accepted declarations that intentionally disabled WAF or left the WAF policy unattached. Treat those as checks of the declared settings only.

### Recovery checks

The 18 strict passes across both profiles detected all 126 single-command omissions. Moving an ASM deletion before its referencing LTM policy was blocked all 18 times. The same check blocked six premature shop-pool deletions where the policy used it. The 106 other accepted observations stayed on structural review. Their 776 single-command omissions were also detected. Neither form of replay proves live rollback.

The RC.91 merge matrix now includes 10,000 observations counting repeated controls, with 4,942 distinct declaration or template keys per profile. The two trials described here add 360 observations on 180 inputs. All 118 rejected inputs have an alternative accepted on both VEs.

## Reproduce offline

Run with the matching Linux verifier and advisory binaries. Set `CARGO_TARGET_DIR` to the advisory build directory.

~~~sh
node scripts/rc91-matrix.mjs --native waf guards
node scripts/rc91-service-audit.mjs --native --waf
node --test test/rc91-waf*.test.mjs
python test/rc91-waf-browser.py
~~~

The [synthetic request tests](test/rc91-waf-flow.test.mjs) cover both sides of a request condition. The [receipt tests](test/rc91-waf.test.mjs) compare the exact profiles and inputs, rename objects without transferring native evidence and exercise cases outside the measured grammar. The strict model covers a narrow subset of newly created services with an active blocking policy, an explicit ASM action for all requests and known dependency order. No held case receives a live recovery pass.
