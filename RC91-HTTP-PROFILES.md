# RC.91 HTTP profile checks

In **Change verification → Configuration merge → Compare HTTP, HTTP/2, OneConnect, FastL4 and TLS profiles**, open **Explore HTTP headers, redirects and chunking**. Choose a listener and select **Verify HTTP settings offline**. The checks compare configuration acceptance and modeled rollback. Verify effective headers and redirects with your application.

## What the two appliances checked

On TMOS 17.5.1.6 build 0.0.25 the two original VEs received the same fixed merge files. One ran ASM and LTM. The other ran APM and LTM. The tables count a file once per appliance. The services are synthetic. The outcomes are the VEs' validation-only responses.

| Trial | Files per VE | Accepted | Syntax refusal | MCPD rejection |
| --- | ---: | ---: | ---: | ---: |
| [HTTP and HTTPS options](test/rc91-ve-matrix-httpoptions.json) | 96 | 54 | 18 | 24 |
| [WAF, access and persistence](test/rc91-ve-matrix-httpchains.json) | 84 | 36 | 18 | 30 |
| [Explicit proxy resolver dependencies](test/rc91-ve-matrix-httpproxy.json) | 30 | 10 | 0 | 20 |
| [New services and combined options](test/rc91-ve-matrix-httpmore.json) | 48 | 38 | 6 | 4 |
| Total | 258 | 138 | 42 | 78 |

## How to interpret the differences

* The original validator let four comparisons through where a virtual server had both a custom HTTP profile and its built-in parent attached. Both appliances rejected the duplicates with `01070097`. Keep inheritance in the profile declaration and attach just the custom HTTP profile. Compare the proposed listener with that accepted alternative.
* Both appliances accepted response unchunking. Both refused request unchunking at the syntax stage. For these services, preserve and selective produced `01070281` for either direction. A change in HTTP message framing needs an application test.
* With no security attachments, transparent proxying was accepted in the tested HTTP and HTTPS shapes. Adding WAF, access, or both to the tested HTTPS service produced `01070734` for transparent mode, with or without cookie persistence. Studio shows a reverse proxy comparison and identifies the change in behavior. Approval of the alternate design depends on the intended traffic path.
* The [HTTP profile reference](https://docs.f5.com/cli/tmsh-reference/17.5.0/modules/ltm/ltm_profile_http/) describes the explicit proxy resolver setting. Both VEs returned `010717e8` for the tested explicit profiles without a resolver attachment. Defining the [resolver](https://docs.f5.com/cli/tmsh-reference/17.5.0/modules/net/net_dns-resolver/) without attaching it or referencing a missing object produced the same refusal. Both accepted all ten comparisons with the empty resolver defined and attached. The comparison retains explicit proxying. Review name resolution, routing and proxy access control separately.
* In the request trace, an absent setting stays unspecified. The trace does not consume raw headers or establish the client's identity. A configuration that accepts forwarded addresses still needs a trusted proxy path. The checks cannot prove what TMM sends, which requests WAF blocks or how access policy evaluation ends.

## Evidence and scope

The original [HTTP](test/rc91-httpoptions-plan.json), [protected service](test/rc91-httpchains-plan.json), [resolver](test/rc91-httpproxy-plan.json) and [additional service](test/rc91-httpmore-plan.json) forecasts predate their trials. A question mark records an abstention. This includes legacy cases where required rollback was unavailable and the advisory returned no forecast. Forward prediction, strict offline verification and committed restoration are separate decisions.

The original predictors had eight false passes and 376 abstentions across the 516 observations. In 68 observations a VE accepted the declaration while Studio reported failure because it lacked a usable inverse. The corrected engine matched the forward category on replay for every file on both profiles. The [frozen predictions for the last 48 files](https://github.com/mikempw/insight-waf-studio/commit/03b1d1c0bbd470b792defd21ca9f9cff2f177a2d) preceded the [two VE responses](https://github.com/mikempw/insight-waf-studio/commit/dfc4556b31ff2150de386a2d4d8eaef5988aeab2). These 96 predictions had no abstentions or disagreements.

The latest strict replay covers the same 516 observations. It verifies 216 modeled inverses, leaves 60 accepted observations under review and blocks all 240 refusals. Of the 20 accepted explicit proxy observations, eight now verify modeled removal and 12 with additional security attachments remain held. A deployment block remains on all 20. See [current results](RC91-REVIEWS.md#earlier-explicit-http-and-https-proxies).

The initial strict evaluation gave 168 passes with modeled rollback, 168 failures and 180 reviews. The reviews include 108 accepted cases with only structural restoration and 72 refusals. Every refused declaration has an alternative that both VEs accepted for the same service and persistence selection. An alternative can change application behavior. Inspect the difference before adopting it.

The [offline audit](scripts/rc91-httpoptions-audit.mjs) repeats the comparison, removes each undo command in turn, and attempts to remove listener dependencies and explicit proxy resolvers too early. The [384 synthetic combinations](test/rc91-httpoptions-combinations.test.mjs) verify explicit settings, inverse replay and the absence of inherited appliance claims. They are excluded from the table.

The original controller recorded unchanged inventories and the allowed historical software update status difference. All trials used merge verification only. No trial applied configuration, checked live traffic, restored an appliance or released a recovery hold.

## Reproduce locally

Use Node 24, both pinned browser workers and the matching native binaries. Set `CARGO_TARGET_DIR` to the target directory containing `release/studio-validation` for native comparison. The Chrome exercise uses Playwright and the executable selected by `BROWSER`.

~~~sh
node scripts/rc91-httpoptions-audit.mjs --native
node --test test/rc91-httpoptions-*.test.mjs
python3 test/rc91-httpoptions-browser.py
~~~
