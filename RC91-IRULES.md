# RC.91 iRules and pool selection

## Try a request

In **Change verification**, choose **Configuration merge** and expand **Compare iRule routing between two pools**. Start with the standard path example. Preview the declaration, choose **Verify service offline**, then **Trace a request offline**. The selected and default pools have different nodes. Compare these modeled requests before trying a different listener or removing the default.

| Rule | Request | Candidate |
| --- | --- | --- |
| Path starts with `/shop` | `/shop/cart` | Shop |
| Path starts with `/shop` | `/shopper` | Shop, because the prefix has no segment boundary |
| Path starts with `/shop` | `/help?next=/shop` | Main, because the query is outside the path |
| Host equals `shop.example.invalid` | `SHOP.example.invalid` | Main, because this rule uses case-sensitive equality |
| Path or host does not match | No default pool | Unresolved |

The trace reads one whole rule with a literal pool action. It recognizes an unconditional action in CLIENT_ACCEPTED or HTTP_REQUEST and two HTTP_REQUEST conditions. It does not run or compile Tcl. A literal hostname is a model input. The actual Host header can include a port. Encoded paths and paths requiring normalization need separate testing. The trace does not prove TLS negotiation, event invocation, member health or forwarding.

## Paired decisions

Both VEs ran TMOS 17.5.1.6 build 0.0.25. The profiles were ASM with LTM and APM with LTM. For each example, the controller checked the full file with a validation-only merge and compared inventory before and after the check. The two profiles agreed on all [96 initial decisions](test/rc91-ve-matrix-iroutes.json). Each VE accepted 40 files and rejected 56.

The [initial model](test/rc91-iroutes-plan.json) called 60 rejections and withheld 36 decisions per profile. Four predicted rejections were actually accepted. Each involved FastL4 with HTTP. The revised model compares the entire stack and retains an unresolved traffic warning. It also limits positive advisories to the supported literal grammar and modeled baselines. Other rules and incomplete inventories can still require a separate target check.

| Trial | Both VEs | How to use the result |
| --- | --- | --- |
| HTTP_REQUEST without HTTP, even with client SSL | Rejected, `01071912` | Use HTTP parsing on a compatible transport. SSL does not supply HTTP events. |
| CLIENT_ACCEPTED on TCP without HTTP | Accepted | This example selects a literal pool without reading HTTP fields. |
| Missing rule pool, attached or detached | Rejected, `01070151` | Restore the referenced pool or select an existing one even if the rule is detached. |
| Duplicate rule attachment | Accepted | Check the effective attachment. Do not infer repeated execution. |
| Host rule with an absent default pool | Rejected, `01020056` on ASM/LTM and `01020036` on APM/LTM | Retain the individual diagnostics and resolve the missing default pool. |
| Node and member addresses disagree | Rejected, `0107003b` | Correct the address on the appropriate object and verify both declarations. |

Each rejected example links to a comparison within the same event and condition family. For TLS comparisons the corrected declaration retains TLS. For an unattached rule referencing a missing pool, the comparison repairs the reference without changing the attachment. Some comparisons change transport or profiles. Confirm that change is appropriate for the client before adopting it.

## Separate controls

The [second forecast](test/rc91-iroutecustom-plan.json) changed the names, pools, hostnames, path, backend addresses and service ports. All 64 predictions matched [both appliance reports](test/rc91-ve-matrix-iroutecustom.json) without further changes. Each VE accepted 13 of the 32 additional files and rejected 19. Across the two trials the revised advisory matches 256 decisions for 128 distinct configurations. The first 192 comparisons measure replay after adjustment. Neither trial included traffic.

## Reproduce from recorded responses

Use Node.js 24 with the pinned reference CLI, current workers and release validation binary. If the native target directory is outside the repository, set CARGO_TARGET_DIR. The browser test expects Playwright and the BROWSER environment variable pointing to Chrome.

```sh
node --test test/rc91-iroutes*.test.mjs test/rc91-sites-recovery.test.mjs test/rc91-extended.test.mjs
node scripts/rc91-extended-index.mjs --native
python test/rc91-iroutes-browser.py
```

These checks run offline. A paired result requires the exact declaration, modeled baseline, profile, version and build. Editing an example invalidates its exact evidence. Automatic correction comparisons are limited to the listed examples. Studio does not rewrite arbitrary customer rules.

The structural rollback exercise removes the virtual server first, then the rule, pools and nodes. Removing the server alone does not release a pool referenced inside the rule. All 106 accepted observations restored the modeled object list. Tests blocked 636 single omissions and 498 attempts to remove a dependency before its consumer. The native and browser engines agreed on 318 forward, rollback and negative control reports. A matching object list is still a review. No configuration was committed and the existing deployment holds remain.
