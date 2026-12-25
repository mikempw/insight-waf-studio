# RC.91 firewall ports on virtual servers

## What the two VEs checked

On TMOS 17.5.1.6 build 0.0.25, the same 160 configuration files were submitted to each original VE for merge verification. Both returned the same verdict for every input. The paired tool confirmed unchanged configuration with only the allowed software update status difference. No service was installed or deleted. No traffic was sent.

| File set | Files per VE | Accepted | Syntax refusal | MCPD refusal |
| --- | ---: | ---: | ---: | ---: |
| [Ports and lists](test/rc91-ve-matrix-fireports.json) | 96 | 48 | 44 | 4 |
| [Boundaries and mode changes](test/rc91-ve-matrix-firefix.json) | 64 | 48 | 16 | 0 |

The totals above are **per VE**. The two inventories were ASM with LTM and APM with LTM. Neither reported provisioned AFM. This comparison covers the file loader on those profiles. It cannot settle whether provisioning changes the named list syntax, whether a transaction would succeed or which packets TMM would pass.

The [original port predictions](test/rc91-fireports-plan.json) and [boundary predictions](test/rc91-firefix-plan.json) were committed before the observations. The original advisory model abstained on 316 of 320 comparisons. It agreed on four. The revised model matches all 320 accept or refuse decisions on replay. The results are regression evidence. New files need their own validation. Strict review holds all 320.

## What to check in Studio

In **Change verification → Configuration merge → Compare enforced and staged firewall policies → Check source and destination ports**, choose IPv4 HTTP, IPv6 HTTP, UDP 53 or HTTPS with WAF. Preview the policy, compare the request with a different client port and check the rule that matches first. For the same listener, compare staged and enforced attachments. The offline trace shows a staged match without using it to block the request. An enforced drop stops the modeled request before WAF inspection. WAF selection assumes successful TLS termination.

* Both file loaders accepted numeric ranges, equal endpoints, overlapping ports, service names and even descending ranges. Confirm the intended order and service mapping. The trace leaves descending ranges and service names unresolved.
* Both refused the tested zero, negative, out-of-range and `any` spellings during parsing. Confirm whether the client or listener constraint needs correction. Omitting the client selector broadens the match.
* Both refused every tested inline port-list declaration during parsing. A bare reference to an absent destination list instead reached MCPD and returned `01020036`. Check the referenced partition and object. Verify list syntax on a provisioned appliance before relying on it.
* All 64 refused files have an accepted same-service example. Compare the changes to the rule and its scope before using it. Literal ports lose future updates to the named list. No alternative is applied automatically.

## Replay and recovery

The [audit](scripts/rc91-fireports-audit.mjs) compares the original and updated predictions against both receipts. It checks the recorded module profile, input and baseline, then exercises 832 synthetic requests for the accepted inputs. The modeled firewall decision remains unresolved for 240 of those requests, including missing client ports where the outcome depends on them. An unresolved rule in a staged policy cannot enforce a drop.

All 192 accepted file observations have a structural reverse in the model. The checker rejects 872 incomplete reverses and 200 attempts to delete a policy or rule list too early. Separate [Rust tests](offline/tests/rc91_afm_ports.rs) exercise dependencies on named lists. The application withholds an inverse for refused examples. Restoring the modeled object set cannot prove service recovery, applied settings or a successful device rollback. Both historical recovery holds remain active.

Use Node 24 in the repository. Run the native comparison in Linux with the matching RC.91 strict and advisory binaries at `offline/bin/linux-x86_64/bigip-offline` and `${CARGO_TARGET_DIR:-offline/validation/target}/release/studio-validation`. Set `BROWSER` to the executable path before running the Chrome test.

```sh
node --test test/rc91-fireports-ui.test.mjs test/rc91-fireports-audit.test.mjs
node scripts/rc91-fireports-audit.mjs --native
python3 test/rc91-fireports-browser.py
```

The Chrome test requires Playwright and a local Chromium browser. It checks both profile layouts, candidate changes, correction previews and stale input handling. All results above describe the scoped examples. The production write adapter remains disabled.
